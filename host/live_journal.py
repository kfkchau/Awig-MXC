"""Local lab journal. No OS permissions or external effects. One thread owns publication."""
from collections import deque
from dataclasses import dataclass
from hashlib import sha256
import json
import os
import re
from pathlib import Path
import sqlite3
from threading import Condition, Thread
from time import monotonic
from uuid import uuid4


ARTIFACT_LIMIT = 1024
ARTIFACT_BODY_LIMIT = 6144
EMPTY_HEAD = (0, "0" * 64)


def encode(obj):
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=True, allow_nan=False)


def digest(store, stream, seq, prev, body):
    return sha256(encode(["awig.lab-journal/1", store, stream, seq, prev, body]).encode("ascii")).hexdigest()


@dataclass(frozen=True)
class Buffering:
    delay_ms: int = 100
    batch: int = 64

    def __post_init__(self):
        if (type(self.delay_ms) is not int or not 1 <= self.delay_ms <= 1000 or
                type(self.batch) is not int or not 1 <= self.batch <= 512):
            raise ValueError("invalid lab buffering settings")


class Journal:
    """Critical transactions run synchronously, routine observations use a bounded queue."""
    def __init__(self, path, *, create=False, tuning=Buffering()):
        path = Path(path).absolute()
        if create:
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
        if not path.is_file() or path.is_symlink():
            raise ValueError("missing or redirected state file")
        self.tuning = tuning
        self._cv = Condition()
        self._buffer = deque()
        self._closing = False
        self._broken = None
        self.db = sqlite3.connect(path.as_uri()+"?mode=rw", uri=True, timeout=2,
                                  isolation_level=None, check_same_thread=False)
        try:
            self._init_db(create)
            self.history = self._verify()
        except Exception:
            self.db.close()
            raise
        self._worker = Thread(target=self._pump, daemon=True, name="awig-lab-flush")
        self._worker.start()

    def _init_db(self, create):
        db = self.db
        # Keep a second local broker from serving a stale in-memory view.
        if db.execute("PRAGMA locking_mode=EXCLUSIVE").fetchone() != ("exclusive",):
            raise RuntimeError("single-writer lock unavailable")
        if db.execute("PRAGMA journal_mode=WAL").fetchone() != ("wal",):
            raise RuntimeError("WAL unavailable")
        db.execute("PRAGMA synchronous=FULL")
        if db.execute("PRAGMA synchronous").fetchone() != (2,):
            raise RuntimeError("FULL synchronization unavailable")
        if create:
            db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE identity(id TEXT PRIMARY KEY);
                CREATE TABLE events(stream TEXT, seq INTEGER, prev TEXT NOT NULL, body TEXT NOT NULL,
                                    hash TEXT NOT NULL, PRIMARY KEY(stream,seq));
                CREATE TABLE head(stream TEXT PRIMARY KEY, seq INTEGER NOT NULL, hash TEXT NOT NULL);
            """)
            db.execute("INSERT INTO identity VALUES(?)", (uuid4().hex,))
            db.executemany("INSERT INTO head VALUES(?,0,?)", [(s, "0"*64) for s in ("control", "audit")])
            db.execute("COMMIT")
        if db.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise ValueError("database integrity check failed")

    def _verify(self):
        identities = self.db.execute("SELECT id FROM identity LIMIT 2").fetchall()
        if (len(identities) != 1 or type(identities[0][0]) is not str or
                not re.fullmatch("[0-9a-f]{32}", identities[0][0])):
            raise ValueError("invalid journal identity")
        self.store = identities[0][0]
        version, = self.db.execute("PRAGMA user_version").fetchone()
        if version not in (0, 1):
            raise ValueError("unknown journal version")
        heads = dict.fromkeys(("control", "audit"), EMPTY_HEAD)
        if version == 1:
            heads["artifacts"] = EMPTY_HEAD
        refs, history = [heads["control"][1]], []
        for s, seq, prev, body, value in self.db.execute(
                "SELECT * FROM events ORDER BY CASE stream WHEN 'control' THEN 0 ELSE 1 END,seq"):
            if (s == "artifacts" and (seq > ARTIFACT_LIMIT or len(body) > ARTIFACT_BODY_LIMIT)):
                raise ValueError("artifact stream exceeds its bound")
            if (s not in heads or heads[s] != (seq-1, prev) or
                    value != digest(self.store, s, seq, prev, body)):
                raise ValueError("invalid chain")
            obj = json.loads(body)
            if s == "control":
                refs.append(value)
                history.append(obj)
            else:
                at = obj.get("at") if type(obj) is dict else None
                if type(at) is not list or len(at) != 2:
                    raise ValueError("invalid control reference")
                rev, stamp = at
                if type(rev) is not int or not 0 <= rev < len(refs) or refs[rev] != stamp:
                    raise ValueError("unknown control revision")
            heads[s] = seq, value
        if heads != {s: (n, h) for s, n, h in self.db.execute("SELECT * FROM head")}:
            raise ValueError("journal head mismatch")
        self.heads = heads
        return history

    def open_artifacts(self):
        """Enable the optional stream and return its already verified records."""
        with self._cv:
            self._ensure()
            if "artifacts" not in self.heads:
                try:
                    self.db.execute("BEGIN IMMEDIATE")
                    self.db.execute("INSERT INTO head VALUES('artifacts',?,?)", EMPTY_HEAD)
                    self.db.execute("PRAGMA user_version=1")
                    self.db.commit()
                except Exception as error:
                    self._broken = error
                    if self.db.in_transaction:
                        self.db.rollback()
                    raise
                self.heads["artifacts"] = EMPTY_HEAD
            return self.db.execute("SELECT hash,body FROM events WHERE stream='artifacts' ORDER BY seq").fetchall()

    def append_artifact(self, expected, event):
        body = encode(event)
        with self._cv:
            self._ensure()
            if expected != self.heads["control"] or event.get("at") != expected:
                raise ValueError("stale artifact control head")
            if self.heads["artifacts"][0] >= ARTIFACT_LIMIT or len(body) > ARTIFACT_BODY_LIMIT:
                raise ValueError("artifact stream exceeds its bound")
            self._append("artifacts", [body])
            return self.heads["artifacts"][1]

    def artifact_body(self, key):
        with self._cv:
            self._ensure()
            rows = self.db.execute("SELECT seq,prev,body FROM events WHERE stream='artifacts' AND hash=?", (key,)).fetchall()
            if not rows:
                raise ValueError("unknown artifact")
            if len(rows) != 1:
                raise ValueError("duplicate artifact")
            seq, prev, body = rows[0]
            if key != digest(self.store, "artifacts", seq, prev, body):
                raise ValueError("invalid artifact chain")
            return body

    def _ensure(self):
        if self._broken is not None:
            raise RuntimeError("journal unavailable, stop protected work") from self._broken
        if self._closing:
            raise RuntimeError("closed journal")

    def _append(self, stream, bodies):
        seq, prev = self.heads[stream]
        try:
            self.db.execute("BEGIN IMMEDIATE")
            for name, head in self.heads.items():
                if self.db.execute("SELECT seq,hash FROM head WHERE stream=?", (name,)).fetchone() != head:
                    raise RuntimeError("writer conflict")
            for body in bodies:
                seq += 1
                current = digest(self.store, stream, seq, prev, body)
                self.db.execute("INSERT INTO events VALUES(?,?,?,?,?)", (stream, seq, prev, body, current))
                prev = current
            self.db.execute("UPDATE head SET seq=?,hash=? WHERE stream=?", (seq, prev, stream))
            self.db.execute("COMMIT")
            self.heads[stream] = seq, prev
        except Exception as err:
            self._broken = err
            if self.db.in_transaction:
                self.db.rollback()
            raise

    def commit(self, expected, change):
        """Only the trusted lab controller calls this after policy validation."""
        body = encode(change)
        with self._cv:
            self._ensure()
            if expected != self.heads["control"]:
                raise ValueError("stale proposal")
            self._append("control", [body])
            return self.heads["control"]

    def note(self, observation, at):
        with self._cv:
            self._ensure()
            if at != self.heads["control"]:
                raise ValueError("stale observation")
            body = encode(dict(at=at, event=observation))
            if len(body) > 4096:
                raise ValueError("oversize observation")
            self._buffer.append((monotonic(), body))
            if len(self._buffer) >= self.tuning.batch:
                self._flush()
            self._cv.notify()

    def _flush(self):
        if self._buffer:
            self._append("audit", [body for _, body in self._buffer])
            self._buffer.clear()

    def _pump(self):
        with self._cv:
            while not self._closing and not self._broken:
                if not self._buffer:
                    self._cv.wait()
                    continue
                due = self._buffer[0][0] + self.tuning.delay_ms / 1000
                if due > monotonic():
                    self._cv.wait(max(0, due-monotonic()))
                else:
                    try:
                        self._flush()
                    except Exception:
                        return  # _append marks this journal unavailable

    def close(self):
        with self._cv:
            if self._closing:
                return
            self._closing = True
            self._cv.notify_all()
        self._worker.join()
        try:
            if self._broken is not None:
                raise RuntimeError("journal quarantined") from self._broken
            self._flush()
        finally:
            self.db.close()
