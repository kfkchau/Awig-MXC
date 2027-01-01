"""Short-lived, host-owned lab replies. One window shares one broker's writer lock."""
from dataclasses import dataclass
from pathlib import Path
import re
from threading import Condition, Thread
from time import monotonic

from receipt_contract import check


@dataclass
class Pending:
    path: Path
    deadline: float
    cause: str = ""


class ReplyWindow:
    """The host alone selects directories and publishes validated marker bytes.

    Publication and withdrawal share the broker lock. Readers cannot lengthen
    deadlines. A locked reply blocks new publications until deletion succeeds.
    """
    def __init__(self, broker, directories):
        self.broker = broker
        self.cv = Condition(broker.lock)
        self.directories = tuple(directories)
        check(len(self.directories) > 0 and len(set(self.directories)) == len(self.directories)
              and all(d.resolve() == d and d.is_dir() and not any(d.iterdir())
                      for d in self.directories), "expected fresh reply folders")
        self.pending = {}
        self.sequence = [0]*len(self.directories)
        self.retired = []
        self.blocked = 0
        self.failure = None
        self.closed = False
        self.worker = Thread(target=self._expire, name="lab-reply-expiry", daemon=True)
        self.worker.start()

    def _healthy(self):
        check(not self.closed, "reply window closed")
        if self.failure is not None:
            raise RuntimeError("reply cleanup failed") from self.failure

    def _remove(self, index, cause):
        entry = self.pending[index]
        if not entry.cause:
            entry.cause = cause
        try:
            entry.path.unlink()
        except PermissionError:
            self.blocked += 1
            return False
        except OSError as error:
            self.failure = error
            self.cv.notify_all()
            raise
        self.retired.append((index, self.sequence[index], entry.cause))
        del self.pending[index]
        self.cv.notify_all()
        return True

    def _retire_due(self):
        now = monotonic()
        for index, entry in list(self.pending.items()):
            if entry.cause or entry.deadline <= now:
                self._remove(index, "timeout")

    def _expire(self):
        with self.cv:
            while not self.closed and self.failure is None:
                try:
                    self._retire_due()
                except OSError:
                    return
                delays = [0.02 if v.cause else max(0.0,v.deadline-monotonic())
                          for v in self.pending.values()]
                self.cv.wait(min(delays,default=None))

    def offer(self, index, step, obtain, *, ttl_ms=5000):
        """Recheck the live job inside this call, never pass prefetched bytes."""
        with self.cv:
            self._healthy()
            check(type(index) is int and 0 <= index < len(self.directories)
                  and type(step) is int and step == self.sequence[index]+1, "wrong response order")
            check(type(ttl_ms) is int and 1 <= ttl_ms <= 10000, "invalid lifetime")
            # The watchdog may itself be waiting for the writer lock.
            self._retire_due()
            check(not any(v.cause for v in self.pending.values()), "cleanup pending")
            check(index not in self.pending, "unacknowledged reply")
            root = self.directories[index]
            check(root.resolve() == root and not any(root.iterdir()), "unexpected reply folder")
            value = obtain()
            check(type(value) is bytes and re.fullmatch(rb"[A-Z0-9-]{1,256}", value), "invalid marker")
            tmp, path = root/"pending", root/f"a{step}"
            try:
                with tmp.open("xb") as stream:
                    stream.write(value+b"\r\n")
                tmp.rename(path)
            except OSError as error:
                self.failure = error
                self.cv.notify_all()
                raise
            self.sequence[index] = step
            self.pending[index] = Pending(path,monotonic()+ttl_ms/1000)
            self.cv.notify_all()
            return value

    def acknowledge(self, index, step):
        with self.cv:
            self._healthy()
            check(index in self.pending and self.sequence[index] == step, "unknown reply")
            check(self._remove(index, "acknowledged"), "cleanup pending")

    def withdraw(self):
        """Separate durable policy revision from confirmation of file removal."""
        with self.cv:
            self._healthy()
            try:
                head = self.broker.withdraw()
            finally:
                for index in list(self.pending):
                    self._remove(index,"withdrawn")
                self.cv.notify_all()
            return head, not self.pending

    def await_empty(self, timeout):
        with self.cv:
            self.cv.wait_for(lambda: not self.pending or self.failure or self.closed, timeout)
            self._healthy()
            return not self.pending

    def close(self):
        with self.cv:
            self.closed = True
            self.cv.notify_all()
        self.worker.join()
        with self.cv:
            for index in list(self.pending):
                self._remove(index,"closing")
            if self.failure or self.pending:
                raise RuntimeError("cleanup unconfirmed") from self.failure
