"""Synthetic policy route with a receipt outside the managed rollback directory."""

from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
import re

from receipt_contract import check
from report_broker import GateBroker
from witnessed_control import WitnessedControl, open_receipt


@dataclass(frozen=True)
class ControlPoint:
    store: str
    revision: int
    digest: str

    def __post_init__(self):
        check(type(self.revision) is int and self.revision > 0 and
              type(self.store) is str and re.fullmatch("[0-9a-f]{32}", self.store) and
              type(self.digest) is str and re.fullmatch("[0-9a-f]{64}", self.digest),
              "malformed control point")

    @property
    def values(self):
        return self.store, self.revision, self.digest


@contextmanager
def controller(path, *, initialize=False):
    with closing(open_receipt(path, initialize)) as db, db:
        # Serialize reads and compare-and-swap operations even across route instances.
        db.execute("BEGIN IMMEDIATE")
        yield db


class ExternalControl:
    def __init__(self, broker, local, retained):
        self._broker = broker
        self._local = local
        self._retained = retained
        self._blocked = False

    def _local_point(self):
        revision = self._local.revision
        check(self._broker.head[0] == revision, "policy revision changed")
        return ControlPoint(self._broker.log.store, *self._broker.head)

    def _match(self, db, *, pending):
        check(not self._blocked, "external route quarantined")
        flags = db.execute("SELECT slot FROM pending").fetchall()
        check(flags == ([(1,)] if pending else []), "external receipt pending or invalid")
        point = self._local_point()
        rows = db.execute("SELECT slot,store,revision,digest FROM latest").fetchall()
        if not pending:
            check(rows == [(1, *point.values)], "external receipt mismatch")
        return point

    def _read(self, callback):
        with self._broker.lock:
            try:
                with controller(self._retained) as db:
                    point = self._match(db, pending=False)
                    return callback(point)
            except Exception:
                self._blocked = True
                raise

    @property
    def point(self):
        return self._read(lambda point: point)

    def allowed(self, actor, document):
        return self._read(lambda _: self._local.allowed(actor, document))

    def withdraw(self, expected, *, _test_boundary=lambda stage: None):
        return self._transition(expected, self._broker.withdraw, _test_boundary, "withdrawal")

    def _transition(self, expected, change, _test_boundary, operation):
        with self._broker.lock:
            try:
                with controller(self._retained) as db:
                    old = self._match(db, pending=False)
                    check(type(expected) is ControlPoint and expected == old, f"stale {operation} receipt")
                    db.execute("INSERT INTO pending VALUES(1)")
                    _test_boundary("external-pending-in-flight")
                _test_boundary("external-pending-durable")
                self._local._commit(change, _test_boundary)

                with controller(self._retained) as db:
                    new = self._match(db, pending=True)
                    check(new.store == old.store and new.revision == old.revision + 1 and new.digest != old.digest,
                          f"unexpected {operation} transition")
                    changed = db.execute("""UPDATE latest SET revision=?,digest=?
                                           WHERE slot=1 AND store=? AND revision=? AND digest=?""",
                                         (new.revision, new.digest, *old.values))
                    check(changed.rowcount == 1, f"external receipt changed during {operation}")
                    db.execute("DELETE FROM pending WHERE slot=1")
                    _test_boundary("external-receipt-in-flight")
                _test_boundary("external-receipt-durable")
                check(self.point == new, f"{operation} acknowledgment changed")
                return new
            except Exception:
                self._blocked = True
                raise


@contextmanager
def externally_witnessed_control(local_root, retained_path, tables, *, initialize=False,
                                 broker_factory=GateBroker, route_factory=ExternalControl):
    """Require an explicitly provisioned controller path outside the local snapshot root."""
    root = Path(local_root).absolute()
    retained = Path(retained_path).absolute()
    check(root.is_dir() and root.resolve() == root and retained.resolve() == retained and
          not retained.is_relative_to(root), "external receipt must be outside the local rollback directory")
    journal = root / "journal.db"
    receipt = root / "receipt.db"
    if initialize:
        check(not any(path.exists() for path in (journal, receipt, retained)), "already provisioned control state")
    else:
        check(retained.is_file(), "missing external receipt")
        check(not any(path.is_file() and path.samefile(retained) for path in (journal, receipt)),
              "receipt aliases local state")

    with closing(broker_factory(journal, tables, create=initialize)) as broker, closing(open_receipt(receipt, initialize)) as local:
        initial = ControlPoint(broker.log.store, *broker.head)
        if initialize:
            local.execute("INSERT INTO latest VALUES(1,?,?,?)", initial.values)
        witnessed = WitnessedControl(broker, local)
        if initialize:
            with controller(retained, initialize=True) as db:
                db.execute("CREATE TABLE pending (slot INTEGER PRIMARY KEY CHECK(slot=1)) STRICT")
                db.execute("INSERT INTO latest VALUES(1,?,?,?)", initial.values)
        route = route_factory(broker, witnessed, retained)
        check(route.point == initial, "external receipt reopened at another state")
        yield route
