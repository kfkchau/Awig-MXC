"""Narrow lab route for policy reads and withdrawals with a separate durable receipt."""
from contextlib import closing, contextmanager
import os
from pathlib import Path
import sqlite3

from receipt_contract import check
from report_broker import GateBroker


def open_receipt(path, create):
    path = Path(path).absolute()
    if create:
        os.close(os.open(path,os.O_CREAT | os.O_EXCL | os.O_RDWR,0o600))
    check(path.is_file() and path.resolve()==path,"missing or redirected receipt")
    conn = sqlite3.connect(path.as_uri()+"?mode=rw",uri=True,timeout=2,
                           check_same_thread=False,isolation_level=None)
    try:
        check(conn.execute("PRAGMA journal_mode=DELETE").fetchone()==("delete",),"wrong receipt mode")
        # In DELETE mode the rollback journal's removal commits the receipt.
        # EXTRA also requests a directory sync after that removal.
        conn.execute("PRAGMA synchronous=EXTRA")
        check(conn.execute("PRAGMA synchronous").fetchone()==(3,),"receipt sync unavailable")
        if create:
            conn.execute("""CREATE TABLE latest(
                slot INTEGER PRIMARY KEY CHECK(slot=1), store TEXT NOT NULL,
                revision INTEGER NOT NULL CHECK(revision>=1), digest TEXT NOT NULL
            ) STRICT""")
        return conn
    except BaseException:
        conn.close()
        raise


class WitnessedControl:
    """A successful receipt commit precedes acknowledgment. Any uncertain write stops use."""
    def __init__(self, broker, receipt):
        self._broker = broker
        self._receipt = receipt
        self._blocked = False
        self._match()

    def _match(self):
        check(not self._blocked,"route quarantined")
        rows = self._receipt.execute("SELECT slot,store,revision,digest FROM latest").fetchall()
        if rows!=[(1,self._broker.log.store,*self._broker.head)]:
            self._blocked = True
            raise ValueError("control receipt mismatch")

    def allowed(self,actor,document):
        with self._broker.lock:
            self._match()
            return self._broker.request(actor,document)

    def withdraw(self, *, _test_boundary=lambda stage: None):
        return self._commit(self._broker.withdraw, _test_boundary)

    def _commit(self, change, _test_boundary):
        with self._broker.lock:
            self._match()
            old = self._broker.head
            self._blocked = True
            _test_boundary("before-policy")
            head = change()
            _test_boundary("policy-durable")
            with self._receipt as db:
                db.execute("BEGIN IMMEDIATE")
                result = db.execute("""UPDATE latest SET revision=?,digest=?
                         WHERE slot=1 AND store=? AND revision=? AND digest=?""",
                         (*head,self._broker.log.store,*old))
                check(result.rowcount==1 and head[0]==old[0]+1,"receipt conflict")
                _test_boundary("receipt-in-flight")
            _test_boundary("receipt-durable")
            self._blocked = False
            self._match()
            return head

    @property
    def revision(self):
        with self._broker.lock:
            self._match()
            return self._broker.head[0]


@contextmanager
def witnessed_control(journal, receipt, tables, *, create=False):
    check(Path(journal).resolve()!=Path(receipt).resolve(),"receipt must be separate")
    with closing(GateBroker(journal,tables,create=create)) as broker:
        with closing(open_receipt(receipt,create)) as db:
            if create:
                db.execute("INSERT INTO latest VALUES(1,?,?,?)",(broker.log.store,*broker.head))
            yield WitnessedControl(broker,db)
