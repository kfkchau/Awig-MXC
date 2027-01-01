"""Fixed v0.1 authenticated read channel. New keys and counters per launch, two host-selected roles."""
from dataclasses import dataclass, field
from hashlib import sha256
from hmac import compare_digest, digest
from struct import Struct
from threading import Lock

HEADER = Struct("<4sIIIII")
SIZE = HEADER.size + sha256().digest_size
DOCS = ("document", "document1")
STATUS = {"policy refusal":0, "allowed":1, "expired job":2}


@dataclass(frozen=True)
class Client:
    role: int
    pid: int
    key: bytes = field(repr=False)
    process: object = field(repr=False)
    job: object = field(repr=False)


def tag(key, data):
    return digest(key,data,"sha256")


class RequestChannel:
    """Consume one authenticated sequence number before asking the host gate."""
    def __init__(self,gate,clients):
        clients = tuple(clients)
        if (len(clients)!=2 or {c.role for c in clients}!={41,42}
                or any(type(c.key)!=bytes or len(c.key)!=32 or type(c.pid)!=int or c.pid<=0 or
                       c.process.pid!=c.pid for c in clients)
                or len({c.pid for c in clients})!=2 or compare_digest(clients[0].key,clients[1].key)):
            raise ValueError("invalid client registration")
        self._gate = gate
        self._clients = {c.role:c for c in clients}
        self._next = {c.role:1 for c in clients}
        self._lock = Lock()

    def close(self):
        with self._lock:
            self._clients.clear()

    def handle(self,frame):
        if type(frame)!=bytes or len(frame)!=SIZE:
            return "malformed",None
        body = frame[:HEADER.size]
        magic,role,pid,number,document,reserved = HEADER.unpack(body)
        with self._lock:
            c = self._clients.get(role)
            if not c or not compare_digest(tag(c.key,body),frame[HEADER.size:]):
                return "unauthenticated",None
            if magic!=b"AWQ1" or reserved or document>=len(DOCS) or number==0:
                return "malformed",None
            if c.pid!=pid or c.process.poll() is not None:
                return "wrong launch",None
            if self._next[role]!=number:
                return "out of sequence",None
            self._next[role]+=1
            with self._gate.broker.lock:
                decision = self._gate.request(role,c.process,c.job,document=DOCS[document])
                if decision not in STATUS or c.process.poll() is not None:
                    return "closed",None
                reply = HEADER.pack(b"AWR1",role,pid,number,document,STATUS[decision])
                return decision,reply+tag(c.key,reply)
