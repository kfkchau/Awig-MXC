"""Private test interface between the checked gate runner and one Windows host.
Metadata binds each request to one known synthetic snapshot. No filenames on wire.
"""
import base64
from dataclasses import dataclass
from hashlib import sha256
import json
import re
import struct

from w2_compare import compare

ACTIVE = "adb4359052e5c41517afe0a65e7783a5389053768e868f25e8eb755f1f2ea43e"
RETIRED = "4f818468986eb01cef7eb7fabf0320b43fba99fe68ce5392e2c534da09dc558b"
GRID = "d910d25c403d0f2cf76bc04479ebe5343c67ed50313488859842266ffbe7bbda"
MATRIX = "71cfaafb86c5f6aaf36e62a3246256845dd1653beeb74dea2bb92a5ef8cdd32f"
MAX_ENCODED = 131072


@dataclass(frozen=True)
class Job:
    name: str
    actor: str
    document: str
    snapshot: str
    position: int
    prepared: int


FOCUSED = (
    Job("editor-allowed", "editor", "document", ACTIVE, 63, 63),
    Job("reviewer-refused", "reviewer", "document", ACTIVE, 63, 63),
    Job("stale-after-retirement", "editor", "document", RETIRED, 64, 63),
    Job("editor-retired", "editor", "document", RETIRED, 64, 64),
    *(Job(f"grid-{i}-{j}", actor, obj, GRID, 94, 94)
      for i, actor in enumerate(("editor", "reviewer"))
      for j, obj in enumerate(("document", "document2"))),
)
ACTORS = tuple(role + (str(n) if n else "") for role in ("editor", "reviewer") for n in range(5))
DOCUMENTS = tuple("document" + (str(n) if n else "") for n in range(10))
JOBS = FOCUSED + tuple(
    Job(f"matrix-{i}-{j}", actor, doc, MATRIX, 108, 108)
    for i, actor in enumerate(ACTORS) for j, doc in enumerate(DOCUMENTS))

# Reviewed birth positions in the named fixtures. These identify things,
# never who wins. The last 116 bytes carry the fixed v1 detail and timestamps.
ACTOR_IDS = dict(zip(ACTORS, (38, 63, 66, 69, 72, 39, 75, 77, 79, 81), strict=True))
DOCUMENT_IDS = dict(zip(DOCUMENTS, (34, 83, 86, 89, 92, 95, 98, 101, 104, 106), strict=True))
TAIL = "210eac56db982837ae3a10c734e97e3e3daf1a76e78714a4d99bf1604234812e"


@dataclass(frozen=True)
class Decision:
    job: Job
    outcome: str
    citation: int
    row: bytes
    piece: bytes


def check(value, error):
    if not value:
        raise ValueError(error)


def term(number):
    digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    result = ""
    while number > 0:
        number, digit = divmod(number, len(digits))
        result = digits[digit] + result
    return "z." + result


def verify_row(job, citation, data, binary):
    doc = 60 if job.snapshot == GRID and job.document == "document2" else DOCUMENT_IDS[job.document]
    ids = (ACTOR_IDS[job.actor], 4, doc, 35, citation)
    check(struct.unpack_from("<5I", binary) == ids and sha256(binary[20:]).hexdigest() == TAIL,
          "wrong binary row for launch")
    words = list(map(term, ids))
    words[3] += ":NS"
    expected = " ".join(words + ["1A8ska0000000"] * 3).encode("ascii")
    check(data == expected, "wrong text row for launch")


def decode_one(job, item):
    check(type(item) is dict, "bad result")
    call = item.get("call")
    check(type(call) is dict and type(call.get("acts")) is list and len(call["acts"]) == 1,
          "expected a single act")
    act = call["acts"][0]
    check(type(act) is dict, "bad act")
    verdict, cite = act.get("verdict"), act.get("cite")
    check(type(verdict) is int and type(cite) is int, "invalid response words")
    stale = job.prepared != job.position
    check((stale and verdict == 0 and cite == 0) or
          (not stale and verdict == 2 and cite == 29) or
          (not stale and verdict == 1 and cite in ({70, 88} if job.snapshot == GRID else {57})),
          "unsupported or inconsistent decision")
    written = int(verdict == 1)
    text, piece = item.get("text"), item.get("piece")
    check(type(text) is str and type(piece) is str, "missing output")
    if written:
        check(re.fullmatch("[0-9a-f]{2,512}", text) and re.fullmatch("[0-9a-f]{272}", piece),
              "invalid row encoding")
        data = bytes.fromhex(text)
        binary = bytes.fromhex(piece)
        check(re.fullmatch(rb"[A-Za-z0-9. :_-]+", data) and
              int.from_bytes(binary[16:20], "little") == cite, "invalid receipt or citation")
    else:
        check(not text and not piece, "non-permitted result carried a row")
        data = binary = b""
    expected_act = dict(at=str(0 if stale else job.position), ret=4294967294 if stale else 0,
                        verdict=verdict, cite=cite, by=0 if stale else 3, axis=0,
                        first=str(job.position if written else 0), laid=written, why=0, which=0)
    expected_call = dict(stop=3 if stale else 0, examined=int(not stale), rows_laid=written,
                         output_length=str(len(data)), acts=[expected_act])
    compare(dict(case=job.name, actor=job.actor, operation="CREATE-RELATIONSHIP",
                 object=job.document, target="workspace", before=job.snapshot,
                 next=job.position, prepared=job.prepared, after=job.position + written,
                 call=expected_call, text=text, piece=piece), item)
    if written:
        verify_row(job, cite, data, binary)
    return Decision(job, ("stale", "allow", "refuse")[verdict], cite, data, binary)


def decode(encoded, pin, batch, transport_digest):
    # The verifier passes its own digest over a private pipe. This catches
    # transfer errors. It is not a signature or a general client protocol.
    check(len(encoded) <= MAX_ENCODED and re.fullmatch("[0-9a-f]{40}", pin) and
          re.fullmatch("gate-[0-9a-f]{24}", batch), "unexpected receipt envelope")
    raw = base64.b64decode(encoded, validate=True)
    check(sha256(raw).hexdigest() == transport_digest, "transfer mismatch")
    payload = json.loads(raw.decode("ascii"))
    check(type(payload) is dict and type(payload.get("results")) is list, "bad envelope")
    check(json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() == raw,
          "noncanonical envelope")
    results = payload["results"]
    check(len(results) == len(JOBS), "incomplete batch")
    compare(dict(schema="awig.lab-receipts/1", revision=pin, batch=batch, results=results), payload)
    return tuple(decode_one(job, item) for job, item in zip(JOBS, results, strict=True))
