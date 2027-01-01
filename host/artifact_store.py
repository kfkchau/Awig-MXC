"""Durable synthetic report bytes and labels. The broker still authorizes delivery."""

from base64 import b64decode, b64encode
from dataclasses import dataclass
import json
import re

from delegated_regions import ACTORS, DOCUMENTS
from live_journal import encode


MAX_CONTENT = 4096
SCHEMA = "awig.lab-artifact/1"


@dataclass(frozen=True)
class Artifact:
    content: bytes
    sources: frozenset[str]
    destination: str
    actor: str
    head: tuple[int, str]


def valid_digest(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def event(head, actor, destination, sources, content):
    if (type(head) is not tuple or len(head) != 2 or type(head[0]) is not int or
        head[0] < 0 or not valid_digest(head[1])):
        raise ValueError("invalid control head")
    if type(actor) is not str or actor not in ACTORS or type(destination) is not str or destination not in DOCUMENTS:
        raise ValueError("unknown artifact actor or destination")
    if (type(sources) not in (set, frozenset, tuple, list) or len(sources) > len(DOCUMENTS) or
        any(type(source) is not str or source not in DOCUMENTS for source in sources)):
        raise ValueError("invalid artifact source labels")
    if type(content) is not bytes or not 0 < len(content) <= MAX_CONTENT:
        raise ValueError("invalid artifact content size or type")
    return dict(schema=SCHEMA, at=head, actor=actor, destination=destination,
                sources=sorted(set(sources) | {destination}), content=b64encode(content).decode("ascii"))


def decode(body):
    try:
        record = json.loads(body)
        head = tuple(record["at"])
        content = b64decode(record["content"], validate=True)
        actor, destination, sources = record["actor"], record["destination"], record["sources"]
        canonical = event(head, actor, destination, sources, content)
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("invalid artifact record") from error
    if encode(canonical) != body:
        raise ValueError("invalid artifact record")
    return Artifact(content, frozenset(sources), destination, actor, head)


class ArtifactStore:
    def __init__(self, journal):
        self._journal = journal
        seen = set()
        for key, body in journal.open_artifacts():
            if not valid_digest(key) or key in seen:
                raise ValueError("invalid or duplicate artifact identifier")
            seen.add(key)
            decode(body)

    def put(self, expected_head, actor, destination, sources, content):
        record = event(expected_head, actor, destination, sources, content)
        return self._journal.append_artifact(expected_head, record)

    def get(self, identifier):
        if not valid_digest(identifier):
            raise ValueError("invalid artifact identifier")
        return decode(self._journal.artifact_body(identifier))
