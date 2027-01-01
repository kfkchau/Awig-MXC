"""Exactly two disposable snapshots, host-selected roles and full native grids."""
from base64 import b64decode
from dataclasses import asdict
from hashlib import sha256
import json
import re

from delegated_regions import ACTORS, DOCUMENTS, expected_grid
from personal_panel import CategoryRef, demo
from receipt_contract import check


def profiles():
    view = demo("north")
    return view.profile, view.set_permission(CategoryRef("north", 0), "document1", False).profile


def packet(pin, batch, grids):
    obj = dict(schema="awig.windows-bridge/1", pin=pin, batch=batch, actors=ACTORS,
               documents=DOCUMENTS, profiles=[asdict(p) for p in profiles()], grids=grids)
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")


def verify(encoded, pin, batch, digest):
    check(len(encoded) < 20000 and re.fullmatch("[a-f0-9]{40}", pin) and
          re.fullmatch("gate-[a-f0-9]{24}", batch), "invalid proof envelope")
    data = b64decode(encoded, validate=True)
    check(sha256(data).hexdigest() == digest, "damaged proof")
    snapshots = profiles()
    check(data == packet(pin, batch, [expected_grid(p) for p in snapshots]), "unexpected proof")
    return dict(zip(snapshots, json.loads(data)["grids"], strict=True))


def decision(tables, profile, actor, document):
    check(profile in tables, "no verified snapshot")
    bit = ACTORS.index(actor)*len(DOCUMENTS) + DOCUMENTS.index(document)
    return tables[profile][bit] == "1"
