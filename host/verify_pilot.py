"""Independently check the pinned pilot worker against hand-derived permissions."""

from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter


ROOT = Path(__file__).resolve().parents[1]
PIN = "94fa66065393498b3996cb6f25c6bdcdb73759dd"
BATCH = "gate-" + "0" * 24
DEMO_NATIVE = ROOT / "work" / "demo-native"
DEMO_PINS = {
    "awig-n03.dll": "2ff4606ce42522c9517e598f2fe6e57046d460eec9bb8829a0f0981c0e5a8e85",
    "n03.json": "cb8fdc47f88e912e4ccb74aa9d6394a58488613a67777cf317d10dcb08eddc1f",
}
WORKER = "tests/abi/n03_windows.py"
FIXTURES = ("editor-allowed", "reviewer-refused", "stale-after-retirement", "editor-retired")
DOCUMENTS = ("document", "document1", "document2", "document3", "document4", "document5",
             "document6", "document7", "document8", "document9")

# The inherited North bounds leave 0,1,8,9 and the South bounds leave 4,5,6,8,9.
# Output 8 needs source 0, while 9 needs both 8 and source 4. No actor in these
# two tenants can see both private inputs. Apply each category/agent/task limit.
ALLOWED = {
    "editor": ((0, 1, 8), (0, 8)),
    "editor1": ((1,), ()),
    "editor2": ((0, 8), (0, 8)),
    "editor3": ((0,), (0,)),
    "editor4": ((0, 1, 8), (0, 8)),
    "reviewer": ((4, 5, 6), (4, 5, 6)),
    "reviewer1": ((5, 6), (5, 6)),
    "reviewer2": ((4, 6), (4, 6)),
    "reviewer3": ((4, 6), (4, 6)),
    "reviewer4": ((4, 5, 6), (4, 5, 6)),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def demo_files():
    contents = {}
    for name, digest in DEMO_PINS.items():
        data = (DEMO_NATIVE / name).read_bytes()
        require(sha256(data).hexdigest() == digest, f"unexpected demo native asset: {name}")
        contents[name] = data
    return contents


def fixture_results(stdout):
    rows = re.findall(r"^MATCH Windows ([a-z-]+) verdict (\d+) cite (\d+) frame \+ rebuilt index$",
                      stdout, re.MULTILINE)
    require(len(rows) == len(FIXTURES) and {row[0] for row in rows} == set(FIXTURES),
            "missing or duplicate native fixture result")
    results = []
    for name, verdict, cite in rows:
        data = (ROOT / "fixtures/v1" / name / "case.json").read_bytes()
        record = json.loads(data)
        act, = record["expected"]["call"]["acts"]
        require(record["case_id"] == name and (int(verdict), int(cite)) == (act["verdict"], act["cite"]),
                f"frozen fixture mismatch for {name}")
        results.append(dict(case=name, verdict=int(verdict), cite=int(cite), fixture_sha256=sha256(data).hexdigest()))
    return results


def grid_results(stdout):
    marker, = re.findall(r"^AWIG_RECEIPTS=([A-Za-z0-9+/=]+)$", stdout, re.MULTILINE)
    raw = b64decode(marker, validate=True)
    receipt = json.loads(raw)
    require((receipt["schema"], receipt["pin"], receipt["batch"], receipt["actors"], receipt["documents"]) ==
            ("awig.windows-bridge/1", PIN, BATCH, list(ALLOWED), list(DOCUMENTS)), "unexpected receipt identity")
    require(len(receipt["grids"]) == len(receipt["profiles"]) == 2, "wrong native snapshot count")
    before, after = receipt["profiles"]
    replacement = dict(before, categories=[before["categories"][0] & ~(1 << 1), *before["categories"][1:]])
    require(after != before and after == replacement, "unexpected profile change")
    output = []
    for n, grid in enumerate(receipt["grids"]):
        require(re.fullmatch(r"[01]{100}", grid), "invalid grid encoding")
        observed = {actor: [j for j, bit in enumerate(grid[i*10:(i+1)*10]) if bit == "1"]
                    for i, actor in enumerate(ALLOWED)}
        expected = {actor: list(bits[n]) for actor, bits in ALLOWED.items()}
        require(observed == expected, f"hand-derived permissions disagree for snapshot {n}")
        output.append(dict(snapshot=("initial", "withdrawn")[n], grid=grid, allowed=grid.count("1"),
                           refused=grid.count("0"), allowed_documents=observed))
    return output, sha256(raw).hexdigest()


def run():
    require(sys.platform == "win32", "requires the Windows host")
    contents = demo_files()
    work = ROOT / "work"
    require(work.resolve() == work, "unexpected work root")
    with TemporaryDirectory(dir=work, prefix="verify-native-pilot-") as folder:
        native = Path(folder) / "N03" / BATCH
        native.mkdir(parents=True)
        binary = native / "awig-n03.dll"
        binary.write_bytes(contents["awig-n03.dll"])
        metadata = contents["n03.json"]
        binary.with_name("n03.json").write_bytes(metadata)
        fixture_digest = sha256(metadata).hexdigest()
        worker = ROOT / WORKER
        start = perf_counter()
        result = subprocess.run([sys.executable, "-I", "-B", str(worker), str(binary), fixture_digest],
                                cwd=ROOT, capture_output=True, text=True, timeout=45, check=True)
        elapsed = (perf_counter() - start) * 1000
        require(not result.stderr, "worker emitted diagnostics")
        require("PASS Windows virtual unwind 10286 instruction boundaries 362 ranges" in result.stdout.splitlines(),
                "worker did not finish unwind checks")
        require("PASS 11 Windows adapter refusals" in result.stdout.splitlines(), "worker adapter checks missing")
        fixtures = fixture_results(result.stdout)
        grids, receipt_digest = grid_results(result.stdout)
    return dict(schema="awig.independent-pilot/1", source_pin=PIN,
                worker_sha256=sha256(worker.read_bytes()).hexdigest(),
                dll_sha256=sha256(contents["awig-n03.dll"]).hexdigest(),
                packed_fixture_sha256=fixture_digest, receipt_sha256=receipt_digest,
                environment="same Windows host", worker_elapsed_ms=round(elapsed, 3),
                native_files_verified=len(contents), frozen_fixtures=fixtures, grids=grids,
                comparison="Matrix checked against hand-derived document indices. Fixture verdicts and citations checked against local frozen cases.",
                worker_checks=[line for line in result.stdout.splitlines() if line.startswith("PASS ")])


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
