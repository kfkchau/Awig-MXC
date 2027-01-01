"""Rebuild and verify the pinned Win64 demo artifacts from this checkout."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
SEED = ROOT / "awig-seed"
REVISION = "94fa66065393498b3996cb6f25c6bdcdb73759dd"
SOURCE_MANIFEST = "6e79a7a1f0cc27134c54d39061ee2cb5901baa53c4f221daf19501e0e554fe5e"
# An independent pin for the original synthetic inputs and outputs, excluding generated PE data.
ORACLE = "6f895cddbe707574ad947e0601a9bfb0a1b315e28428e9ac7c55f7ca87ae6ab5"
CALL_LAYOUT = {
    "AW_AP_FR_NEXT": 16, "AW_AP_FR_RESULT": 120, "AW_CL_FR_BYTES": 512,
    "CL_FR_NACTS": 464, "CL_FR_ACTS": 472, "CL_FR_DONE": 480, "CL_FR_STOP": 488,
    "CL_FR_LAIDALL": 496, "CL_FR_OBYTES": 504, "CL_ACT_BYTES": 136,
    "CA_AT": 56, "CA_RET": 64, "CA_VERDICT": 72, "CA_CITE": 80, "CA_BY": 88,
    "CA_AXIS": 96, "CA_LAID": 104, "CA_WHY": 112, "CA_WHICH": 120, "CA_FIRST": 128,
    "CL_NOT_ASKED": 0xFFFFFFFE,
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_input(path, digest):
    data = path.read_bytes()
    require(sha256(data).hexdigest() == digest, f"unexpected input: {path.name}")
    return data


def exact(path, expected):
    data = path.read_bytes()
    require(data == expected, f"{path.name} differs from the packaged pin")
    print(f"PASS {path.name}: {len(data)} bytes, SHA-256 {sha256(data).hexdigest()}")


def symbols(run, image):
    return {name: int(address, 16)
            for line in run("nm", "--defined-only", image).splitlines()
            if len(line.split()) == 3 for address, kind, name in [line.split()]}


def build_images(fixtures, client):
    from core_link import assemble, run
    from win64_link import export

    verify_input(SEED / "SHA256SUMS", SOURCE_MANIFEST)
    subprocess.run(["sha256sum", "--check", "--quiet", "SHA256SUMS"], cwd=SEED, check=True)
    core = SEED / "src"
    payload = {key: fixtures[key] for key in ("cases", "result", "snapshots")}
    oracle = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    require(sha256(oracle).hexdigest() == ORACLE, "original synthetic frame oracle changed")

    assemble(core)
    offsets = symbols(run, "call.o")
    for field, value in CALL_LAYOUT.items():
        require(offsets.get(field) == value, f"unexpected native call layout: {field}")
    fields = dict(CALL_LAYOUT, INDEX_A=219, INDEX_B=222)
    Path("n03_layout.h").write_text(
        "".join(f"#define {name} {value}\n" for name, value in fields.items()), encoding="ascii"
    )
    meta = export("n03", ("awig_n03_index", "awig_n03_call"),
                  ("aw_call", "aw_index_rows"), payload, core=core, revision=REVISION)
    Path("n03.json").write_bytes(meta)
    meta = export("n05", ("awig_n05_open",), ("awig_mxc_open_synthetic",), {},
                  core=core, revision=REVISION)
    Path("n05.json").write_bytes(meta)

    if client:
        command = ["x86_64-w64-mingw32-gcc-posix", "-std=c11", "-Wall", "-Wextra",
                   "-Werror", "-Os", "-s", "-Wl,--no-insert-timestamp", "-Wl,--nxcompat",
                   "-Wl,--dynamicbase", "-o", "awig-client-01.exe",
                   ROOT / "host/v01/client.c", "-lbcrypt"]
        subprocess.run(command, check=True)


def rebuild(output, client):
    lock = json.loads((ROOT / "dependencies.lock.json").read_bytes())
    demo = lock["demo"]
    require(lock["core"]["source_revision"] == demo["source_revision"] == REVISION,
            "unexpected public Seed revision")
    frame_data = verify_input(ROOT / demo["frames"], demo["frames_sha256"])
    bundle = verify_input(ROOT / demo["member"], demo["sha256"])
    pins = {"n03.json": frame_data}
    with ZipFile(BytesIO(bundle)) as archive:
        pins.update({
            "n03.dll": archive.read("native/awig-n03.dll"),
            "n05.dll": archive.read("native/awig-n05.dll"),
            "n05.json": archive.read("native/n05.json"),
        })
        client_pin = archive.read("client/awig-client-01.exe")
    require(sha256(client_pin).hexdigest() == lock["validation"]["client_sha256"],
            "unexpected demo client digest")
    if client:
        pins["awig-client-01.exe"] = client_pin

    original = Path.cwd()
    with TemporaryDirectory(prefix="awig-win64-") as temporary:
        try:
            os.chdir(temporary)
            build_images(json.loads(frame_data), client)
            for name, data in pins.items():
                exact(Path(name), data)
            print("PASS both Windows native sidecars match the packaged pins")
            if output is not None:
                output.mkdir()
                for name in pins:
                    target = "awig-" + name if name.endswith(".dll") else name
                    shutil.copyfile(name, output / target)
        finally:
            os.chdir(original)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", action="store_true", help="also rebuild the MinGW test client")
    parser.add_argument("--output", type=Path, help="optionally save the verified files to a new directory")
    args = parser.parse_args()
    if args.client and shutil.which("x86_64-w64-mingw32-gcc-posix") is None:
        parser.error("--client requires x86_64-w64-mingw32-gcc-posix")
    output = args.output.resolve() if args.output else None
    if output is not None and output.exists():
        parser.error("--output must name a new directory")
    rebuild(output, args.client)


if __name__ == "__main__":
    main()
