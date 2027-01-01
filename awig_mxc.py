"""Awig-MXC v0.1 terminal validation for fixed synthetic Windows workloads."""
import argparse
from base64 import b64encode
from contextlib import contextmanager
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import sysconfig
from tempfile import TemporaryDirectory
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "host"))
try:
    from windows_runtime import run_worker, system_directory
finally:
    sys.path.pop(0)

RELEASE = "Awig-MXC 0.1 (Release 1)"
LOCK = json.loads((ROOT/"dependencies.lock.json").read_text(encoding="utf-8"))
SHARED = ("artifact_store", "broker_profiles", "delegated_regions", "launch_admission",
          "live_journal", "mxc_trial", "personal_broker", "personal_panel",
          "receipt_contract", "report_broker", "verify_pilot", "w2_compare", "windows_runtime")
PREVIEW = ("broker_mxc", "continuity_mxc", "reply_window", "trial_output")
AUTHENTICATED = ("authenticated_trial", "external_receipt", "grant_control", "holder_trial",
                 "pipe_identity", "request_auth", "witnessed_control")
DEMO_NATIVE = "work/demo-native"
FIXTURES = ("editor-allowed", "reviewer-refused", "stale-after-retirement", "editor-retired")
DECISIONS = ["allowed", "unauthenticated", "policy refusal", "out of sequence",
             "allowed", "expired job"]


def checked_bytes(path, digest, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit+1)
    if len(raw)>limit or sha256(raw).hexdigest()!=digest:
        raise ValueError("unrecognized dependency bytes")
    return raw


def demo_inputs():
    pin = LOCK["demo"]
    return (
        checked_bytes(ROOT / pin["member"], pin["sha256"], 2**20),
        checked_bytes(ROOT / pin["frames"], pin["frames_sha256"], 2**20),
    )


def stage_assets(folder, archive, members):
    for source, target in members.items():
        asset = archive.getinfo(source)
        if asset.file_size > 2**22 or asset.is_dir():
            raise ValueError(f"unexpected asset {source}")
        destination = folder / target
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(archive.read(asset))


def prepare(folder, *, authenticated=False):
    raw, frames = demo_inputs()
    members = {
        **{f"native/{name}": f"{DEMO_NATIVE}/{name}"
           for name in ("awig-n03.dll", "awig-n05.dll", "n05.json")},
        **{f"fixtures/v1/{name}/case.json": f"fixtures/v1/{name}/case.json" for name in FIXTURES},
    }
    client = "client/awig-client-01.exe"
    with ZipFile(BytesIO(raw)) as archive:
        if sorted(archive.namelist()) != sorted([*members, client]):
            raise ValueError("unexpected demo bundle members")
        if authenticated:
            members[client] = "work/awig-client-01.exe"
        stage_assets(folder, archive, members)
    (folder / DEMO_NATIVE / "n03.json").write_bytes(frames)

    tools = folder / "tools"
    tools.mkdir()
    for module in (*SHARED, *(AUTHENTICATED if authenticated else PREVIEW)):
        name = f"{module}.py"
        (tools / name).write_bytes((ROOT / "host" / name).read_bytes())
    abi = folder / "tests" / "abi"
    abi.mkdir(parents=True)
    for name in ("n03_windows.py", "n05_windows.py"):
        (abi / name).write_bytes((ROOT / "tests" / "abi" / name).read_bytes())
    (folder / "evidence").mkdir()


def snapshot(folder):
    # The pinned worker verifies four native fixtures, both grids and unwind metadata.
    process = subprocess.run([sys.executable,"-I","-B",str(folder/"tools/verify_pilot.py")],
                             cwd=folder,capture_output=True,timeout=90,check=True)
    proof = json.loads(process.stdout)
    if (process.stderr or proof["source_pin"]!=LOCK["core"]["source_revision"] or
            len(proof["frozen_fixtures"])!=4 or [row["allowed"] for row in proof["grids"]]!=[22,19]):
        raise ValueError("unexpected native proof")
    return proof


def require_windows():
    if sysconfig.get_platform() != "win-amd64":
        raise ValueError("requires x64 Windows")


@contextmanager
def trial_workspace(prefix):
    workspace = TemporaryDirectory(prefix=prefix)
    try:
        yield Path(workspace.name).resolve()
    except BaseException as error:
        try:
            workspace.cleanup()
        except OSError as cleanup_error:
            error.add_note(f"Trial workspace cleanup: {cleanup_error}")
        raise
    else:
        workspace.cleanup()


def executor_bytes(path):
    exe = path.resolve(strict=True)
    if exe.name != "wxc-exec.exe":
        raise ValueError("unexpected Microsoft executor name")
    checked_bytes(exe, LOCK["mxc"]["member_sha256"], 14_000_000)
    return exe


def verify_executor(path):
    exe = executor_bytes(path)
    # Windows PowerShell must discover its own built-in modules after launch from PS7.
    environment = {key: value for key, value in os.environ.items() if key.upper() != "PSMODULEPATH"}
    shell = system_directory() / "WindowsPowerShell/v1.0/powershell.exe"
    subprocess.run([str(shell),
                    "-NoProfile", "-NonInteractive", "-File", str(ROOT / "Assert-Mxc.ps1"),
                    "-Executor", str(exe)], check=True, timeout=60, env=environment, stdout=sys.stderr)
    return exe


def run(executor=None):
    require_windows()
    with trial_workspace("awig-preview-") as folder:
        prepare(folder)
        proof = snapshot(folder)
        print("PASS native core, 4 fixtures and 200 decisions",proof["receipt_sha256"],
              file=sys.stdout if executor is None else sys.stderr,flush=True)
        if executor is None:
            return None
        exe = verify_executor(executor)
        sys.path.insert(0,str(folder/"tools"))
        try:
            from broker_profiles import packet
            pin = proof["source_pin"]
            grids = [row["grid"] for row in proof["grids"]]
            if sha256(packet(pin,"gate-"+"0"*24,grids)).hexdigest()!=proof["receipt_sha256"]:
                raise ValueError("unbound native results")
            batch = "gate-"+secrets.token_hex(12)
            raw = packet(pin,batch,grids)
        finally:
            sys.path.pop(0)
        run_worker(folder/"tools/continuity_mxc.py", (str(exe), pin, batch, sha256(raw).hexdigest()),
                   cwd=folder, payload=b64encode(raw), timeout=240)
        result = json.loads((folder/"evidence/lite"/("continuity-"+batch+".json")).read_bytes())
        if (result["schema"]!="awig.continuity/2" or result["pin"]!=pin or
                result["receipt_sha256"]!=sha256(raw).hexdigest() or result["batch"]!=batch or
                len(result["results"])!=6):
            raise ValueError("unexpected trial report")
        return result


def run_lifetime_proof():
    require_windows()
    with trial_workspace("awig-lifetime-") as folder:
        prepare(folder)
        dll = folder / DEMO_NATIVE / "awig-n05.dll"
        digest = sha256(dll.with_name("n05.json").read_bytes()).hexdigest()
        output = run_worker(folder / "tests/abi/n05_windows.py", (str(dll), digest), cwd=folder, timeout=90)
        print(output.decode("ascii").replace("\r\n", "\n"), end="", flush=True)


def verify_validation_report(report, connected):
    expected_peers = [("direct", "direct parent")]
    if connected:
        expected_peers.append(("mxc", "executor parent"))
    expected_executor = LOCK["mxc"]["member_sha256"] if connected else None
    lock = LOCK["validation"]
    if (report.get("schema") != lock["result_schema"]
            or report.get("executor") != expected_executor
            or report.get("client") != lock["client_sha256"]
            or report.get("pilot") != lock["pilot_receipt_sha256"]):
        raise ValueError("unexpected authenticated fixture report")
    observations = report.get("observations", [])
    actual_peers = [(row.get("mode"), row.get("lineage")) for row in observations]
    if actual_peers != expected_peers:
        raise ValueError("unexpected authenticated fixture peers")
    for row in observations:
        if (row.get("decisions") != DECISIONS or row.get("initial") != "denied"
                or (row.get("grant_reopened"), row.get("withdrawal_reopened")) != (2, 3)
                or (row.get("authenticated"), row.get("verified_replies")) != (4, 4)
                or row.get("retired") is not True):
            raise ValueError("unexpected authenticated fixture outcomes")


def run_validation(executor=None):
    require_windows()
    with trial_workspace("awig-validation-") as folder:
        prepare(folder, authenticated=True)
        args = (str(verify_executor(executor)),) if executor is not None else ()
        output = run_worker(folder / "tools/authenticated_trial.py", args, cwd=folder, timeout=120)
        report = json.loads(output)
        verify_validation_report(report, executor is not None)
        return report


def dependency_status(executor):
    status = {"release": RELEASE, "windows_x64": sysconfig.get_platform() == "win-amd64",
              "python": sys.version.split()[0], "seed_revision": LOCK["core"]["source_revision"]}
    if executor is not None:
        executor_bytes(executor)
    status["mxc"] = {"member": LOCK["mxc"]["member"], "version": LOCK["mxc"]["version"],
                     "status": "digest verified" if executor is not None else "not supplied",
                     "runtime_checks": "Microsoft Authenticode and native backend"}
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=RELEASE)
    parser.add_argument("--check", action="store_true", help="show availability and check supplied digests without running either fixture")
    demos = parser.add_mutually_exclusive_group()
    demos.add_argument("--demo", action="store_true", help="run the bundled authenticated trial")
    demos.add_argument("--demo-core", action="store_true", help="run the bundled native proof or continuity trial")
    demos.add_argument("--demo-n05", action="store_true", help="run the Windows lifetime reader and retirement proof")
    parser.add_argument("--executor", type=Path, help="pinned Microsoft x64 wxc-exec.exe for live MXC")
    parser.add_argument("--output", type=Path, help="write a new JSON report")
    args = parser.parse_args()
    if args.demo_n05 and args.executor is not None:
        parser.error("--demo-n05 runs directly and does not accept --executor")
    if args.check:
        if args.output is not None:
            parser.error("--check prints dependency status to the terminal")
        status = dependency_status(args.executor)
        if args.demo or args.demo_core or args.demo_n05:
            demo_inputs()
            status["demo"] = "digest verified"
        else:
            pin = LOCK["demo"]
            bundled = all((ROOT / pin[key]).is_file() for key in ("member", "frames"))
            status["demo"] = "bundled" if bundled else "missing"
        print(json.dumps(status, indent=2))
        return
    if not (args.demo or args.demo_core or args.demo_n05):
        parser.error("choose --demo, --demo-core or --demo-n05, or use --check for dependency status")
    if args.output and (args.output.exists() or (not args.demo and args.executor is None)):
        parser.error("--output needs a new path and a trial that produces a report")
    if args.demo_n05:
        run_lifetime_proof()
        return
    result = run_validation(args.executor) if args.demo else run(args.executor)
    if result is not None:
        report = json.dumps(result, sort_keys=True, indent=2)
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n") as stream:
                print(report, file=stream)
        else:
            print(report)


if __name__=="__main__":
    main()
