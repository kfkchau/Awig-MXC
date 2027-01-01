"""N05. Test the assembly open reader separately from process identity."""
from contextlib import closing, contextmanager
import ctypes as c
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/"tests/abi"),str(ROOT/"tools")]
from n03_windows import DWORD, PIN, require, walk
from broker_profiles import profiles
from launch_admission import Admission
from report_broker import GateBroker
from verify_pilot import run as verify_worker
from windows_runtime import trial_process

DIGEST = "252e40aba6521fb7558c883fbed9ea9ed916a610a9be5210a25945676729c9b0"
IMAGE = "ad022148bcfcd1f9167038d0ed0f56ed0aa70d9d734e2a8380d5bea278865a97"


def reader(path, digest):
    dll = Path(path).resolve(strict=True)
    parts = dll.relative_to(ROOT).parts
    require(sys.platform == "win32" and c.sizeof(c.c_void_p) == 8 and
            parts == ("work", "demo-native", "awig-n05.dll"), "wrong worker location")
    raw = dll.with_name("n05.json").read_bytes()
    require(sha256(raw).hexdigest() == digest.lower() == DIGEST, "unexpected metadata")
    meta = json.loads(raw)
    require(meta["pin"] == PIN and meta["sha256"] == IMAGE == sha256(dll.read_bytes()).hexdigest(),
            "unexpected lifetime reader")
    lib = c.WinDLL(str(dll))
    walk(lib,meta,expected_boundaries=41)
    check_open = lib.awig_n05_open
    check_open.argtypes, check_open.restype = [DWORD,DWORD,DWORD],DWORD
    return check_open


def compare(check_open):
    # Columns are the state after zero through eight recorded events.
    expected = {0:"000000000", 41:"011010011", 42:"001111000", 43:"000000000"}
    tested = 0
    for program,bits in expected.items():
        for at in range(11):
            for known in (0,1,2):
                value = int(bits[at-1]) if known == 1 and 1 <= at <= 9 else 0
                require(check_open(program,at,known) == value, f"program {program} at {at} info {known}")
                tested += 1
    print("PASS Windows open-reader comparisons",tested,flush=True)


@contextmanager
def process():
    # Each test child waits for one byte or a closed parent pipe. No application
    # data reaches it. Only the parent owns the Popen reference and session.
    with trial_process([sys.executable,"-I","-B","-c","import sys;sys.stdin.buffer.read(1)"],
                       stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                       creationflags=subprocess.CREATE_NO_WINDOW) as proc:
        try:
            yield proc
        finally:
            proc.stdin.close()
            require(proc.wait(timeout=10) == 0,"test child failed")


def exercise(check_open,broker):
    gate = Admission(broker,check_open)
    results = []
    with process() as first, process() as unrelated:
        initial = gate.advance("load",41,first)
        results.append(gate.request(41,first,initial))
        results.append(gate.request(41,first,initial,known=False))
        other = gate.advance("load",42,unrelated)
        results.append(gate.request(42,unrelated,other))
        results.append(gate.request(41,unrelated,initial))
        gate.advance("end",41)
        results.append(gate.request(41,first,initial))
        with process() as next_run:
            second = gate.advance("load",41,next_run)
            results.append(gate.request(41,first,initial))
            results.append(gate.request(41,next_run,initial))
            results.append(gate.request(41,next_run,second))
            gate.advance("shed",41)
            results.append(gate.request(41,next_run,second))
        gate.advance("end",42)
        results.append(gate.request(42,unrelated,other))
        with process() as third:
            previous = gate.advance("load",41,third)
            results.append(gate.request(41,third,previous))
            with process() as fourth:
                current = gate.advance("load",41,fourth)
                results.append(gate.request(41,third,previous))
                results.append(gate.request(41,fourth,previous))
                results.append(gate.request(41,fourth,current))
            results.append(gate.request(41,fourth,current))
    require(results == ["allowed","closed","policy refusal","wrong launch","closed",
                        "wrong launch","wrong launch","allowed","closed","closed","allowed",
                        "wrong launch","wrong launch","allowed","wrong launch"] and gate.checked == 5,
            "wrong lifetime checks "+str(results))
    return results


if __name__ == "__main__":
    check_open = reader(*sys.argv[1:])
    compare(check_open)
    receipt = verify_worker()
    tables = dict(zip(profiles(),(v["grid"] for v in receipt["grids"]),strict=True))
    with TemporaryDirectory(dir=ROOT/"work",prefix="n05-") as folder:
        with closing(GateBroker(Path(folder)/"store.db",tables,create=True)) as broker:
            result = exercise(check_open,broker)
    print("PASS 5 Windows children, 15 requests, 5 policy checks",json.dumps(result))
