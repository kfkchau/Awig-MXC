"""Two fresh disposable file matrices. Use the signature-checking PowerShell launcher."""
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from time import perf_counter

from windows_runtime import access_denied_line, system_directory, windows_root

WORK = Path(__file__).resolve().parents[1] / "work"
HASH = "99d697f3a29b16432ed6e53b339302acb554cf7750526a9815416e4311bc1bb5"
N = 25
READ = ("read-a", "read-b")
WRITE = ("write-a", "write-b")


def cmd_path():
    return system_directory() / "cmd.exe"


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def fixture(root):
    for name in ("driver", *READ, *WRITE, "local"):
        (root / name).mkdir()
    batch = ["@echo off"]
    for i in range(N):
        for group in READ:
            value = f"read-{group}-{i}"
            (root / group / f"in{i}.txt").write_bytes((value + "\r\n").encode())
            batch.append(fr'type "..\{group}\in{i}.txt" || echo blocked-{group}-{i}')
        for group in WRITE:
            batch.append(fr'>"..\{group}\new{i}.txt" echo write-{group}-{i}')
    batch.extend(["echo DONE", "exit /b 0"])
    (root / "driver" / "trial.cmd").write_bytes(("\r\n".join(batch) + "\r\n").encode())


def environment(root):
    return {"SystemRoot": str(windows_root()), "ComSpec": str(cmd_path()),
            "LOCALAPPDATA": str(root / "local")}


def base_policy(root, args):
    return {
        "version": "1.0.0", "containment": "processcontainer",
        "fallback": {"allowDaclMutation": False},
        "process": {"commandLine": subprocess.list2cmdline(args),
                    "cwd": str(root / "driver"), "timeout": 15000,
                    "env": [f"{k}={v}" for k, v in environment(root).items()],
                    "inheritDefaultEnv": False},
        "ui": {"disable": True, "clipboard": "none", "injection": False},
        "network": {"egress": {"default": "deny"},
                    "ingress": {"default": "deny", "hostLoopback": "deny"}},
    }


def policy(root, args, allowed):
    config = base_policy(root, args)
    config["filesystem"] = {
        "readonlyPaths": [str(root / g) for g in ("driver", READ[allowed], WRITE[1-allowed])],
        "readwritePaths": [str(root / WRITE[allowed])],
        "deniedPaths": [str(root / READ[1-allowed])],
    }
    return config


def verify(root, output, allowed):
    expected = ["DONE"]
    for i in range(N):
        for group in READ:
            value = f"read-{group}-{i}"
            expected.append(f"blocked-{group}-{i}" if allowed is not None and group != READ[allowed] else value)
            path = root / group / f"in{i}.txt"
            require(path.read_bytes() == (value + "\r\n").encode(), "input changed")
        for group in WRITE:
            path = root / group / f"new{i}.txt"
            if allowed is not None and group != WRITE[allowed]:
                require(not path.exists(), f"unexpected write {path.name}")
            else:
                require(path.read_bytes() == f"write-{group}-{i}\r\n".encode(),
                        f"wrong output {path.name}")
    actual, wanted = Counter(output.decode("ascii").splitlines()), Counter(expected)
    require(actual == wanted, f"stdout mismatch missing={list((wanted-actual).keys())[:3]} "
            f"extra={list((actual-wanted).keys())[:3]}")
    return (sum(1 for line in actual if line.startswith("read-")),
            sum(len(list((root / g).glob("new*.txt"))) for g in WRITE))


def trial(exe, allowed):
    confined = allowed is not None
    with tempfile.TemporaryDirectory(dir=WORK, prefix="mxc-files-") as temp:
        root = Path(temp).resolve()
        require(root.parent == WORK and root.name.startswith("mxc-files-"), "unexpected temp root")
        fixture(root)
        cmd = [str(cmd_path()), "/d", "/q", "/v:off", "/c", "trial.cmd"]
        if confined:
            config = root / "policy.json"
            config.write_text(json.dumps(policy(root, cmd, allowed)), encoding="ascii")
            cmd = [str(exe), str(config)]
        t0 = perf_counter()
        proc = subprocess.run(cmd, cwd=root / "driver", stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25,
                              creationflags=subprocess.CREATE_NO_WINDOW,
                              env=environment(root) if not confined else None)
        elapsed = round((perf_counter() - t0) * 1000, 1)
        if proc.returncode or b"DONE" not in proc.stdout:
            raise RuntimeError(f"no complete workload, code={proc.returncode}, "
                               f"diagnostic={proc.stderr[:600]!r}, output={proc.stdout[:100]!r}")
        read, written = verify(root, proc.stdout, allowed)
        require((read, written) == ((N, N) if confined else (N*2, N*2)), "coverage")
        errors = Counter(line.strip() for line in proc.stderr.splitlines() if line.strip())
        require(errors == ({access_denied_line(): N*2} if confined else {}),
                f"unexpected diagnostics {str(errors)[:240]}")
        print("PASS", ("MXC-A", "MXC-B")[allowed] if confined else "Windows", "read", read, "written", written,
              "blocked reads", 2*N-read, "blocked writes", 2*N-written,
              "elapsed_ms", elapsed, "stderr lines", len(proc.stderr.splitlines()), flush=True)


def main():
    exe = Path(sys.argv[1]).resolve(strict=True)
    require(exe.name == "wxc-exec.exe" and sha256(exe.read_bytes()).hexdigest() == HASH,
            "wrong executor")
    require(os.name == "nt" and WORK.resolve() == WORK and WORK.is_dir(), "unexpected work root")
    for allowed in (None, 0, 1):
        trial(exe, allowed)


if __name__ == "__main__":
    main()
