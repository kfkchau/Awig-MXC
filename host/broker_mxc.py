"""Controlled Windows readers for before/after native decisions, labels and restarts.
Each MXC process owns one fixed test script and has no access to the input folder.
"""
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

sys.path.insert(0, str(Path(__file__).resolve().parent))
from broker_profiles import verify
from mxc_trial import HASH, WORK, base_policy, cmd_path
from report_broker import GateBroker
from receipt_contract import check
from windows_runtime import access_denied_line, captured_trial, read_capture

BLOCK = b"WITHHELD"
RAW = [r'set "raw=DENIED"', r'<"..\private\source.txt" set /p "raw="', "echo %raw%"]


def deliver(broker, token, value, *, report=None):
    """Only expected broker denials may become WITHHELD. Other failures stop the run."""
    try:
        if report is None:
            broker.read(token, "document1")
        else:
            value = broker.read_report(token, report, expected=value)
    except ValueError as err:
        if str(err) not in {"expired job", "origin restricted", "read refused"}:
            raise
        return BLOCK, str(err)
    return value, "allowed"


def probe_files():
    return [r'set "reply=ERROR"', r'<"..\answers\a1" set /p "reply="', "echo PRIOR-%reply%"]


def reader_step(k):
    return [fr'>"..\requests\q{k}" echo ASK', f":ready{k}",
            fr'if not exist "..\answers\a{k}" goto ready{k}',
            'set "reply=ERROR"', fr'<"..\answers\a{k}" set /p "reply="', "echo %reply%"]


def reader(exe, broker, inputs, respond, *, child=False):
    """No actor, path, message content or executable is supplied by a requester."""
    with TemporaryDirectory(prefix="mxc-live-", dir=WORK) as folder:
        root = Path(folder).resolve()
        check(root.parent == WORK and root.name.startswith("mxc-live-"), "unexpected workspace")
        for name in ("driver", "local", "private", "answers", "requests"):
            (root / name).mkdir()
        def script(name, lines):
            body = ["@echo off", *lines, "exit /b 0", ""]
            (root / "driver" / name).write_bytes("\r\n".join(body).encode("ascii"))
        source = root / "private" / "source.txt"
        rounds = len(inputs)
        source.write_bytes(inputs[0] + b"\r\n")
        lines = list(RAW)
        for k in range(1, rounds+1):
            if child and k == rounds:
                script("child.cmd", [*RAW, *reader_step(k)])
                lines.append(f'"{cmd_path()}" /d /q /v:off /c child.cmd')
            else:
                lines.extend(reader_step(k))
        if child:
            lines.extend(probe_files())
        script("reader.cmd", [*lines, "echo DONE"])
        config = base_policy(root, [str(cmd_path()), "/d", "/q", "/v:off", "/c", "reader.cmd"])
        config["filesystem"] = dict(readonlyPaths=[str(root/"driver"), str(root/"answers")],
                                    readwritePaths=[str(root/"requests")], deniedPaths=[str(root/"private")])
        policy = root / "reader.json"
        policy.write_text(json.dumps(config), encoding="ascii")
        deadline = monotonic()+12
        expected, answers = [b"DENIED"], []
        with captured_trial([str(exe), str(policy)], cwd=root/"driver", stdin=subprocess.DEVNULL,
                            creationflags=subprocess.CREATE_NO_WINDOW) as (proc, output, diagnostics):
            for k in range(1, rounds+1):
                request = root / "requests" / f"q{k}"
                while not request.is_file():
                    check(monotonic() < deadline and proc.poll() is None, "reader stopped before request")
                    sleep(.003)
                with broker.lock:
                    if k > 1:
                        source.write_bytes(inputs[k-1] + b"\r\n")
                    private = source.read_bytes()
                    check(private == inputs[k-1] + b"\r\n", "unexpected input bytes")
                    value = respond(k, private[:-2])
                    check(value and all(c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-" for c in value),
                          "unexpected synthetic answer")
                    temp = root / "answers" / "next"
                    temp.write_bytes(value + b"\r\n")
                    temp.rename(root / "answers" / f"a{k}")
                if child and k == rounds:
                    expected.append(b"DENIED")
                answers.append(value)
                expected.append(value)
            if child:
                expected.append(b"PRIOR-" + answers[0])
            expected.append(b"DONE")
            proc.wait(timeout=22)
            out, err = read_capture(output), read_capture(diagnostics)
        check(proc.returncode == 0 and out.splitlines() == expected, "unexpected process or reply bytes")
        check(err.splitlines() == [access_denied_line()] * (1+int(child)), "missing direct access denial")
        return [line for line in out.splitlines() if line not in (b"DENIED", b"DONE")
                and not line.startswith(b"PRIOR-")]


def flow(exe, broker):
    marker = b"DATA-" + secrets.token_hex(10).upper().encode()
    producer = broker.start("editor")
    relay = broker.start("editor4")
    limited = broker.start("editor2")
    no_destination = broker.start("editor1")
    def read_once(token, payload, outcome, report=None):
        def answer(_, data):
            value, status = deliver(broker, token, data, report=report)
            check(status == outcome, f"unexpected broker outcome {status}")
            return value
        result, = reader(exe, broker, [payload], answer)
        return result

    first = read_once(producer, marker, "allowed")
    report = broker.publish(producer, b"R1-"+first)
    forwarded = read_once(relay, b"R1-"+first, "allowed", report)
    second = broker.publish(relay, b"R2-"+forwarded)
    # The middle actor received the first report without opening the original.
    check(broker.request("editor2", "document"), "limited recipient lacks destination")
    check(read_once(limited, b"R2-"+forwarded, "origin restricted", second) == BLOCK, "label loss")
    # A different fresh editor has access to both source and destination.
    allowed = broker.start("editor")
    check(read_once(allowed, b"R2-"+forwarded, "allowed", second) == b"R2-R1-"+marker, "wrong output")
    # editor1 has the original but lacks the destination. Both constraints must hold.
    check(read_once(no_destination, b"R2-"+forwarded, "origin restricted", second) == BLOCK, "destination loss")
    try:
        deliver(broker, allowed, b"ALTERED", report=second)
    except ValueError as error:
        check(str(error) == "report substitution", "wrong substitution failure")
    else:
        raise ValueError("substituted content accepted")
    return second, b"R2-"+forwarded


def revoke(exe, broker, report, content):
    token = broker.start("editor")
    first = b"OLD-" + secrets.token_hex(10).upper().encode()
    future = b"NEW-" + secrets.token_hex(10).upper().encode()
    trace = []
    def response(k, data):
        if k == 1:
            value, why = deliver(broker, token, data)
        elif k == 2:
            check(broker.withdraw()[0] == 2, "wrong commit revision")
            value, why = deliver(broker, token, data)
        elif k == 3:
            value, why = deliver(broker, broker.start("editor"), data, report=report)
        else:
            value, why = deliver(broker, broker.start("editor"), data)
        trace.append(why)
        return value
    replies = reader(exe, broker, [first, future, content, future], response, child=True)
    check(trace == ["allowed", "expired job", "origin restricted", "read refused"] and
          replies == [first, BLOCK, BLOCK, BLOCK], "withdrawal did not hold")
    return trace


def main():
    exe = Path(sys.argv[1]).resolve(strict=True)
    check(exe.name == "wxc-exec.exe" and sha256(exe.read_bytes()).hexdigest() == HASH, "wrong executor")
    check(WORK.resolve() == WORK and WORK.is_dir(), "unexpected work root")
    tables = verify(sys.stdin.buffer.read(20001).decode("ascii").rstrip("\r\n"), *sys.argv[2:])
    print("PASS 200 native snapshot decisions verified for the two personal profiles", flush=True)
    for iteration in range(1, 4):
        with TemporaryDirectory(prefix="mxc-store-", dir=WORK) as folder:
            store = Path(folder)/"broker.db"
            with closing(GateBroker(store, tables, True)) as broker:
                report, content = flow(exe, broker)
            with closing(GateBroker(store, tables)) as broker:
                user = broker.start("editor")
                copied = broker.copy_report(user, report, "document8")
                check(reader(exe, broker, [content], lambda _, data: broker.preview(user, copied, 5))
                      == [content[:5]], "preview after restart")
                limited = broker.start("editor2")
                check(reader(exe, broker, [content], lambda _, data:
                             deliver(broker, limited, data, report=copied)[0]) == [BLOCK], "copy lost label")
                trace = revoke(exe, broker, copied, content)
                head = broker.head
            with closing(GateBroker(store, tables)) as recovered:
                check(recovered.head == head, "wrong policy after restart")
                actor = recovered.start("editor")
                def answer(_, data):
                    value, status = deliver(recovered, actor, data)
                    check(status == "read refused", "unexpected post-restart decision")
                    return value
                check(reader(exe, recovered, [b"NEW"], answer) == [BLOCK], "post-restart leak")
                check(reader(exe, recovered, [content], lambda _, data:
                             deliver(recovered, actor, data, report=copied)[0]) == [BLOCK], "copy leaked")
            print("PASS round", iteration, "two-hop label, substitution rejected, limited readers withheld, running reader",
                  trace, "old copy still readable, after restart refused", flush=True)
    print("PASS 30 Windows MXC readers, 3 children, 33 direct denials, 3 committed withdrawals,"
          " durable copy and preview, 6 broker restarts", flush=True)


if __name__ == "__main__":
    main()
