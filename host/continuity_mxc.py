"""Two concurrent MXC clients share one durable broker and separate reply directories."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, ExitStack
from hashlib import sha256
import json
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
from time import monotonic, sleep, perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"),str(ROOT/"tests/abi")]
from artifact_store import decode
from broker_mxc import BLOCK, RAW
from broker_profiles import verify
from trial_output import save_report
from launch_admission import Admission
from live_journal import digest
from mxc_trial import HASH, WORK, base_policy, cmd_path
from n05_windows import DIGEST, reader as open_reader
from receipt_contract import check
from reply_window import ReplyWindow
from report_broker import GateBroker
from verify_pilot import ALLOWED
from windows_runtime import access_denied_line, captured_trial, read_capture

SCHEDULE = {"clean": (0,0), "restricted": (0,1), "mixed": (1,0)}
ABSENT = b"ABSENT"


def checked_read(read, why=None):
    try:
        value = read()
    except ValueError as error:
        if why is None or str(error) != why:
            raise
        return BLOCK
    check(why is None, "prohibited read succeeded")
    return value


def script():
    lines = ["@echo off", *RAW]
    for k in range(1,7):
        lines.extend([fr'>"..\requests\q{k}" echo READY', f":wait{k}",
                      fr'if not exist "..\release\g{k}" goto wait{k}',
                      'set "val=ABSENT"',
                      fr'if exist "..\answers\a{k}" <"..\answers\a{k}" set /p "val="',
                      f"echo STEP{k}-%val%"])
        if k == 1:
            lines.append('set "kept=%val%"')
        if k == 2:
            lines.append(r'>"..\requests\product" echo OUT-%val%')
    lines.extend(["echo KEPT-%kept%", "echo DONE", "exit /b 0", ""])
    return "\r\n".join(lines).encode("ascii")


@contextmanager
def client(exe, root, private):
    root.mkdir()
    for name in ("private","local","driver","requests","answers","release"):
        (root/name).mkdir()
    (root/"private/source.txt").write_bytes(private+b"\r\n")
    (root/"driver/live.cmd").write_bytes(script())
    config = base_policy(root,[str(cmd_path()),"/d","/q","/v:off","/c","live.cmd"])
    config["filesystem"] = dict(readonlyPaths=[str(root/"driver"),str(root/"answers"),str(root/"release")],
                                deniedPaths=[str(root/"private")],readwritePaths=[str(root/"requests")])
    path = root/"policy.json"
    path.write_text(json.dumps(config), encoding="ascii")
    with captured_trial([str(exe),str(path)],cwd=root/"driver",stdin=subprocess.DEVNULL,
                        creationflags=subprocess.CREATE_NO_WINDOW) as launch:
        yield launch


def await_requests(roots, processes, k):
    end = monotonic()+8
    while not all((d/"requests"/f"q{k}").is_file() for d in roots):
        check(monotonic()<end and all(p.poll() is None for p in processes), "client stopped or timed out")
        sleep(.003)
    check(all(p.poll() is None for p in processes), "clients must overlap")


def verify_client(launch, expected):
    proc, output, diagnostics = launch
    proc.wait(timeout=18)
    out, err = read_capture(output), read_capture(diagnostics)
    lines = [b"DENIED",*[f"STEP{k}-".encode()+data for k,data in enumerate(expected,1)],
             b"KEPT-"+expected[0],b"DONE"]
    check(proc.returncode == 0 and err.splitlines() == [access_denied_line()] and
          out.splitlines() == lines, "client output or denial mismatch")


def expected_steps(actor, history, markers, payload):
    inputs = history if actor == "editor" else (0,0)
    grants = ALLOWED[actor][0]
    check(set(inputs) <= set(grants), "invalid scheduled reads")
    allowed = {0,8,*history} <= set(grants)
    return [*(markers[j] for j in inputs),payload if allowed else BLOCK,ABSENT,ABSENT,BLOCK]


def relay_product(root, broker, token, last):
    product = root/"requests/product"
    check(product.is_file() and not product.is_symlink() and product.stat().st_size == len(last)+6,
          "missing product")
    value = product.read_bytes()
    check(value == b"OUT-"+last+b"\r\n", "invalid product")
    # Only the bytes are supplied by the producer. The labels come from actual
    # broker deliveries to its job, including reads absent from the final output.
    first = broker.publish(token, value[:-2])
    relay = broker.start("editor4")
    try:
        return broker.copy_report(relay, first, "document8"), value[:-2]
    finally:
        broker.finish(relay)


def cycle(root, exe, store, tables, check_open, name, lock_test, source):
    roots = (root/"producer",root/"recipient")
    gate_roles = (41,42)
    wanted = [[], []]
    history = SCHEDULE[name]
    restricted = 1 in history
    with ExitStack() as stack:
        broker = stack.enter_context(closing(GateBroker(store,tables,create=True)))
        gate = Admission(broker,check_open)
        launches = [stack.enter_context(client(exe,d,source[1])) for d in roots]
        procs = [launch[0] for launch in launches]
        tokens = [gate.advance("load",role,proc) for role,proc in zip(gate_roles,procs)]
        answers = [d/"answers" for d in roots]
        replies = stack.enter_context(closing(ReplyWindow(broker,answers)))
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=2))

        def run(index, step, barrier):
            barrier.wait(timeout=4)
            def obtain():
                role, proc, token = gate_roles[index],procs[index],tokens[index]
                check(gate.bindings[role] == (proc,token) and proc.poll() is None
                      and check_open(role,gate.position,1)==1, "inactive launch")
                if step == 3:
                    why = "origin restricted" if index == 1 and restricted else None
                    return checked_read(lambda:broker.read_report(token,report,expected=payload),why)
                j = history[step-1] if index == 0 and step <= 2 else 0
                doc = ("document","document1")[j]
                why = "expired job" if step == 6 else None
                result = checked_read(lambda:broker.read(token,doc),why)
                if result == BLOCK:
                    return BLOCK
                check(result == "SYNTHETIC-"+doc, "mismatched source")
                return source[j]
            return replies.offer(index,step,obtain,ttl_ms=120 if step==4 else 5000)

        for k in range(1,7):
            await_requests(roots, procs, k)
            if k in (2,3,4):
                for i in (0,1):
                    replies.acknowledge(i,k-1)
            if k==3:
                report,payload = relay_product(roots[0],broker,tokens[0],source[history[1]])
            barrier = Barrier(2)
            tasks = [pool.submit(run,i,k,barrier) for i in (0,1)]
            values = [task.result(timeout=6) for task in tasks]
            if k==4:
                check(replies.await_empty(3), "expiry failed")
                check(sum(why=="timeout" for _,_,why in replies.retired)==2,"wrong expiry count")
            if k==5:
                # Hold an ordinary Windows read handle on one of our own synthetic
                # replies to test cleanup when a file cannot yet be retired.
                held = (answers[0]/"a5").open("rb") if lock_test else None
                try:
                    started = perf_counter()
                    head, confirmed = replies.withdraw()
                    commit_ms = (perf_counter()-started)*1000
                    check(head[0] == 2 and confirmed == (not lock_test), "wrong cleanup status")
                    if held:
                        check(held.read() == values[0]+b"\r\n", "open handle changed")
                        checked_read(lambda:broker.read(tokens[0],"document"),"expired job")
                        checked_read(lambda:replies.offer(1,6,lambda:source[0]),"cleanup pending")
                finally:
                    if held:
                        held.close()
                check(replies.await_empty(3), "withdrawal unconfirmed")
                cleanup_ms = (perf_counter()-started)*1000
            for i,d in enumerate(roots):
                wanted[i].append(ABSENT if k in (4,5) else values[i])
                (d/"release"/f"g{k}").touch()
        for i,launch in enumerate(launches):
            independent = expected_steps(("editor","editor2")[i],history,source,payload)
            check(wanted[i] == independent, "manual permission mismatch")
            verify_client(launch,wanted[i])
            replies.acknowledge(i,6)
            broker.finish(tokens[i])
        expected_retirements = {(i,k,{4:"timeout",5:"withdrawn"}.get(k,"acknowledged"))
                                for i in (0,1) for k in range(1,7)}
        check(not replies.pending and len(replies.retired)==12
              and set(replies.retired)==expected_retirements, "reply retirement mismatch")
        check(wanted[1][2] == (BLOCK if restricted else payload), "recipient decision")
        marker = (broker.log.store,broker.head,broker.log.heads["artifacts"])
    with closing(GateBroker(store,tables)) as restarted:
        item = decode(restarted.log.artifact_body(report))
        labels = {"document","document8"} | ({"document1"} if restricted else set())
        check(item.sources == labels and item.content == payload and item.actor == "editor4"
              and item.destination == "document8", "wrong persisted report lineage")
        check(marker==(restarted.log.store,restarted.head,restarted.log.heads["artifacts"]),
              "unexpected store or revision on restart")
        for actor in ("editor","editor2"):
            token = restarted.start(actor)
            why = "origin restricted" if restricted else None
            expected = BLOCK if restricted else payload
            check(checked_read(lambda:restarted.read_report(token,report),why)==expected, "restart report mismatch")
            checked_read(lambda:restarted.read(token,"document1"),"read refused")
            check(restarted.read(token,"document")=="SYNTHETIC-document", "unrelated grant lost")
    legend = {source[0]:"public",source[1]:"restricted",payload:"output",ABSENT:"absent",BLOCK:"withheld"}
    return dict(history=name, source_indexes=history, product_uses=history[1],
                observed=[[legend[value] for value in client_steps] for client_steps in wanted],
                labels=sorted(item.sources),retired=sorted(replies.retired),
                recipient="withheld" if restricted else "delivered", observed_steps=12,
                observed_absences=4, direct_denials=2, held_open=lock_test,
                cleanup_initially_confirmed=confirmed, cleanup_complete=True,
                commit_and_first_cleanup_ms=round(commit_ms,3), confirmed_ms=round(cleanup_ms,3),
                blocked_deletes=replies.blocked, retained_first_values=2,
                control_head=head[1], report_id=report, product_sha256=sha256(payload).hexdigest(),
                restart_checked=True)


def main():
    _, path, pin, batch, receipt = sys.argv
    exe = Path(path).resolve(strict=True)
    check(exe.name=="wxc-exec.exe" and sha256(exe.read_bytes()).hexdigest()==HASH, "wrong executor")
    check(WORK.resolve()==WORK and WORK.is_dir(), "unexpected workspace")
    tables = verify(sys.stdin.buffer.read(20001).decode("ascii").rstrip("\r\n"),pin,batch,receipt)
    check_open = open_reader(WORK/"demo-native/awig-n05.dll", DIGEST)
    rows, previous = [], "0"*64
    for hold in (False,True):
        source = tuple(b"SYN-"+secrets.token_hex(12).upper().encode() for _ in range(2))
        for name in SCHEDULE:
            # The coordinator reaps the job before retrying any deferred workspace cleanup.
            with TemporaryDirectory(dir=WORK,prefix="mxc-continuity-",ignore_cleanup_errors=True) as folder:
                root = Path(folder).resolve()
                check(root.parent==WORK and root.name.startswith("mxc-continuity-"), "wrong root")
                data = cycle(root,exe,root/"broker.db",tables,check_open,name,hold,source)
                previous = digest(batch,"continuity/2",len(rows)+1,previous,data)
                rows.append(dict(data,chain=previous))
                print("PASS",name,"open handle",hold,"recipient",data["recipient"],"restart verified",
                      file=sys.stderr,flush=True)
        check(rows[-3]["product_sha256"] == rows[-1]["product_sha256"] != rows[-2]["product_sha256"],
              "missing identical-content control")
    record = dict(schema="awig.continuity/2",pin=pin,receipt_sha256=receipt,executor_sha256=HASH,
                  lifetime_manifest=DIGEST,batch=batch,results=rows)
    output = save_report("continuity-"+batch,record)
    print("PASS",output.name,previous,"12 concurrent-client launches in 6 overlapping pairs",
          file=sys.stderr,flush=True)


if __name__ == "__main__":
    main()
