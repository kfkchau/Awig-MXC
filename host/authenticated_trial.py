"""Exercise role-bound MACs on one inherited transport with real Win64 N03/N05 and MXC."""
from contextlib import ExitStack, redirect_stdout
import ctypes as c
from ctypes import wintypes as w
from hashlib import sha256
import json
import msvcrt
from pathlib import Path
from secrets import token_bytes
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from time import sleep,monotonic

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests/abi")]
from holder_trial import holders, lineage
from mxc_trial import HASH, WORK, base_policy
from pipe_identity import signature, close
from receipt_contract import check
from grant_control import open_owner
from broker_profiles import profiles
from n05_windows import reader,DIGEST
from request_auth import Client,RequestChannel,SIZE
from windows_runtime import read_capture, trial_process
import verify_pilot

BINARY = WORK/"awig-client-01.exe"
CLIENT_SHA = "6fcfc8fdfe2660fe162a9c74291bcbfea95bfe9d662c4f423a637724aef429a6"
open_process = signature("OpenProcess",w.HANDLE,w.DWORD,w.BOOL,w.DWORD)
wait_process = signature("WaitForSingleObject",w.DWORD,w.HANDLE,w.DWORD)
times = signature("GetProcessTimes",w.BOOL,w.HANDLE,*([c.POINTER(w.FILETIME)]*4))
peek = signature("PeekNamedPipe",w.BOOL,w.HANDLE,w.LPVOID,w.DWORD,w.LPVOID,c.POINTER(w.DWORD),w.LPVOID)


class Peer:
    def __init__(self,stack,ident,root):
        self.pid,start=ident
        self.root=root
        self.handle=open_process(0x1000|0x100000,False,self.pid)
        check(self.handle,"missing live peer")
        stack.callback(close,self.handle)
        values=[w.FILETIME() for _ in range(4)]
        check(times(self.handle,*(c.byref(x) for x in values)),"cannot verify process creation")
        check((values[0].dwHighDateTime<<32 | values[0].dwLowDateTime)==start,"reused pid")

    def poll(self):
        if self.root.poll() is None and wait_process(self.handle,0)==258:
            return None
        return 1


def until(process,predicate,reason):
    end=monotonic()+11
    while not predicate():
        if process.poll() is not None or monotonic()>=end:
            raise RuntimeError(f"{reason}, exit {process.poll()}")
        sleep(.01)


def take(process, step):
    pipe=msvcrt.get_osfhandle(process.stdout.fileno())
    n=w.DWORD()
    def ready():
        if not peek(pipe,None,0,None,c.byref(n),None):
            raise OSError(f"cannot inspect request pipe at step {step}: Windows error {c.get_last_error()}")
        return n.value>=SIZE
    until(process,ready,f"no complete request at step {step}")
    frame=process.stdout.read(SIZE)
    check(len(frame)==SIZE,"short request")
    return frame


def check_output_closed(process):
    pipe=msvcrt.get_osfhandle(process.stdout.fileno())
    deadline=monotonic()+5
    remaining=w.DWORD()
    while peek(pipe,None,0,None,c.byref(remaining),None):
        check(not remaining.value,"unexpected client output")
        if monotonic()>=deadline:
            raise TimeoutError("test client output pipe stayed open after exit")
        sleep(.025)
    if c.get_last_error()!=109:  # ERROR_BROKEN_PIPE
        raise c.WinError(c.get_last_error())


def send(folder,name,payload):
    tmp=folder/"new"
    with tmp.open("xb") as stream:
        stream.write(payload)
    tmp.rename(folder/name)


def exercise(exe,tables,check_open):
    with ExitStack() as stack:
        # The coordinator reaps the job before retrying any deferred workspace cleanup.
        root=Path(stack.enter_context(TemporaryDirectory(dir=WORK,prefix="v01-live-",
                                                        ignore_cleanup_errors=True))).resolve()
        for name in ("driver","requests","answers","local"):
            (root/name).mkdir()
        answers=root/"answers"
        image=root/"driver/awig-client.exe"
        shutil.copyfile(BINARY,image)
        check(sha256(image.read_bytes()).hexdigest()==CLIENT_SHA,"unreviewed client")
        command=[str(image),"parent"]
        if exe:
            config=base_policy(root,command)
            config["process"]["timeout"]=30000
            config["filesystem"]=dict(readonlyPaths=[str(root/"driver"),str(answers)],
                                      readwritePaths=[str(root/"requests")],deniedPaths=[])
            (root/"policy.json").write_text(json.dumps(config),encoding="ascii")
            command=[str(exe),str(root/"policy.json")]
        state=root/"host-only"
        state.mkdir()
        retained=root/"retained.db"
        with open_owner(state,retained,tables,initialize=True) as writer:
            check(not writer.allowed("editor","document1"),"permission unexpectedly present")
            grant=writer.grant(writer.point)
            check(grant.revision==2,"grant failed")
        session=ExitStack()
        stack.enter_context(session)
        owner=session.enter_context(open_owner(state,retained,tables))
        check(owner.point==grant and owner.allowed("editor","document1"),"grant missing on reopen")
        check(not owner.allowed("editor2","document1"),"child authority expanded")
        gate=owner.clients(check_open)
        diagnostic = stack.enter_context(TemporaryFile())
        with trial_process(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=diagnostic,
                           bufsize=0,cwd=root/"driver",creationflags=subprocess.CREATE_NO_WINDOW) as proc:
            keys=(token_bytes(32),token_bytes(32))
            check(proc.stdin.write(b"".join(keys))==64,"bootstrap incomplete")
            proc.stdin.close()
            paths=[root/"requests"/(name+".live") for name in ("parent","child")]
            until(proc,lambda:all(p.is_file() for p in paths),"missing live client")
            peers=[holders(p) for p in paths]
            relation=lineage(proc,*peers,image)
            check(relation==("executor parent" if exe else "direct parent"),"wrong lineage "+relation)
            clients=[]
            for role,observed,key in zip((41,42),peers,keys,strict=True):
                ident,=observed
                peer=Peer(stack,ident,proc)
                clients.append(Client(role,peer.pid,key,peer,gate.advance("load",role,peer)))
            channel=RequestChannel(gate,clients)
            stack.callback(channel.close)
            send(answers,"go",b"1")
            results=[]
            for step,(name,expected) in enumerate((
                ("p1","allowed"),(None,"unauthenticated"),("c1","policy refusal"),
                (None,"out of sequence"),("c2","allowed"),("p2","expired job"))):
                frame=take(proc,step+1)
                verdict,reply=channel.handle(frame)
                check(verdict==expected and bool(reply)==bool(name),f"step {step+1}: {verdict}")
                results.append(verdict)
                if name=="c2":
                    withdrawal=owner.withdraw(grant)
                    check(withdrawal.revision==3,"withdrawal failed")
                if reply:
                    send(answers,name,reply)
            check(gate.checked==4,"invalid request reached the gate")
            check(proc.wait(timeout=13)==0,"client rejected a signed reply")
            check_output_closed(proc)
            check(not read_capture(diagnostic),"unexpected client diagnostics")
            check(all(client.process.poll() is not None for client in clients),"still live")
            check(channel.handle(frame)==("wrong launch",None),"exited client accepted")
            session.close()
            with open_owner(state,retained,tables) as recovered:
                check(recovered.point==withdrawal and not recovered.allowed("editor","document1")
                      and recovered.allowed("editor","document"),"withdrawal missing on reopen")
            return dict(mode="mxc" if exe else "direct",lineage=relation,decisions=results,
                        initial="denied",grant_reopened=grant.revision,withdrawal_reopened=withdrawal.revision,
                        authenticated=gate.checked,retired=True,verified_replies=4)


def run(exe):
    if exe:
        check(exe.name=="wxc-exec.exe" and sha256(exe.read_bytes()).hexdigest()==HASH,"wrong executor")
    proof=verify_pilot.run()
    tables=dict(zip(profiles(),(x["grid"] for x in proof["grids"]),strict=True))
    with redirect_stdout(sys.stderr):
        check_open=reader(WORK/"demo-native/awig-n05.dll",DIGEST)
    rows=[exercise(item,tables,check_open) for item in ([None,exe] if exe else [None])]
    return dict(schema="awig.authenticated-clients/2",build=sys.getwindowsversion().build,observations=rows,
                executor=HASH if exe else None,client=CLIENT_SHA,pilot=proof["receipt_sha256"])


if __name__=="__main__":
    check(len(sys.argv) in (1,2),"one optional executor")
    print(json.dumps(run(Path(sys.argv[1]).resolve(strict=True) if len(sys.argv)==2 else None),indent=2))
