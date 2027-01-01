"""Diagnostic only. Observe file holders of our own fixtures. Never authorize an operation."""
import ctypes as c
from ctypes import wintypes as w
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep

sys.path.insert(0,str(Path(__file__).resolve().parent))
from mxc_trial import HASH, WORK, base_policy, cmd_path, require


class Identity(c.Structure):
    _fields_ = [("pid", w.DWORD), ("started", w.FILETIME)]

    def key(self):
        return self.pid, (self.started.dwHighDateTime << 32) | self.started.dwLowDateTime


class Info(c.Structure):
    _fields_ = [("identity", Identity), ("app", w.WCHAR*256), ("service", w.WCHAR*64),
                ("type", w.DWORD), ("status", w.DWORD), ("session", w.DWORD), ("restartable", w.BOOL)]


def holders(path):
    """One short read-only Restart Manager session for one synthetic local file."""
    rm = c.WinDLL("rstrtmgr",use_last_error=True)
    session, key = w.DWORD(), c.create_unicode_buffer(33)
    def call(fn,*args):
        code = fn(*args)
        if code:
            raise c.WinError(code)
    call(rm.RmStartSession,c.byref(session),0,key)
    try:
        names = (w.LPCWSTR*1)(str(path))
        call(rm.RmRegisterResources,session,1,names,0,None,0,None)
        rows = (Info*8)()
        count,needed,reason = w.UINT(len(rows)),w.UINT(),w.DWORD()
        call(rm.RmGetList,session,c.byref(needed),c.byref(count),rows,c.byref(reason))
        return {rows[i].identity.key() for i in range(count.value)}
    finally:
        call(rm.RmEndSession,session)


def lineage(launcher,parent,child,image):
    """Read only these two fixture clients. Match creation times as well as IDs."""
    if len(parent)!=1 or len(child)!=1 or parent==child:
        return "ambiguous"
    p, = parent
    q, = child
    script = r"""
    $ErrorActionPreference='Stop'
    $p = Get-Process -Id PARENT_ID
    $q = Get-Process -Id CHILD_ID
    if ($p.StartTime.ToFileTimeUtc() -ne PARENT_START -or $q.StartTime.ToFileTimeUtc() -ne CHILD_START) { 'changed' }
    elseif ($p.Path -ne $env:AWIG_EXPECTED_CLIENT -or $q.Path -ne $p.Path) { 'unexpected image' }
    elseif ($q.Parent.Id -ne $p.Id) { 'unexpected child' }
    elseif ($p.Id -eq LAUNCH_ID) { 'direct parent' }
    elseif ($p.Parent.Id -eq LAUNCH_ID) { 'executor parent' }
    else { 'indirect or unverified' }
    """
    for key,value in zip(("PARENT_ID","CHILD_ID","PARENT_START","CHILD_START","LAUNCH_ID"),
                         (p[0],q[0],p[1],q[1],launcher.pid)):
        script = script.replace(key,str(int(value)))
    require(launcher.poll() is None,"launcher ended")
    out = subprocess.run(["pwsh","-NoProfile","-NonInteractive","-Command",script],
                         capture_output=True,text=True,timeout=8,creationflags=subprocess.CREATE_NO_WINDOW,
                         env=dict(os.environ,AWIG_EXPECTED_CLIENT=str(image)))
    require(launcher.poll() is None,"launcher ended during observation")
    return out.stdout.strip() if out.returncode==0 else "unavailable"


def client(role,after_spawn):
    start_child = fr'"{cmd_path()}" /d /v:off /q /c child.cmd <nul >nul'
    parent = role=="parent"
    lines = ["@echo off"]
    spawn = ['start "" /b '+start_child,"if errorlevel 1 exit /b 6"]
    if parent and after_spawn:
        lines.extend(spawn)
    lines.append(fr'call :hold >"..\requests\{role}.test"')
    if not parent:
        lines.append(r'>"..\requests\child.done" echo DONE')
    if parent:
        lines.append("if errorlevel 1 exit /b 10")
        lines.extend([r'for /l %%I in (1,1,500000) do if exist "..\requests\child.done" goto joined',
                      "exit /b 7",":joined"])
    lines.extend(["exit /b 0",":hold","echo OWN",fr'>"..\requests\{role}.ready" echo YES'])
    if parent and not after_spawn:
        lines.extend([r'for /l %%I in (1,1,1000000) do if exist "..\requests\next" goto spawn',
                      "exit /b 8",":spawn",r'if exist "..\requests\finish" exit /b 0'])
        lines.extend(spawn)
    lines.extend([r'for /l %%I in (1,1,1000000) do if exist "..\requests\finish" exit /b 0',
                  "exit /b 9",""])
    return "\r\n".join(lines).encode("ascii")


def observe(exe,after_spawn):
    with TemporaryDirectory(dir=WORK,prefix="own-file-test-") as folder:
        root = Path(folder).resolve()
        req = root/"requests"
        for name in ("driver","requests","local"):
            (root/name).mkdir()
        for name in ("parent","child"):
            (root/"driver"/(name+".cmd")).write_bytes(client(name,after_spawn))
        image = cmd_path()
        command = [str(image),"/d","/v:off","/q","/c","parent.cmd"]
        if exe:
            config = base_policy(root,command)
            config["filesystem"] = dict(readonlyPaths=[str(root/"driver")],
                                        readwritePaths=[str(req)],deniedPaths=[])
            (root/"trial.json").write_text(json.dumps(config),encoding="ascii")
            command = [str(exe),str(root/"trial.json")]
        with subprocess.Popen(command,cwd=root/"driver",stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,creationflags=subprocess.CREATE_NO_WINDOW) as proc:
            def wait(role):
                end = monotonic()+5
                while not (req/(role+".ready")).is_file():
                    require(monotonic()<end and proc.poll() is None,"missing client marker")
                    sleep(.02)
            try:
                wait("parent")
                first = holders(req/"parent.test")
                (req/"next").touch()
                wait("child")
                parent = holders(req/"parent.test")
                child = holders(req/"child.test")
                relationship = lineage(proc,first,child,image)
            finally:
                (req/"finish").touch()
                (req/"next").touch()
                out,err = proc.communicate(timeout=17)
                if proc.returncode or err:
                    print(image.name, "contained" if exe else "direct",proc.returncode,
                          (err or out)[:320].decode(errors="replace"),file=sys.stderr)
            require(proc.returncode==0 and not out and not err,"client ended unexpectedly")
            released = all(not holders(req/(r+".test")) for r in ("parent","child"))
            return dict(mode="mxc" if exe else "direct",client=image.name,initial_holders=len(first),
                        opened="after spawn" if after_spawn else "before spawn",
                        parent_file_holders=len(parent),child_file_holders=len(child),
                        stable_single_parent=first==parent and len(parent)==1,
                        child_also_holds_parent=bool(parent & child),lineage=relationship,
                        all_released=released,authorization="none")


def run(exe=None):
    if exe:
        require(exe.name=="wxc-exec.exe" and sha256(exe.read_bytes()).hexdigest()==HASH,
                "unexpected executor")
    controls = [observe(launcher,after_spawn) for launcher in ([None,exe] if exe else [None])
                for after_spawn in (False,True)]
    return dict(schema="awig.file-holders/2",observations=controls,build=sys.getwindowsversion().build,
                fixture_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
                executor=HASH if exe else None)


if __name__=="__main__":
    require(len(sys.argv) in (1,2),"expected optional executor")
    print(json.dumps(run(Path(sys.argv[1]).resolve(strict=True) if len(sys.argv)==2 else None),indent=2))
