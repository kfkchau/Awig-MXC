"""Local-only Windows lab. Bind a pipe connection to a live process launched by the host."""
from contextlib import contextmanager
import ctypes as c
from ctypes import wintypes as w
from pathlib import Path
import secrets
import sys
from time import monotonic, sleep

if sys.platform=="win32":
    kernel = c.WinDLL("kernel32", use_last_error=True)

    def signature(name,output,*inputs):
        fn = getattr(kernel,name)
        fn.restype,fn.argtypes = output,inputs
        return fn

    DWORD_PTR = c.POINTER(w.DWORD)
    create_pipe = signature("CreateNamedPipeW",w.HANDLE,w.LPCWSTR,w.DWORD,w.DWORD,w.DWORD,
                            w.DWORD,w.DWORD,w.DWORD,w.LPVOID)
    connect_pipe = signature("ConnectNamedPipe",w.BOOL,w.HANDLE,w.LPVOID)
    read_pipe = signature("ReadFile",w.BOOL,w.HANDLE,w.LPVOID,w.DWORD,DWORD_PTR,w.LPVOID)
    peer_id = signature("GetNamedPipeClientProcessId",w.BOOL,w.HANDLE,DWORD_PTR)
    process_id = signature("GetProcessId",w.DWORD,w.HANDLE)
    image_name = signature("QueryFullProcessImageNameW",w.BOOL,w.HANDLE,w.DWORD,w.LPWSTR,DWORD_PTR)
    close = signature("CloseHandle",w.BOOL,w.HANDLE)

PREFIX = "\\\\.\\pipe\\awig-identity-lab-"
INBOUND, FIRST_INSTANCE = 1,0x80000
REJECT_REMOTE, NOWAIT = 8,1
LISTENING, CONNECTED, NO_DATA = 536,535,232


@contextmanager
def local_pipe():
    name = PREFIX+secrets.token_hex(16)
    handle = create_pipe(name,INBOUND|FIRST_INSTANCE,REJECT_REMOTE|NOWAIT,1,0,256,2000,None)
    if handle==w.HANDLE(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        yield name,handle
    finally:
        close(handle)


def read_marker(handle,process):
    """Wait for the fixed synthetic request without accepting an actor or PID on the wire."""
    end = monotonic()+15
    ready = False
    while monotonic()<end and process.poll() is None:
        if not ready:
            ok = connect_pipe(handle,None)
            code = c.get_last_error() if not ok else LISTENING
            if code==CONNECTED:
                ready = True
            elif code!=LISTENING:
                raise c.WinError(code)
        if ready:
            data,count = c.create_string_buffer(2),w.DWORD()
            if read_pipe(handle,data,2,c.byref(count),None):
                if count.value!=1 or data.raw[:1]!=b"R":
                    raise ValueError("unexpected request")
                return
            code = c.get_last_error()
            if code!=NO_DATA:
                raise c.WinError(code)
        sleep(.01)
    raise RuntimeError(f"lab client unavailable ({process.poll()})")


def confirms(handle,expected,executable):
    """Only the broker supplies the Popen object and expected image path."""
    if expected.poll() is not None:
        return False
    # Windows CPython retains the handle returned to the launching parent.
    proc = int(expected._handle)
    client = w.DWORD()
    if not peer_id(handle,c.byref(client)) or not client.value:
        return False
    if client.value!=process_id(proc) or client.value!=expected.pid:
        return False
    image = c.create_unicode_buffer(32768)
    size = w.DWORD(len(image))
    if not image_name(proc,0,image,c.byref(size)):
        return False
    return Path(image.value)==executable and expected.poll() is None


def decide(admission,program,handle,executable):
    with admission.broker.lock:
        association = admission.bindings.get(program)
        if not association or not confirms(handle,association[0],executable):
            return "wrong launch"
        return admission.request(program,*association)
