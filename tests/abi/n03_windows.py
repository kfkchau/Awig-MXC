"""Windows x64 worker for four fixtures and two fixed 100-cell profiles."""
from base64 import b64decode, b64encode
import ctypes as c
from hashlib import sha256
import json
from pathlib import Path
import platform
import struct
import sys
from time import perf_counter
import zlib

PTR, DWORD, QWORD = c.c_void_p, c.c_uint32, c.c_uint64
PIN = "94fa66065393498b3996cb6f25c6bdcdb73759dd"
IMAGE = "2ff4606ce42522c9517e598f2fe6e57046d460eec9bb8829a0f0981c0e5a8e85"
FIXTURES = "cb8fdc47f88e912e4ccb74aa9d6394a58488613a67777cf317d10dcb08eddc1f"
EXPECTED = {
    "editor-allowed": (62, 1, 1, 57),
    "reviewer-refused": (62, 0, 2, 29),
    "stale-after-retirement": (63, 0, 0, 0),
    "editor-retired": (63, 0, 2, 29),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def load(path, expected):
    require(sys.platform == "win32" and c.sizeof(PTR) == 8 and platform.machine().upper()
            in ("AMD64", "X86_64"), "requires Windows x64")
    dll = Path(path).resolve(strict=True)
    path = dll.relative_to(Path(__file__).resolve().parents[2]).parts
    require(len(path) == 5 and path[0::2] == ("work","N03","awig-n03.dll"), "artifact location")
    raw = dll.with_name("n03.json").read_bytes()
    require(sha256(raw).hexdigest() == expected.lower() == FIXTURES, "manifest digest mismatch")
    meta = json.loads(raw)
    require(meta["pin"] == PIN and meta["sha256"] == IMAGE == sha256(dll.read_bytes()).hexdigest(),
            "unreviewed source or binary")
    require(set(meta["cases"]) == set(EXPECTED), "unexpected case set")
    return c.WinDLL(str(dll)), meta


def walk(lib, meta, *, expected_boundaries=10286):
    system = c.WinDLL("ntdll")
    lookup = system.RtlLookupFunctionEntry
    lookup.argtypes, lookup.restype = [QWORD, c.POINTER(QWORD), PTR], c.POINTER(DWORD)
    unwind = system.RtlVirtualUnwind
    unwind.argtypes = [DWORD, QWORD, QWORD, PTR, PTR, c.POINTER(PTR), c.POINTER(QWORD), PTR]
    unwind.restype = PTR
    base = lib._handle
    bitmap = zlib.decompress(b64decode(meta["boundaries"],validate=True))
    count = 0
    for begin, size, data, state in meta["ranges"]:
        for rva in range(begin,begin+size):
            offset = rva-meta["text"]
            if not bitmap[offset//8] & (1 << (offset%8)):
                continue
            ip, address = base+rva, QWORD()
            entry = lookup(ip, c.byref(address), None)
            require(bool(entry) and address.value == base and entry[:3] == [begin,begin+size,data],
                    f"bad lookup at {rva:x}")
            stack, context = c.create_string_buffer(4096), c.create_string_buffer(1280)
            top = ((c.addressof(stack)+2048) & ~15) + 8
            ctx = (c.addressof(context)+15) & ~15
            DWORD.from_address(ctx+48).value = 0x100003
            regs = (QWORD*17).from_address(ctx+120)
            caller = base+meta["text"]
            QWORD.from_address(top).value = caller
            old = {}
            sp = top
            for slot in state:
                if slot < 0:
                    sp += slot
                else:
                    sp -= 8
                    old[slot] = 0x77770000+slot
                    QWORD.from_address(sp).value = old[slot]
                    if slot == 5 and sp == top-8:
                        regs[5] = sp
            regs[4], regs[16] = sp, ip
            handler, establisher = PTR(), QWORD()
            result = unwind(0,base,ip,entry,ctx,c.byref(handler),c.byref(establisher),None)
            require(not result and regs[16] == caller and regs[4] == top+8 and
                    all(regs[r] == v for r,v in old.items()), f"bad unwind at {rva:x} {state}")
            count += 1
    require(count == sum(b.bit_count() for b in bitmap) == expected_boundaries, "uncovered instruction")
    print("PASS Windows virtual unwind",count,"instruction boundaries",len(meta["ranges"]),"ranges",flush=True)


def replay(index, call, name, v):
    n, laid, verdict, cite = v["count"],v["laid"],v["verdict"],v["cite"]
    if name in EXPECTED:
        require((n,laid,verdict,cite) == EXPECTED[name], "wrong oracle")
    else:
        require(n in (219,222) and verdict in (1,2) and laid == int(verdict==1), "wrong grid")
    buf = bytearray(zlib.decompress(b64decode(v["raw"],validate=True)))
    require(len(buf) == v["length"] < 2**21 and len(v["ptrs"]) == 13, "unexpected frame")
    base = c.addressof(c.c_char.from_buffer(buf))
    for off in v["ptrs"]:
        value, = struct.unpack_from("<Q",buf,off)
        require(off % 8 == 0 and value <= len(buf), "invalid local offset")
        struct.pack_into("<Q",buf,off,base+value)
    i, size, rows = v["index"], v["size"], v["rows"]
    act_address, = struct.unpack_from("<Q",buf,472)
    act = act_address-base
    require(act == 528 and act+136 <= i < i+size <= rows and rows+136*(n+laid) <= len(buf),
            "invalid act, index or row range")
    clean = c.create_string_buffer(bytes(buf[i:i+size]),size)
    require(index(base+i,base+rows,n) == n, "index creation")
    require(call(base,n+1,len(buf)) == laid, "unexpected write count")
    require(index(clean,base+rows,n+laid) == n+laid and clean.raw == buf[i:i+size], "rebuild mismatch")
    for off in v["after"]:
        value, = struct.unpack_from("<Q",buf,off)
        require(base <= value <= base+len(buf), "unexpected output pointer")
        struct.pack_into("<Q",buf,off,value-base)
    require(sha256(buf).hexdigest() == v["digest"], "full frame mismatch " + name)
    act, = struct.unpack_from("<Q",buf,472)
    observed = struct.unpack_from("<QQ",buf,act+72)
    require(observed == (verdict,cite), "native verdict or citation mismatch")
    return observed


def grid(index, call, meta, role):
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"tools"))
    from broker_profiles import packet, profiles, expected_grid
    require(meta["result"] == [472,72,80], "unexpected field offsets")
    vectors = json.loads(zlib.decompress(b64decode(meta["snapshots"], validate=True)))
    require(len(vectors) == 200, "incomplete grid")
    bits = "".join("1" if replay(index,call,str(i),v)[0] == 1 else "0"
                   for i,v in enumerate(vectors))
    grids = [bits[:100],bits[100:]]
    require(grids == [expected_grid(p) for p in profiles()], "Windows snapshot disagrees")
    print("PASS Windows assembly snapshots 200 allowed",bits.count("1"),"refused",bits.count("0"))
    if role.startswith("gate-"):
        print("AWIG_RECEIPTS=" + b64encode(packet(PIN, role, grids)).decode("ascii"))


def check_freshness(call):
    # Dirty the synthetic output words so the test verifies the complete stale
    # response. The gate has no valid ask pointer and must never be reached.
    frame = c.create_string_buffer(664)
    base = c.addressof(frame)
    for laid in (62, 64):
        frame.raw = b"\xa5" * len(frame)
        struct.pack_into("<Q", frame, 16, 63)
        struct.pack_into("<QQ", frame, 464, 1, base+528)
        struct.pack_into("<Q", frame, 520, laid)
        expected = bytearray(frame.raw)
        struct.pack_into("<Q", expected, 120, 0)
        struct.pack_into("<QQQQ", expected, 480, 0, 3, 0, 0)
        struct.pack_into("<10Q", expected, 584, 0, 0xfffffffe, *([0] * 8))
        require(call(base, 63, len(frame)) == 0 and frame.raw == expected, "wrong stale response")
    before = frame.raw
    require(call(base, 63, len(frame)-1) == 2**64-1 and frame.raw == before, "short call frame")
    struct.pack_into("<Q", frame, 472, base+529)
    before = frame.raw
    require(call(base, 63, len(frame)) == 2**64-1 and frame.raw == before, "misplaced call act")
    print("PASS Windows call freshness and frame bounds", flush=True)


def main():
    lib, meta = load(*sys.argv[1:])
    walk(lib,meta)
    index, call = lib.awig_n03_index,lib.awig_n03_call
    index.argtypes, index.restype = [PTR,PTR,DWORD],DWORD
    call.argtypes, call.restype = [PTR,QWORD,QWORD],QWORD
    blank = c.create_string_buffer(4096)
    before = blank.raw
    for x,y,n in ((None,blank,62),(blank,None,63),(blank,blank,61),(blank,blank,64),
                  (blank,blank,218),(blank,blank,221),(blank,blank,224)):
        require(index(x,y,n) == 0xffffffff,"bad index guard")
    for x,n in ((None,63),(blank,62),(blank,65),(blank,63)):
        require(call(x,n,len(blank)) == 2**64-1,"bad call guard")
    require(before == blank.raw,"changed rejected buffer")
    print("PASS 11 Windows adapter refusals",flush=True)
    check_freshness(call)
    start = perf_counter()
    for i in range(100):
        for name in EXPECTED:
            verdict,cite = replay(index,call,name,meta["cases"][name])
            if not i:
                print("MATCH Windows",name,"verdict",verdict,"cite",cite,"frame + rebuilt index",flush=True)
    print("PASS 400 Windows x64 fixture executions, elapsed ms", round((perf_counter()-start)*1000,2))
    grid(index, call, meta, Path(sys.argv[1]).parent.name)


if __name__ == "__main__":
    main()
