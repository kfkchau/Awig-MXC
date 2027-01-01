"""Generate Windows x64 stack records for four pinned, bounded N02 paths only."""
import re
from struct import pack

from core_link import contents, require, run, scratch, sections

ADAPTERS = ("awig_n02_index", "awig_n02_stale")
# Expected prologue, epilogue, (push end, register) pairs and allocation.
ADAPTER = ("57564883ec28", "4883c4285e5fc3", [(1, 7), (2, 6)], 40)
FRAMES = {
    "aw_call": ("535541544155415641574883ec08", "4883c408415f415e415d415c5d5bc3",
                [(1, 3), (2, 5), (4, 12), (6, 13), (8, 14), (10, 15)], 8),
    # RBP is saved, then used as a local base. The tested paths keep RSP fixed
    # from the end of the prologue to the LEA at the start of the epilogue.
    "aw_index_rows": ("554889e55341544155415641574883ec68", "488d65d8415f415e415d415c5b5dc3",
                      [(1, 5), (5, 3), (7, 12), (9, 13), (11, 14), (13, 15)], 104),
    **dict.fromkeys(ADAPTERS, ADAPTER),
}


def describe():
    table = run("nm", "-S", "--defined-only", "linked.elf")
    text = contents("linked.elf", ".text")
    origin = sections("linked.elf")[".text"]
    entries, info = {}, bytearray()
    for name, (start, end, saves, local) in FRAMES.items():
        match = re.search(rf"^([0-9a-f]+) ([0-9a-f]+) T {name}$", table, re.M)
        require(match, "missing function bounds for " + name)
        pos, size = int(match[1], 16) - origin, int(match[2], 16)
        body = text[pos:pos + size]
        prefix, suffix = bytes.fromhex(start), bytes.fromhex(end)
        require(len(body) == size and body.startswith(prefix) and body.endswith(suffix),
                f"{name} stack shape changed: {body[:18].hex()} ... {body[-16:].hex()}")
        require((8 + 8 * len(saves) + local) % 16 == 0, "unaligned nested call")
        entries[name] = [pos, size, len(info)]
        # UNWIND_INFO v1, no handler, RSP-based. ALLOC_SMALL followed by
        # PUSH_NONVOL records in reverse execution order, padded to DWORD.
        info.extend((1, len(prefix), len(saves) + 1, 0))
        info.extend((len(prefix), ((local // 8 - 1) << 4) | 2))
        for offset, reg in reversed(saves):
            info.extend((offset, reg << 4))
        info.extend(bytes(-len(info) % 4))
    return entries, bytes(info)


def runtime_table(entries, text_rva, info_rva):
    return b"".join(pack("<III", text_rva + pos, text_rva + pos + size, info_rva + off)
                    for pos, size, off in sorted(entries.values()))


def link(entries, info, adapters=ADAPTERS, image="n02.dll"):
    # Discover section addresses in a sizing pass. The final link must place
    # the tables exactly where the sizing pass predicted.
    base = 0x180000000
    (scratch / "n02.def").write_text("EXPORTS\n" + "\n".join(adapters) + "\n", encoding="ascii")
    (scratch / "unwind.bin").write_bytes(info)
    flags = "alloc,load,readonly,data,contents"
    table = runtime_table(entries, 0x1000, 0)
    for attempt in range(2):
        (scratch / "functions.bin").write_bytes(table)
        run("objcopy", "--add-section", ".pdata=functions.bin", "--add-section", ".xdata=unwind.bin",
            "--set-section-flags", ".pdata=" + flags, "--set-section-flags", ".xdata=" + flags,
            "linked.obj", "n02.obj")
        run("ld", "-mi386pep", "--dll", "--entry=0", "--no-insert-timestamp", "--nxcompat",
            "--dynamicbase", "--exclude-all-symbols", "--image-base", hex(base),
            "-o", image, "n02.obj", "n02.def")
        addresses = {s: v - base for s, v in sections(image).items()}
        expected = runtime_table(entries, addresses[".text"], addresses[".xdata"])
        if attempt:
            require(table == expected, "link changed table addresses")
        table = expected
    require(contents(image, ".pdata") == table and contents(image, ".xdata") == info,
            "incorrect linked unwind records")
    fmt = run("objdump", "-p", image)
    directory = re.search(r"Entry 3\s+([0-9a-f]+)\s+([0-9a-f]+)\s+Exception Directory", fmt)
    require(directory and int(directory[1], 16) == addresses[".pdata"]
            and int(directory[2], 16) == len(table), "PE exception directory mismatch")
    require("file format pei-x86-64" in fmt and re.search(r"AddressOfEntryPoint\s+0+\s", fmt)
            and "DLL Name:" not in fmt and all(name in fmt for name in adapters)
            and "aw_call" not in fmt and "aw_index_rows" not in fmt, "unexpected PE interface")
    print("PASS", image, "exception directory", len(table), "bytes, unwind data", len(info), "bytes")
    return {name: [addresses[".text"] + p, size, addresses[".xdata"] + x]
            for name, (p, size, x) in entries.items()}
