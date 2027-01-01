"""Shared 17-unit assembly and object checks for the Windows ABI proofs."""
from collections import Counter
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
scratch = Path.cwd()


def require(condition, message):
    if not condition:
        raise ValueError(message)

UNITS = """call append piece_text gate_loop index_chain reader_details reader_definition
reader_inputs value reader_dimension reader_in_force reader_member reader_exists reader_walk
reader_count reader_rules reader_stream""".split()
FLAGS = """-m64 -mno-red-zone -mno-mmx -mno-sse -mno-sse2 -ffreestanding -fno-pie
-fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables -nostdlib
-Wall -Wextra -O2 -std=gnu11""".split()


def run(*args):
    p = subprocess.run(args, cwd=scratch, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=90)
    require(not p.returncode and not p.stderr.strip(),
            f"{args[0]} diagnostic: {p.stderr[:700]} (exit {p.returncode})")
    return p.stdout


def assemble(core):
    for unit in UNITS:
        run("gcc", *FLAGS, "-I" + str(core), "-Wa,-I" + str(core),
            "-c", core / (unit + ".S"), "-o", unit + ".o")
    run("ld", "-r", "-o", "core.o", *(unit + ".o" for unit in UNITS))
    missing = run("nm", "-u", "core.o")
    require(not missing.strip(), "unresolved symbols: " + missing[:350])
    print("ELF verified", len(UNITS), "units, no unresolved symbols", flush=True)


def sections(image):
    table = run("objdump", "-h", image)
    result = {}
    for name, size, addr, flags in re.findall(
            r"^\s*\d+\s+(\.\S+)\s+([\da-f]+)\s+([\da-f]+)[^\n]*\n\s+([^\n]+)", table, re.M):
        if not int(size, 16) or "ALLOC" not in flags:
            continue
        if name in {".text", ".rodata", ".rdata"}:
            require("READONLY" in flags and ("CODE" in flags) == (name == ".text"),
                    f"unexpected flags on {image} {name}: {flags}")
        require(name not in result, f"duplicate section {name}")
        result[name] = int(addr, 16)
    return result


def symbols(image):
    table = run("nm", "-g", image)
    names = re.findall(r"^([0-9a-f]+) T (aw_call|aw_index_rows)$", table, re.M)
    require(len(names) == 2, f"{image} missing entries: {names}")
    return {name: int(addr, 16) for addr, name in names}


def prelink(extra=(), keep=()):
    elf = run("readelf", "-Wr", "core.o")
    kinds = Counter(re.findall(r"\bR_X86_64_\w+", elf))
    print("ELF relocations", dict(kinds), flush=True)
    require(kinds and kinds.keys() <= {"R_X86_64_PC32", "R_X86_64_PLT32"},
            "unreviewed ELF relocation type")
    require(set(sections("core.o")) == {".text", ".rodata"}, "unexpected allocated section")
    # GNU objcopy 2.44 maps 95 PC-relative references to absolute ADDR32.
    # Let the ELF linker resolve every reference before conversion. Accept
    # only images with identical relative layout and no writable data.
    run("ld", "-e", "aw_call", "-Ttext=0x1000", "-o", "linked.elf", "core.o", *extra)
    require("There are no relocations" in run("readelf", "-Wr", "linked.elf"),
            "unresolved ELF relocation")
    run("objcopy", "-O", "pe-x86-64", "-j", ".text", "-j", ".rodata",
        "--rename-section", ".rodata=.rdata", "--strip-all", "-K", "aw_call",
        "-K", "aw_index_rows",
        *(item for name in keep for item in ("-K", name)), "linked.elf", "linked.obj")
    require("RELOCATION RECORDS" not in run("objdump", "-r", "linked.obj"),
            "COFF object must be completely resolved")


def contents(image, section):
    target = image + section
    run("objcopy", "-O", "binary", "--only-section=" + section, image, target)
    return (scratch / target).read_bytes()


def compare_section(section, expected, actual):
    require(expected and len(actual) >= len(expected), "missing bytes in " + section)
    if not actual.startswith(expected):
        offset = next(i for i, b in enumerate(expected) if actual[i] != b)
        raise ValueError(f"first difference at {section}+0x{offset:x}")
