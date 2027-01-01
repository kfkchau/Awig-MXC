"""PE and unwind link for the bounded Win64 adapters."""
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
import zlib

from core_link import UNITS, compare_section, contents, prelink, require, run, scratch, sections
from n02_unwind import link
from n03_unwind import describe

ADAPTER_DIR=Path(__file__).resolve().parent


def export(card, adapters, required, payload, *, core, revision):
    run("gcc", "-m64", "-mno-red-zone", "-I"+str(scratch), "-I"+str(core), "-Wa,-I"+str(core),
        "-c", ADAPTER_DIR/(card.lower()+".S"), "-o", "adapter.o")
    prelink(("adapter.o",), adapters)
    entries, info, states, starts = describe(adapters, required)
    filename = card.lower()+".dll"
    rvas = link(entries, info, adapters, filename)
    pe, elf = sections(filename), sections("linked.elf")
    require(pe[".rdata"]-pe[".text"] == elf[".rodata"]-elf[".text"], "section spacing")
    run("ld", "-e", "aw_call", "-Ttext="+hex(pe[".text"]), "--section-start=.rodata="+hex(pe[".rdata"]),
        "-o", "independent.elf", *(unit+".o" for unit in UNITS), "adapter.o")
    for source, target in ((".text",".text"),(".rodata",".rdata")):
        compare_section(source, contents("independent.elf",source), contents(filename,target))
    image = (scratch/filename).read_bytes()
    require(0 < len(image) < 131072, "unreviewed size")
    bitmap = bytearray(starts[-1]//8 + 1)
    for pc in starts:
        bitmap[pc//8] |= 1 << (pc%8)
    meta = dict(pin=revision, sha256=sha256(image).hexdigest(), **payload,
                text=pe[".text"]-0x180000000, boundaries=b64encode(zlib.compress(bitmap)).decode(),
                ranges=[[*rvas[i],states[i]] for i in entries])
    data = json.dumps(meta, separators=(",",":"), sort_keys=True).encode()
    print("PASS independent link, image",len(image),"bytes SHA256",meta["sha256"],"manifest",len(data))
    return data
