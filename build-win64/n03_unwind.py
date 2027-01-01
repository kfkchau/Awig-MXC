"""Pinned N03 only. Infer fixed RSP states over the reachable direct CFG.
Every changed state gets its own PC range, including temporary pushes in aw_call.
"""
import re
from struct import pack

from core_link import require, run, sections

ADAPTERS = ("awig_n03_index", "awig_n03_call")
REGS = {"%rbx": 3, "%rbp": 5, "%rsi": 6, "%rdi": 7, **{"%r"+str(i): i for i in range(12,16)}}


def transfer(state, op, operands):
    if op == "push":
        reg = REGS.get(operands, 0)
        require(reg or operands in ("%rax", "%rcx"), "unknown push " + operands)
        return state + (reg or -8,)
    if op == "pop":
        require(state and state[-1] == REGS.get(operands, -8), "unmatched pop " + operands)
        return state[:-1]
    if operands.endswith(",%rsp"):
        if op == "lea" and operands == "-0x28(%rbp),%rsp":
            require(state == (5,3,12,13,14,15,-104), "unexpected frame reset")
            return state[:-1]
        require(op in ("add","sub") and re.fullmatch(r"\$0x[0-9a-f]+,%rsp", operands),
                "unknown stack operation " + op + operands)
        amount = int(operands[1:].split(",")[0], 16)
        require(0 < amount <= 1024 and amount % 8 == 0, "unknown allocation")
        if op == "sub":
            return state + (-amount,)
        while amount and state and state[-1] < 0:
            amount += state[-1]
            state = state[:-1]
        require(amount == 0, "unmatched deallocation")
    require(op not in ("enter","leave","pushf","popf")
            and not re.search(r"(%[xyz]mm|-[0-9a-fx]+\(%rsp|,%e?sp$)", operands),
            "unreviewed stack or SIMD use " + op + operands)
    return state


def unwind_info(state):
    # Each range begins with this stack state already in effect.
    codes = bytearray()
    for slot in reversed(state):
        if slot > 0:
            codes.extend((0, slot << 4))
        elif -slot <= 128:
            codes.extend((0, ((-slot // 8 - 1) << 4) | 2))
        else:
            codes.extend(pack("<BBH", 0, 1, -slot // 8))
    # v1 can mistake a direct branch to another range for a tail return.
    # v2 with no epilog entries describes each boundary by its state alone.
    return bytes((2, 0, len(codes)//2, 0)) + codes + bytes(-len(codes) % 4)


def describe(adapters=ADAPTERS, required=("aw_call", "aw_index_rows")):
    origin = sections("linked.elf")[".text"]
    disassembly = run("objdump", "-d", "-w", "--no-show-raw-insn", "linked.elf")
    labels = {name:int(addr,16) for addr,name in
              re.findall(r"^([0-9a-f]+) <([^>]+)>:$", disassembly, re.M)}
    ops = {}
    for line in disassembly.splitlines():
        ins = re.match(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$", line)
        if ins:
            ops[int(ins[1],16)] = ins[2], ins[3].split("#")[0].strip()
    keys = list(ops)
    after = dict(zip(keys, keys[1:] + [keys[-1] + 1]))
    roots = {labels[name] for name in adapters}
    pending = [(addr, ()) for addr in roots]
    seen = {}
    while pending:
        pc, state = pending.pop()
        if pc in seen:
            require(seen[pc] == state, f"ambiguous stack at {pc:x}")
            continue
        require(pc in ops, f"missing instruction {pc:x}")
        seen[pc] = state
        op, args = ops[pc]
        if op == "ret":
            require(not state and not args, f"unbalanced return {pc:x}")
            continue
        if op.startswith("j") or op == "call":
            require(re.match(r"^[a-f0-9]+ ",args), "indirect transfer " + args)
            target = int(args.split()[0],16)
            if op == "call":
                roots.add(target)
            pending.append((target, () if op == "call" else state))
            if op == "jmp":
                continue
        else:
            state = transfer(state, op, args)
        pending.append((after[pc], state))
    require({labels[name] for name in required} <= roots, "missing primary calls")
    info, offsets, ranges = bytearray(), {}, []
    for pc,state in sorted(seen.items()):
        if state not in offsets:
            offsets[state] = len(info)
            info.extend(unwind_info(state))
        if ranges and ranges[-1][1] == pc and ranges[-1][2] == state and pc not in roots:
            ranges[-1][1] = after[pc]
        else:
            ranges.append([pc, after[pc], state])
    entries = {i:[a-origin,b-a,offsets[state]] for i,(a,b,state) in enumerate(ranges)}
    print("Native direct call roots",len(roots),"instructions",len(seen),"ranges",len(entries),
          "stack states",len(offsets))
    return entries, bytes(info), [state for a,b,state in ranges], [pc-origin for pc in sorted(seen)]
