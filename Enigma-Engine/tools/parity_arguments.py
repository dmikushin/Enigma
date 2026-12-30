#!/usr/bin/env python3
"""Are arguments lost or invented? The machine code answers, not Ghidra and not the callee's name.

    parity_arguments.py report WORK... --tag T [--list]     # T is `ghidra` or a tag of parity_onefunc.py
    parity_arguments.py sites  WORK --id ID                 # what the listing says about each call
    parity_arguments.py selftest

For every call and tail jump, direct, variadic or indirect, the listing gives two bounds on the number of
arguments, in rdi, rsi, rdx, rcx, r8, r9, in xmm0-7 and on the stack. The code is the function and its .cold part:

  proven    A write of an argument register that no instruction reads, on any path, before a call ends the
            register's life, exists only for a call. If one call is all it reaches, it is an argument there, and
            so are the registers before it in the order of the ABI. The same holds for xmm0-7. It proves
            nothing if the register is read again behind the call: GCC knows which registers its own functions
            leave alone. Behind six proven integers, pushes that `add rsp` takes away again are arguments too.
  possible  Registers that hold something: written, or still as on entry, on at least one path since the last
            call. A call destroys them all, so a register beyond that holds garbage.

`xor ecx,ecx` reads nothing. A text has no addresses, so the calls of one callee are compared as multisets: a
call is LOST if the text cannot give each site a call with at least the proven number, INVENTED if it cannot give
each a call with at most the possible one. Sites are only compared when text and code have the same number of
calls of that callee; the others are counted as unpaired. Registers of floats widen `possible`, a sixth
integer makes it unlimited. Stack arguments stored with MOV instead of PUSH are not seen. The check counts arguments; it does not compare their values.

tools/parity_gate2.py uses sites_of() without any name: there the decompilers state the address of each call.
"""
import argparse
import collections
import json
import types
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs, CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG
from elftools.elf.elffile import ELFFile

import parity_onefunc as base
import parity_semantics as sem

ORDER = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
FAMILY = {}
for full, parts in {"rdi": "edi di dil", "rsi": "esi si sil", "rdx": "edx dx dl dh", "rcx": "ecx cx cl ch",
                    "r8": "r8d r8w r8b", "r9": "r9d r9w r9b"}.items():
    FAMILY.update({p: full for p in [full, *parts.split()]})
XMM = {f"{k}mm{i}": f"x{i}" for k in "xyz" for i in range(8)}
CLEARS = {"xor", "sub", "pxor", "xorps", "xorpd", "vpxor", "vxorps"}
UNLIMITED = 99


class Site:
    def __init__(self, address, callee):
        self.address, self.callee = address, callee
        self.target = None      # address of the callee; None for an indirect call
        self.integers = self.float_count = self.stack = 0
        self.proven = self.possible = 0
        self.shared = False     # a write that another call or a return may explain as well
        self.constant = {}      # position of a proven argument -> {(value, bytes)}, if every write that reaches it is a constant
        self.floats = False     # a floating-point register was written since the last call, so positions may shift


def effect(ins):
    """(registers read, registers written) among the argument registers."""
    read, written = ins.regs_access()
    name = lambda r: FAMILY.get(ins.reg_name(r)) or XMM.get(ins.reg_name(r))
    reads, writes = {name(r) for r in read} - {None}, {name(r) for r in written} - {None}
    ops = ins.operands
    if ins.mnemonic.lstrip("v").split()[0] in {c.lstrip("v") for c in CLEARS} and len(ops) >= 2 and \
            all(o.type == X86_OP_REG for o in ops) and ops[-1].reg == ops[-2].reg:
        reads = set()
    # Writing 8 or 16 bits keeps the rest of the register, but does not use it.
    return reads, writes


def switch_targets(elf, body, index, low, high):
    """Targets of an indirect jump: the entries of the tables the function refers to, as far as they are inside."""
    out = set()
    sections = [(s["sh_addr"], s.data()) for s in elf.iter_sections() if s["sh_flags"] & 2 and not s["sh_flags"] & 4 and s["sh_size"]]
    for ins in body:
        for o in ins.operands:
            if o.type != X86_OP_MEM or (o.mem.base and ins.reg_name(o.mem.base) != "rip"):
                continue
            table = o.mem.disp + (ins.address + ins.size if o.mem.base else 0)
            for start, data in sections:
                if start != table:
                    continue
                for width, signed, bias in ((4, True, table), (8, False, 0)):
                    found = []
                    for i in range(0, len(data) - width + 1, width):
                        to = int.from_bytes(data[i:i + width], "little", signed=signed) + bias
                        if to not in index:
                            break
                        found.append(to)
                    if len(found) > 1 or (found and len(data) == width):
                        out.update(found)
    return out


def flow_of(elf, entry, size):
    """(instructions, successors, calls {index: target or None}, returns) of the function and its .cold parts."""
    parts = [(s["sh_addr"], s.data()) for s in elf.iter_sections() if s["sh_flags"] & 4 and s["sh_size"] > 1]
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    body = []
    for start, data in sorted(parts, key=lambda p: p[0] != entry):  # the function itself first
        body += decoder.disasm(data[:size] if start == entry else data, start)
    index = {ins.address: i for i, ins in enumerate(body)}
    tables, follow, calls, returns = None, [], {}, set()
    for i, ins in enumerate(body):
        m, to = ins.mnemonic.split()[-1], None
        if ins.operands and ins.operands[0].type == X86_OP_IMM:
            to = ins.operands[0].imm
        after = [i + 1] if i + 1 < len(body) and body[i + 1].address == ins.address + ins.size else []
        if m == "call":
            calls[i] = to
            follow.append(after)
        elif m == "jmp" and to is not None:
            follow.append([index[to]] if to in index and to != entry else [])
            if not follow[-1]:
                calls[i] = to
        elif m == "jmp":
            if tables is None:
                tables = switch_targets(elf, body, index, entry, entry + size)
            # A tail call restores the stack just before; a switch does not.
            tail = any(b.mnemonic == "pop" or b.op_str.startswith("rsp") for b in body[max(0, i - 3):i]) or not tables
            follow.append([] if tail else [index[t] for t in tables])
            if tail:
                calls[i] = None
        elif m.startswith("j") and to is not None:
            follow.append(after + ([index[to]] if to in index else []))
            if to not in index:
                calls[i] = to  # a conditional tail call
        elif m in ("ret", "ud2", "hlt", "int3"):
            follow.append([])
            if m == "ret":
                returns.add(i)
        else:
            follow.append(after)
    return body, follow, calls, returns


def pushed(body, i):
    """Stack arguments of the call at i: pushes in front of it that `add rsp` behind it takes away; else 0."""
    n = pad = 0
    for k in range(i - 1, -1, -1):
        ins = body[k]
        if ins.address + ins.size != body[k + 1].address or ins.mnemonic[0] == "j" or ins.mnemonic.split()[-1] in ("call", "ret"):
            break
        if ins.mnemonic == "push":
            n += 1
        elif ins.mnemonic == "sub" and ins.op_str.startswith("rsp,") and ins.operands[1].type == X86_OP_IMM:
            pad = ins.operands[1].imm
            break
        elif ins.op_str.startswith("rsp"):
            return 0
    for ins in body[i + 1:i + 6]:
        if ins.mnemonic == "add" and ins.op_str.startswith("rsp,") and ins.operands[1].type == X86_OP_IMM:
            return n if ins.operands[1].imm == 8 * n + pad and pad < 16 else 0
        if ins.mnemonic[0] == "j" or ins.mnemonic in ("push", "pop", "call", "ret"):
            break
    return 0


def sites_of(work, entry, size, names=None):
    """The calls of a function that its flow reaches, each with its bounds. `names` only labels them."""
    with open(work / "one.elf", "rb") as f:
        elf = ELFFile(f)
        body, follow, calls, returns = flow_of(elf, entry, size)
        symbols = {s["st_value"]: s.name for s in elf.get_section_by_name(".symtab").iter_symbols()
                   if s["st_shndx"] != "SHN_UNDEF" and s.name and s["st_info"]["type"] == "STT_FUNC"} if names else {}
    if not body:
        return []
    is_call = lambda k: body[k].mnemonic.split()[-1] == "call"
    acts = [effect(ins) for ins in body]
    before = [[] for _ in body]
    for i, targets in enumerate(follow):
        for t in targets:
            before[t].append(i)
    out = {}
    for i, to in calls.items():
        symbol = symbols.get(to, "")
        name = "*" if to is None else f"{to:x}" if not names else \
            sem.word(names(symbol) if symbol.startswith("_Z") else symbol or f"FUN_{to:08x}")
        out[i] = Site(body[i].address, name)
        out[i].target = to
    # possible: which registers may hold a value in front of each instruction
    registers = set(ORDER) | set(XMM.values())
    live = [None] * len(body)
    live[0] = frozenset(registers)
    todo = [0]
    while todo:
        i = todo.pop()
        # Behind a call there is the second half of a returned pair. A returned float that goes straight
        # into another call is not foreseen: it would count as one argument too many, for both decompilers.
        state = frozenset({"rdx"}) if is_call(i) else live[i] | acts[i][1]
        for t in follow[i]:
            merged = state if live[t] is None else live[t] | state
            if merged != live[t]:
                live[t] = frozenset(merged)
                todo.append(t)

    def read_later(i, r):
        """Whether r is read behind the call at i before it is written: then the callee leaves it alone (GCC knows that
        of its own functions), and the write in front may be meant for that reader. For rdx and x0 it may be a result."""
        seen, todo = set(), list(follow[i])
        while todo:
            k = todo.pop()
            if k in seen:
                continue
            seen.add(k)
            if r in acts[k][0] and not is_call(k):
                return True
            if r not in acts[k][1] and k not in calls:
                todo += follow[k]
        return False

    # proven: writes without a reader
    proof = collections.defaultdict(set)
    for i, (_, writes) in enumerate(acts):
        if live[i] is None or is_call(i):
            continue
        for r in writes & registers:
            seen, todo, reached, used = set(), list(follow[i]), set(), i in calls
            while todo and not used:
                k = todo.pop()
                if k in seen:
                    continue
                seen.add(k)
                if r in acts[k][0] and not is_call(k):
                    used = True
                elif k in calls:
                    reached.add(k)
                    used = read_later(k, r)
                    if not is_call(k) and follow[k]:
                        todo += follow[k]
                elif k in returns:
                    used = r in ("rdx", "x0", "x1")
                elif r not in acts[k][1]:
                    todo += follow[k]
            if used:
                continue
            if len(reached) == 1:
                proof[next(iter(reached))].add(r)
            for k in reached if len(reached) > 1 else ():
                out[k].shared = True

    def writers(i, r):
        """The instructions whose write of r reaches i; None among them if the entry or a call does."""
        seen, todo, found = set(), list(before[i]) or [None], set()
        while todo:
            k = todo.pop()
            if k is None or k in seen:
                found |= {None} if k is None else set()
                continue
            seen.add(k)
            if is_call(k):
                found.add(None)
            elif r in acts[k][1]:
                found.add(k)
            else:
                todo += before[k] or [None]
        return found

    def constant(k):
        """(value, bytes) an instruction sets its register to, if it is a constant or a fixed address."""
        ins, ops = body[k], body[k].operands
        if ins.mnemonic in CLEARS and len(ops) == 2 and all(o.type == X86_OP_REG for o in ops) and ops[0].reg == ops[1].reg:
            return 0, ops[0].size
        if ins.mnemonic in ("mov", "movabs") and ops[1].type == X86_OP_IMM:
            return ops[1].imm & (1 << 8 * ops[0].size) - 1, ops[0].size
        if ins.mnemonic == "lea" and ops[1].mem.base and ins.reg_name(ops[1].mem.base) == "rip":
            return ins.address + ins.size + ops[1].mem.disp, ops[0].size
        return None

    result = []
    for i, site in sorted(out.items()):
        if live[i] is None:
            continue
        held = live[i]
        site.integers = max((ORDER.index(r) + 1 for r in proof[i] if r in ORDER), default=0)
        site.float_count = max((int(r[1:]) + 1 for r in proof[i] if r[0] == "x"), default=0)
        site.stack = pushed(body, i) if site.integers == 6 else 0
        site.proven = site.integers + site.float_count + site.stack
        n = next((k for k, r in enumerate(ORDER) if r not in held), 6)
        site.possible = UNLIMITED if n == 6 else n + sum(r[0] == "x" for r in held)
        site.floats = any(writers(i, x) - {None} for x in XMM.values())
        for r in proof[i] & set(ORDER):
            found = writers(i, r)
            values = {constant(k) if k is not None else None for k in found}
            if None not in values:
                site.constant[ORDER.index(r)] = values
        result.append(site)
    return result


def compare(sites, printed):
    """(lost, invented, compared, unpaired) for the calls of one function; `printed` is Counter {(name, n): times}."""
    code, text = collections.defaultdict(list), collections.defaultdict(list)
    for s in sites:
        code[s.callee].append(s)
    for (name, n), times in printed.items():
        text[name] += [n] * times
    lost, invented, compared, unpaired = [], [], 0, 0
    for name, group in code.items():
        have = sorted(text.get(name, []))
        if len(have) != len(group):
            unpaired += len(group)
            continue
        compared += len(group)
        # In sorted order, a pairing that satisfies every site exists exactly if this one does.
        least = sorted(s.proven for s in group)
        most = sorted(s.possible for s in group)
        lost += [(name, want, n) for want, n in zip(least, have) if n < want]
        invented += [(name, want, n) for want, n in zip(most, have) if n > want]
    return lost, invented, compared, unpaired


def rows(work, tag, names):
    for f in base.load_sample(types.SimpleNamespace(work=work, id=None)):
        d = work / f["id"]
        sites = sites_of(d, int(f["addr"], 16), f["size"], names)
        path = d / f"{tag}.c"
        printed = sem.features(sem.canonical(path.read_text(), names))["arguments"] if path.exists() else {}
        yield f, sites, compare(sites, printed)


def report(a):
    names, total, kinds = sem.Names(), collections.Counter(), collections.Counter()
    for work in a.work:
        for f, sites, (lost, invented, compared, unpaired) in rows(work, a.tag, names):
            total.update(functions=1, sites=len(sites), compared=compared, unpaired=unpaired, lost=len(lost), invented=len(invented))
            total["proven arguments"] += sum(s.proven for s in sites)
            total["functions with a loss"] += bool(lost)
            total["functions with an invention"] += bool(invented)
            for what, entries in (("lost", lost), ("invented", invented)):
                for name, want, n in entries:
                    kinds[what, "indirect" if name == "*" else "direct"] += 1
                    if a.list:
                        print(f"{what:9}{work.name}/{f['id']} {name}: code {'at least' if what == 'lost' else 'at most'} {want}, text {n}")
    print(a.tag, ", ".join(f"{k} {v}" for k, v in total.items()))
    print("   ", ", ".join(f"{w} {k} {v}" for (w, k), v in sorted(kinds.items())))


def show(a):
    names = sem.Names()
    for work in a.work:
        for f in base.load_sample(types.SimpleNamespace(work=work, id=None)):
            if f["id"] == a.id:
                for s in sites_of(work / f["id"], int(f["addr"], 16), f["size"], names):
                    print(f"{s.address:x} {s.callee:40} proven {s.proven} possible {s.possible}{' shared' if s.shared else ''}")


def selftest():
    import subprocess
    import tempfile
    source = '''
.section .s1000,"ax",@progbits
.globl f
.type f,@function
f:  mov %rdi, %rbx
    mov (%rdi), %rax
    mov $1, %esi
    xor %edx, %edx
    call *(%rax)          # this, 1, 0
    call plain            # nothing is set up; everything is destroyed
    xor %ecx, %ecx
    mov $7, %edx
    lea 4(%rbx), %rsi
    mov %rbx, %rdi
    xor %eax, %eax
    call variadic         # four
    mov (%rbx), %rcx      # scratch: read by the next instruction
    mov 8(%rcx), %rdi
    call plain            # one; rcx proves nothing
    test %eax, %eax
    mov $3, %esi
    je 1f
    mov %rbx, %rdi
    call left             # rdi proven; rsi is shared with the call at 1
    ret
1:  mov %rbx, %rdi
    pop %rbx
    jmp right             # a tail call
.size f, .-f
'''
    source += '''
.section .s2000,"ax",@progbits
.globl g
.type g,@function
g:  push %rbx
    mov %rdi, %rbx
    mov $7, %edx
    call plain            # the review's probe: edx lives across the call and is no argument
    mov %edx, %esi
    movsd (%rbx), %xmm0
    movsd 8(%rbx), %xmm1
    mov %rbx, %rdi
    call left             # two integers, two floats
    mov $9, %r9d
    xor %r8d, %r8d
    xor %ecx, %ecx
    xor %edx, %edx
    mov %rbx, %rsi
    mov %rbx, %rdi
    push $1
    push $2
    call right            # six and two on the stack
    add $16, %rsp
    test %eax, %eax
    je 3f
    mov $1, %edi
    je 2f
    mov $2, %edi
2:  call variadic         # 1 or 2
    pop %rbx
    ret
.size g, .-g
.section .s2000cold,"ax",@progbits
3:  mov %rbx, %rdi
    call plain            # in the .cold part
    pop %rbx
    ret
'''
    for name in ("plain", "variadic", "left", "right"):
        source += f'.section .s{name},"ax",@progbits\n.globl {name}\n.type {name},@function\n{name}: ret\n'
    base_dir = Path.home() / "scratch"
    with tempfile.TemporaryDirectory(dir=base_dir if base_dir.is_dir() else None) as t:
        t = Path(t)
        subprocess.run(["clang", "-c", "-x", "assembler", "-", "-o", t / "o"], input=source, text=True, check=True)
        subprocess.run(["ld", "-e", "f", "--section-start=.s1000=0x1000", "--section-start=.s2000=0x2000", "-o", t / "one.elf", t / "o"], check=True)
        with open(t / "one.elf", "rb") as f:
            symbols = {s.name: s for s in ELFFile(f).get_section_by_name(".symtab").iter_symbols()}
        size, second = symbols["f"]["st_size"], symbols["g"]["st_size"]
        more = sites_of(t, 0x2000, second)
        got = [(s.callee, s.proven, s.possible) for s in sites_of(t, 0x1000, size, sem.Names())]
        assert sites_of(t, 0x1000, size, sem.Names())[0].constant == {1: {(1, 4)}, 2: {(0, 4)}}
    assert [g[:2] for g in got] == [("*", 3), ("plain", 0), ("variadic", 4), ("plain", 1), ("left", 1), ("right", 1)], got
    assert got[1][2] == 0 and got[2][2] == 4 and got[4][2] >= 2, got
    assert [(s.proven, s.integers, s.float_count, s.stack) for s in more] == \
        [(0, 0, 0, 0), (4, 2, 2, 0), (8, 6, 0, 2), (1, 1, 0, 0), (1, 1, 0, 0)], [vars(s) for s in more]
    assert [s.target for s in more] == [symbols[n]["st_value"] for n in ("plain", "left", "right", "variadic", "plain")]
    assert more[3].constant == {0: {(1, 4), (2, 4)}} and more[4].address > 0x2000 + second
    c = collections.Counter
    sites = [types.SimpleNamespace(callee="*", proven=p, possible=q) for p, q in ((4, 4), (1, 2))]
    assert compare(sites, c({("*", 4): 1, ("*", 1): 1}))[:2] == ([], [])
    assert compare(sites, c({("*", 3): 1, ("*", 1): 1}))[0] == [("*", 4, 3)]
    assert compare(sites, c({("*", 4): 1, ("*", 3): 1}))[1] == [("*", 2, 3)]
    assert compare(sites, c({("*", 4): 1})) == ([], [], 0, 2)
    print("selftest: ok")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("report", "sites", "selftest"))
    ap.add_argument("work", type=Path, nargs="*")
    ap.add_argument("--tag", default="enigma")
    ap.add_argument("--id")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    {"report": report, "sites": show, "selftest": lambda _: selftest()}[a.command](a)


if __name__ == "__main__":
    main()
