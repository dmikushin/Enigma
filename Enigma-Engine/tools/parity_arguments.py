#!/usr/bin/env python3
"""Are arguments lost or invented? The machine code answers, not Ghidra and not the callee's name.

    parity_arguments.py report WORK... --tag T [--list]     # T is `ghidra` or a tag of parity_onefunc.py
    parity_arguments.py sites  WORK --id ID                 # what the listing says about each call
    parity_arguments.py selftest

For every call and tail jump, direct, variadic or indirect, the listing gives two bounds on the number of
integer arguments (rdi, rsi, rdx, rcx, r8, r9):

  proven    A write of an argument register that no instruction reads, on any path, before a call ends the
            register's life, exists only for a call. If one call is all it reaches, it is an argument there, and
            so are the registers before it in the order of the ABI.
  possible  Registers that hold something: written, or still as on entry, on at least one path since the last
            call. A call destroys them all, so a register beyond that holds garbage.

`xor ecx,ecx` reads nothing. A text has no addresses, so the calls of one callee are compared as multisets: a
call is LOST if the text cannot give each site a call with at least the proven number, INVENTED if it cannot give
each a call with at most the possible one. Sites are only compared when text and code have the same number of
calls of that callee; the others are counted as unpaired. Floating-point arguments widen `possible`, stack
arguments (behind six registers) make it unlimited. The check counts arguments; it does not compare their values.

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
XMM = {f"{k}mm{i}": f"x{i}" for k in "xy" for i in range(8)}
CLEARS = {"xor", "sub", "pxor", "xorps", "xorpd", "vpxor", "vxorps"}
UNLIMITED = 99


class Site:
    def __init__(self, address, callee):
        self.address, self.callee = address, callee
        self.proven = self.possible = 0
        self.shared = False   # a write that another call or a return may explain as well
        self.beyond = None    # for a jump out of the function: the addresses of the code it goes to, if the file has it
        self.constant = {}    # position of a proven argument -> (value, bytes), if one instruction sets it to a constant
        self.floats = False   # a floating-point register was written since the last call, so positions may shift


def instructions(elf, entry, size):
    code = next(s for s in elf.iter_sections() if s["sh_addr"] == entry and s["sh_size"]).data()[:size]
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    return list(decoder.disasm(code, entry))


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


def sites_of(work, entry, size, names):
    """The calls of a function, each with its bounds; None if the flow of the listing is not understood."""
    with open(work / "one.elf", "rb") as f:
        elf = ELFFile(f)
        symbols = {s["st_value"]: s.name for s in elf.get_section_by_name(".symtab").iter_symbols()
                   if s["st_shndx"] != "SHN_UNDEF" and s.name and s["st_info"]["type"] == "STT_FUNC"}
        body = instructions(elf, entry, size)
        index = {ins.address: i for i, ins in enumerate(body)}
        code_at = [(s["sh_addr"], s["sh_size"]) for s in elf.iter_sections() if s["sh_flags"] & 4]
        tables = None
        follow, calls, returns = [], {}, set()
        for i, ins in enumerate(body):
            m, to = ins.mnemonic.split()[-1], None
            if ins.operands and ins.operands[0].type == X86_OP_IMM:
                to = ins.operands[0].imm
            after = [i + 1] if i + 1 < len(body) else []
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
                reg = ins.operands[0]
                # A tail call restores the stack just before; a switch does not.
                tail = any(b.mnemonic == "pop" or b.op_str.startswith("rsp") for b in body[max(0, i - 3):i]) or not tables
                follow.append([] if tail else [index[t] for t in tables])
                if tail:
                    calls[i] = None
            elif m.startswith("j") and to is not None:
                if to in index:
                    follow.append(after + [index[to]])
                else:
                    follow.append(after)
                    calls[i] = to  # a conditional tail call, or the .cold part
            elif m in ("ret", "ud2", "hlt", "int3"):
                follow.append([])
                if m == "ret":
                    returns.add(i)
            else:
                follow.append(after)
    acts = [effect(ins) for ins in body]
    before = [[] for _ in body]
    for i, targets in enumerate(follow):
        for t in targets:
            before[t].append(i)
    out = {}
    for i, to in calls.items():
        name = "*" if to is None else sem.word(names(symbols[to]) if symbols.get(to, "").startswith("_Z") else symbols.get(to, f"FUN_{to:08x}"))
        out[i] = Site(body[i].address, name)
        if to is not None and body[i].mnemonic.split()[-1] != "call":
            out[i].beyond = next((range(a, a + n) for a, n in code_at if a <= to < a + n and n > 1), None)
    # possible: which registers may hold a value in front of each instruction
    registers = set(ORDER) | set(XMM.values())
    live = [None] * len(body)
    if not body:
        return []
    live[0] = frozenset(registers)
    todo = [0]
    while todo:
        i = todo.pop()
        state = live[i] | acts[i][1]
        if body[i].mnemonic.split()[-1] == "call":
            state = frozenset({"rdx"})  # the second half of a returned pair
        for t in follow[i]:
            merged = state if live[t] is None else live[t] | state
            if merged != live[t]:
                live[t] = frozenset(merged)
                todo.append(t)
    # proven: writes without a reader
    proof = collections.defaultdict(set)
    for i, (_, writes) in enumerate(acts):
        if live[i] is None or body[i].mnemonic.split()[-1] == "call":
            continue
        for r in writes & set(ORDER):
            seen, todo, reached, used = set(), list(follow[i]), set(), i in calls
            while todo and not used:
                k = todo.pop()
                if k in seen:
                    continue
                seen.add(k)
                if r in acts[k][0] and not (k in calls and body[k].mnemonic.split()[-1] == "call" and out[k].callee != "*"):
                    used = True
                elif k in calls:
                    reached.add(k)
                    if body[k].mnemonic.split()[-1].startswith("j") and follow[k]:
                        todo += follow[k]
                elif k in returns:
                    used = r == "rdx"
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
            if body[k].mnemonic.split()[-1] == "call":
                found.add(None)
            elif r in acts[k][1]:
                found.add(k)
            else:
                todo += before[k] or [None]
        return found

    def constant(k):
        ins = body[k]
        ops = ins.operands
        if ins.mnemonic in CLEARS and r_same(ops):
            return 0, ops[0].size
        if ins.mnemonic in ("mov", "movabs") and ops[1].type == X86_OP_IMM:
            return ops[1].imm & (1 << 8 * ops[0].size) - 1, ops[0].size
        return None

    def r_same(ops):
        return len(ops) == 2 and all(o.type == X86_OP_REG for o in ops) and ops[0].reg == ops[1].reg

    result = []
    for i, site in sorted(out.items()):
        if live[i] is None:
            continue
        held = live[i]
        site.proven = max((ORDER.index(r) + 1 for r in proof[i]), default=0)
        n = 0
        while n < 6 and ORDER[n] in held:
            n += 1
        site.possible = UNLIMITED if n == 6 else n + sum(r[0] == "x" for r in held)
        site.floats = any(writers(i, x) - {None} for x in XMM.values())
        for r in proof[i]:
            found = writers(i, r)
            if len(found) == 1 and None not in found:
                value = constant(next(iter(found)))
                if value:
                    site.constant[ORDER.index(r)] = value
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
    for name in ("plain", "variadic", "left", "right"):
        source += f'.section .s{name},"ax",@progbits\n.globl {name}\n.type {name},@function\n{name}: ret\n'
    base_dir = Path.home() / "scratch"
    with tempfile.TemporaryDirectory(dir=base_dir if base_dir.is_dir() else None) as t:
        t = Path(t)
        subprocess.run(["clang", "-c", "-x", "assembler", "-", "-o", t / "o"], input=source, text=True, check=True)
        subprocess.run(["ld", "-e", "f", "--section-start=.s1000=0x1000", "-o", t / "one.elf", t / "o"], check=True)
        with open(t / "one.elf", "rb") as f:
            size = next(s["st_size"] for s in ELFFile(f).get_section_by_name(".symtab").iter_symbols() if s.name == "f")
        got = [(s.callee, s.proven, s.possible) for s in sites_of(t, 0x1000, size, sem.Names())]
        assert sites_of(t, 0x1000, size, sem.Names())[0].constant == {1: (1, 4), 2: (0, 4)}
    assert [g[:2] for g in got] == [("*", 3), ("plain", 0), ("variadic", 4), ("plain", 1), ("left", 1), ("right", 1)], got
    assert got[1][2] == 0 and got[2][2] == 4 and got[4][2] >= 2, got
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
