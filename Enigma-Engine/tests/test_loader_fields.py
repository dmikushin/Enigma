#!/usr/bin/env python3
"""Compare one field of what the loader gives to a program with what Ghidra's loader gives.

    test_loader_fields.py DUMP_TOOL FIELD [--input ELF GHIDRA_DUMP]...

DUMP_TOOL is enigma_dump_loader. Without --input the ELF files are those of tests/corpus and
tests/corpus/loader, whose Ghidra dumps tests/corpus/loader/build.py made. Every dump is compared at the
image base Ghidra used, so the position-independent files are compared at 0 and at Ghidra's default.
Nothing is sampled. An accepted difference is named where the field is compared.
"""
import argparse, collections, hashlib, os, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOADER = HERE / "corpus" / "loader"
FIELDS = {}

def field(f):
    FIELDS[f.__name__] = f
    return f

def read(path):
    d = collections.defaultdict(list)
    for line in open(path, encoding="utf-8"):
        p = line.rstrip("\n").split("\t")
        d[p[0]].append(p[1:])
    assert "end" in d, f"{path} is incomplete"
    return d

PT_GNU_RELRO, STT_NOTYPE, STT_FUNC, STB_GNU_UNIQUE = 0x6474e552, 0, 2, 10
JUMP_SLOTS = {"7", "22", "1026"}         # x86, ARM, AArch64

number = lambda s: int(s, 16)
number_or = lambda s: int(s, 0)
Block = collections.namedtuple("Block", "start size name perm initialized content")

class Pair:
    """Both dumps of one file at one image base."""
    def __init__(self, tool, elf, ghidra):
        self.elf = Path(elf).read_bytes()
        self.g = g = read(ghidra)
        self.base = number(g["image_base"][0][0])
        self.shift = self.base - number(g["elf_image_base"][0][0])     # what Ghidra adds to a link-time address
        with tempfile.TemporaryDirectory() as d:
            # An executable (ET_EXEC) stays where it is linked. Its image base is a page for Enigma only.
            moved = [hex(self.base)] if 3 in (self.elf[16], self.elf[17]) else []
            r = subprocess.run([tool, elf, d, *moved], stderr=subprocess.PIPE, text=True)
            assert r.returncode == 0, f"{tool} fails on {elf}: {r.stderr}"
            self.e = e = read(Path(d) / "dump.tsv")
            self.eblocks = {}
            for space, start, size, name, perm, init, file in e["block"]:
                assert number(start) not in self.eblocks, f"two blocks at {start}"
                self.eblocks[number(start)] = Block(number(start), number(size), name, perm, init == "initialized",
                                                    (Path(d) / file).read_bytes() if file != "-" else None)
        self.gblocks, self.external = {}, range(0)
        for space, start, size, name, perm, init, sha, _, artificial, _ in g["block"]:
            if space != "ram": continue
            b = Block(number(start), number(size), name, perm, number(init) != 0, sha)
            if artificial == "artificial": self.external = range(b.start, b.start + b.size)
            else: self.gblocks[b.start] = b
        # Enigma has the block too, in a small image further behind it (BinaryLoader::placeELFExternals). An
        # address in it is compared as the distance from its start, in `undefined` and `words`.
        block = next((b for b in self.eblocks.values() if b.name == "EXTERNAL"), None)
        self.eexternal = range(block.start, block.start + block.size) if block else range(0)
        self.eblocks = {k: b for k, b in self.eblocks.items() if b is not block}
        self.in_block = lambda external, a: f"EXTERNAL+{a - external.start:#x}" if a in external else hex(a)
        self.relro = [range(number(v) + self.shift, number(v) + self.shift + number(m))
                      for _, kind, _, _, v, _, m in g["phdr"] if number_or(kind) == PT_GNU_RELRO]
        # (address, name) -> type of every defined symbol; the undefined ones by name
        self.types, self.undefined = {}, {}
        for _, _, name, value, _, kind, _, section, _ in g["esym"]:
            if section == "0": self.undefined[name] = (int(kind), number(value))
            else: self.types.setdefault((number(value) + (self.shift if section != "65521" else 0), name), int(kind))
        self.gsymbols = {(number(a), name): kind for space, a, name, kind, *_ in g["psym"] if space == "ram" and number(a) not in self.external}
        self.esymbols = {}
        for space, a, name, kind, *_ in e["psym"]:
            if space == "ram" and number(a) not in self.eexternal and self.esymbols.get((number(a), name)) != "FUNCTION":
                self.esymbols[(number(a), name)] = kind

    def functions(self):
        """The name of every function by address, for Ghidra and for Enigma."""
        g, e = ({a: name for (a, name), kind in symbols.items() if kind == "FUNCTION"} for symbols in (self.gsymbols, self.esymbols))
        # Ghidra's demangler, an analysis, makes the mangled function symbol of an address name the function. Enigma's
        # loader does, because its analyzers look at the name of the function only.
        for (a, name), kind in self.types.items():
            if kind == STT_FUNC and name.startswith("_Z") and "@" not in name and a in g and not g[a].startswith("_Z"): g[a] = name
        return g, e

    def memory(self, start, size):
        """Enigma's bytes from start on: None if a part is absent, "uninitialized" if none has bytes."""
        parts, at = [], start
        while at < start + size:
            b = next((b for b in self.eblocks.values() if b.start <= at < b.start + b.size), None)
            if b is None: return None
            end = min(start + size, b.start + b.size)
            parts.append(b.content[at - b.start:end - b.start] if b.initialized else None)
            at = end
        if all(p is None for p in parts): return "uninitialized"
        return None if None in parts else b"".join(parts)

    def file_word(self, address, size):
        for _, kind, _, offset, v, n, _ in self.g["phdr"]:
            at = address - self.shift - number(v)
            if kind == "1" and 0 <= at < number(n): return int.from_bytes(self.elf[number(offset) + at:][:size], "little")

def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("tool")
    p.add_argument("field", choices=sorted(FIELDS))
    p.add_argument("--input", nargs=2, action="append", metavar=("ELF", "GHIDRA_DUMP"))
    a = p.parse_args()
    if not a.input:
        a.input = []
        for dump in sorted(LOADER.glob("*.ghidra.tsv")):
            name = dump.name.split(".")[0] + ".elf"
            a.input.append((LOADER / name if (LOADER / name).exists() else HERE / "corpus" / name, dump))
    failed = compared = 0
    for elf, dump in a.input:
        wrong, count = FIELDS[a.field](Pair(a.tool, elf, dump))
        compared += count
        failed += len(wrong)
        print(f"[{'FAIL' if wrong else 'PASS' if count else 'NONE'}] {Path(dump).name}: {a.field}: {count} compared, {len(wrong)} wrong")
        for w in wrong[:20]: print("   ", w)
    if not compared:
        print(f"NOTHING COMPARED: no input has anything for the field {a.field}; this is no pass")
        sys.exit(3)
    sys.exit(1 if failed else 0)

def differences(ghidra, enigma):
    """Of two dictionaries: what is wrong, and how much was compared."""
    keys = ghidra.keys() | enigma.keys()
    shown = lambda k: hex(k) if isinstance(k, int) else " ".join(hex(x) if isinstance(x, int) else str(x) for x in k) if isinstance(k, tuple) else k
    return [f"{shown(k)}: Ghidra {ghidra.get(k, 'has none')}, Enigma {enigma.get(k, 'has none')}"
            for k in sorted(keys, key=str) if ghidra.get(k) != enigma.get(k)], len(keys)

# --- fields ------------------------------------------------------------------------------------------

@field
def undefined(p):
    """Every undefined symbol: whether it is a function, and its place in the EXTERNAL block; the needed libraries."""
    slots = {name for _, kind, _, name, *_ in p.g["preloc"] if kind in JUMP_SLOTS}
    ghidra = {}
    for space, a, name, kind, _, _, _, thunk in p.g["psym"]:
        if space != "ram" or number(a) not in p.external: continue
        # Ghidra makes the function of an untyped symbol in its analysis, from the PLT entry; Enigma in the loader.
        function = kind == "FUNCTION" or p.undefined[name][0] == STT_NOTYPE and name in slots
        ghidra[name] = ("function" if function else "label", p.in_block(p.external, number(a)))
    enigma = {name: ("function" if kind == "FUNCTION" else "label", p.in_block(p.eexternal, number(a))) for space, a, name, kind, *_ in p.e["psym"] if space == "EXTERNAL"}
    # An undefined symbol with a value has no place in the block. The value is its PLT entry, where a function of
    # that name is. The address in the library is a number of each program's own. Accepted difference: Ghidra's
    # function at the entry is a thunk of the one in the library. Enigma's is not marked as one, because the
    # bridge gives a thunk no prototype, and then a call of it loses its arguments.
    for name, (_, value) in p.undefined.items():
        if not value: continue
        entries = lambda rows: sorted(r[1] for r in rows if r[0] == "ram" and r[2:4] == [name, "FUNCTION"])
        library = lambda rows: "function" if any(r[0] == "EXTERNAL" and r[2:4] == [name, "FUNCTION"] for r in rows) else "none"
        outside = lambda a: a if a.startswith("EXTERNAL+") else "outside the block"
        ghidra[name] = (library(p.g["psym"]), "outside the block", "entry", entries(p.g["psym"]))
        enigma[name] = (library(p.e["psym"]), outside(enigma[name][1]) if name in enigma else "none", "entry", entries(p.e["psym"]))
    wrong, count = differences(ghidra, enigma)
    if len(p.external) != len(p.eexternal): wrong.append(f"size of the block: Ghidra {len(p.external):#x}, Enigma {len(p.eexternal):#x}")
    have = {name for name, in p.e["library"]}
    wrong += [f"needed library {n} is missing" for n in needed(p.elf) if n not in have]
    return wrong, count

def needed(elf):
    return [name for tag, name in dynamic_table(elf) if tag == 1]

def dynamic_table(elf):
    """(tag, value) of every entry; the value of DT_NEEDED is the name."""
    wide = elf[4] == 2
    word = lambda at: struct.unpack_from("<Q" if wide else "<I", elf, at)[0]
    shoff, size, step = word(40 if wide else 32), 64 if wide else 40, 8 if wide else 4
    count = struct.unpack_from("<H", elf, 60 if wide else 48)[0]
    entries = []
    for i in range(count):
        at = shoff + i * size
        if struct.unpack_from("<I", elf, at + 4)[0] != 6: continue
        strings = word(shoff + size * struct.unpack_from("<I", elf, at + (40 if wide else 24))[0] + (24 if wide else 16))
        for d in range(word(at + (24 if wide else 16)), word(at + (24 if wide else 16)) + word(at + (32 if wide else 20)), 2 * step):
            tag, value = word(d), word(d + step)
            if tag == 0: break
            entries.append((tag, elf[strings + value:].split(b"\0")[0].decode() if tag == 1 else value))
    return entries

@field
def segment_bytes(p):
    """The blocks, and the content of those that Ghidra makes from a part of a segment outside every section."""
    wrong = []
    for b in p.gblocks.values():
        have = p.memory(b.start, b.size)
        if have is None: wrong.append(f"{b.start:#x}, {b.size:#x} bytes of {b.name}: not in memory")
        elif b.name.startswith("segment_") and b.initialized and \
             (have == "uninitialized" or hashlib.sha256(have).hexdigest() != b.content):
            wrong.append(f"{b.start:#x} {b.name}: other content")
    for b in p.eblocks.values():
        if not any(g.start <= b.start and b.start + b.size <= g.start + g.size for g in p.gblocks.values()):
            wrong.append(f"{b.start:#x} {b.name}: a block Ghidra does not have")
    return wrong, len(p.gblocks)

@field
def permissions(p):
    """Permissions of the memory after relocation. The block of the ELF header is `header_permissions`."""
    wrong, count = [], 0
    for g in p.gblocks.values():
        for b in p.eblocks.values():
            both = range(max(g.start, b.start), min(g.start + g.size, b.start + b.size))
            if not both or g.start == p.base: continue
            count += 1
            # Ghidra sets .got.plt read-only when it marks it up; the program can write to it at run time.
            if g.name == ".got.plt" and g.perm == "r--" and b.perm == "rw-" and not any(both.start in r for r in p.relro): continue
            if g.perm != b.perm: wrong.append(f"{both.start:#x} {g.name}: Ghidra {g.perm}, Enigma {b.perm}")
    return wrong, count

@field
def function_names(p):
    """The name of each function, and every other STT_FUNC symbol as a label."""
    g, e = p.functions()
    wrong, count = differences({a: g[a] for a in g.keys() & e.keys()}, {a: e[a] for a in g.keys() & e.keys()})
    for key, kind in p.types.items():
        if kind != STT_FUNC or key not in p.gsymbols: continue
        count += 1
        if key not in p.esymbols: wrong.append(f"{key[0]:#x} {key[1]}: dropped")
    return wrong, count

@field
def entry_functions(p):
    """The function at every address the dynamic table names, and every function named after its place there."""
    size, dynamic = 8 if p.elf[4] == 2 else 4, dict(dynamic_table(p.elf))
    addresses = {dynamic[tag] + p.shift for tag in (12, 13) if tag in dynamic}                      # DT_INIT, DT_FINI
    relocated = {number(a): number(w) for a, _, _, _, status, _, w in p.g["preloc"] if status == "APPLIED"}
    for tag, length in ((25, 27), (26, 28), (32, 33)):                                              # DT_*_ARRAY
        for at in range(dynamic.get(tag, 0) + p.shift, dynamic.get(tag, 0) + p.shift + dynamic.get(length, 0), size):
            addresses.add(relocated[at] if at in relocated else p.file_word(at, size))
    made = lambda name: name.startswith(("_DT_", "_INIT_", "_FINI_", "_PREINIT_"))
    g, e = p.functions()
    return differences({a: name for a, name in g.items() if a in addresses or made(name)},
                       {a: name for a, name in e.items() if a in addresses or made(name)})

@field
def relocations(p):
    """Every relocation record: address, type, symbol index, symbol, addend."""
    addends = collections.defaultdict(list)
    for a, kind, symbol, addend in p.g["ereloc"]: addends[(number(a) + p.shift, kind, symbol)].append(addend)
    ghidra, enigma = collections.Counter(), collections.Counter()
    for a, kind, symbol, name, status, *_ in p.g["preloc"]:
        if status == "APPLIED_OTHER": continue      # not in the file: Ghidra moves the address of _DYNAMIC in GOT[0]
        addend = addends[(number(a), kind, symbol)].pop(0)
        size = 8 if p.elf[4] == 2 else 4
        if addend == "implicit": addend = hex(p.file_word(number(a), size))
        ghidra[(number(a), kind, symbol, name, addend)] += 1
    for a, kind, symbol, name, _, _, addend in p.e["preloc"]:
        enigma[(number(a), kind, symbol, name, addend)] += 1
    return differences(ghidra, enigma)

@field
def initialized(p):
    """Whether a block has bytes."""
    has = lambda b: p.memory(b.start, b.size) not in (None, "uninitialized")
    return differences({b.start: b.initialized for b in p.gblocks.values()},
                       {b.start: has(b) for b in p.gblocks.values()})

@field
def words(p):
    """The value at every relocated address, and which records say that the loader wrote it."""
    ghidra, enigma = {}, {}
    state = lambda side: {(number(a), "status"): (status, length) for a, _, _, _, status, length, *_ in p.__dict__[side]["preloc"]
                          if status != "APPLIED_OTHER"}
    for a, kind, _, name, status, length, word in p.g["preloc"]:
        if status != "APPLIED": continue
        ghidra[number(a)] = p.in_block(p.external, number(word))
        have = p.memory(number(a), int(length))
        enigma[number(a)] = p.in_block(p.eexternal, int.from_bytes(have, "little")) if isinstance(have, bytes) else have
    return differences({**ghidra, **state("g")}, {**enigma, **state("e")})

@field
def slot_labels(p):
    """No label with the name of the import at a relocated address."""
    slots = {(number(a), name) for a, _, _, name, *_ in p.g["preloc"] if name}
    return [f"{a:#x} {name}: a label only Enigma has" for a, name in sorted(slots) if (a, name) in p.esymbols and (a, name) not in p.gsymbols], len(slots)

@field
def untyped_symbols(p):
    """STT_NOTYPE symbols."""
    named = {key for key, kind in p.types.items() if kind == STT_NOTYPE}
    return differences({k: "a symbol" for k in named if k in p.gsymbols}, {k: "a symbol" for k in named if k in p.esymbols})

@field
def header_permissions(p):
    """Permissions of the block that holds the ELF header."""
    return differences({p.base: p.gblocks[p.base].perm}, {p.base: p.eblocks[p.base].perm})

@field
def binding(p):
    """The binding of every defined symbol, and the addresses that are external entry points."""
    ghidra, unique, count = set(), set(), 0
    bindings = collections.defaultdict(set)
    for _, _, name, value, _, kind, b, section, _ in p.g["esym"]:
        if section == "0" or not name or number(value) == 0: continue
        a = number(value) + (p.shift if section != "65521" and kind != "6" else 0)
        # ElfSymbol.getBind() shifts a signed byte: STB_GNU_UNIQUE reads as -6 and is neither global nor weak for Ghidra.
        bindings[(a, name)].add(int(b) & 15)
        if int(b) & 15 == STB_GNU_UNIQUE and kind != "6": unique.add(a)     # the value of a TLS symbol is no address
    entries = {number(r[1]) for r in p.g["psym"] if r[0] == "ram" and r[6] == "entry"}
    have = {number(r[1]) for r in p.e["psym"] if r[0] == "ram" and r[5] == "entry"}
    wrong = [f"{a:#x}: an entry point only for {'Ghidra' if a in entries else 'Enigma'}" for a in sorted(entries ^ (have - (unique - entries)))]
    wrong += [f"{a:#x}: STB_GNU_UNIQUE is no entry point" for a in sorted(unique - have)]
    shown = {(number(a), name): int(b) for name, a, b in p.e["symbol"]}
    for (a, name), b in bindings.items():
        if shown.get((a, name)) not in b: wrong.append(f"{a:#x} {name}: binding {sorted(b)}, Enigma {shown.get((a, name))}")
    return wrong, len(entries) + len(bindings)

@field
def single_labels(p):
    """No symbol twice."""
    count = collections.Counter((space, number(a), name) for space, a, name, kind, *_ in p.e["psym"] if kind != "FUNCTION")
    return [f"{s} {a:#x} {n}: {c} times" for (s, a, n), c in count.items() if c > 1], len(count)

if __name__ == "__main__":
    main()
