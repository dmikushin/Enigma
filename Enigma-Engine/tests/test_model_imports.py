#!/usr/bin/env python3
"""The model records of imported functions, compared with Ghidra's dump of the same small ELF.

usage: test_model_imports.py ENIGMA_MODEL_DUMP WORK_DIRECTORY [CHECK...]
       test_model_imports.py --self-test

Each fixture ELF is dumped by enigma_model_dump and its records of imported functions are compared
with tests/corpus/imports/NAME.ghidra.jsonl, made by Ghidra 12.1.2 with tools/facts/ModelDump.java.
The checks are the record kinds:
    external-location   the external function (key "external NAME"): no body, name, library, flags
    external-block      the function in the memory block EXTERNAL: body, thunked, library, name, flags
    plt-stub            the PLT stub function: thunked to the block function (or the external function
                        when the undefined symbol has the PLT entry as its value), library, name, flags
    prototype-<field>   the library prototype of an imported record whose Ghidra signature source is
                        IMPORTED, for field in params (parameter count and types), return, varargs,
                        source, storage
    type-set            the program's data types against Ghidra's TypeDump.java dump: one type per
                        name, and Ghidra's length and category path for every name both sides have
With no CHECK all checks run.
"""
import collections
import json
import os
import re
import subprocess
import sys

ENGINE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ENGINE_ROOT, "tests", "corpus")
IMPORTS = os.path.join(CORPUS, "imports")

# (ELF, Ghidra dump, address shift from Ghidra's program to Enigma's)
FIXTURES = [
    (os.path.join(CORPUS, "x64_dyn.elf"), os.path.join(IMPORTS, "x64_dyn.ghidra.jsonl"), 0x100000),
    (os.path.join(CORPUS, "loader", "thunk.elf"), os.path.join(IMPORTS, "thunk.ghidra.jsonl"), 0),
    (os.path.join(IMPORTS, "mangled.elf"), os.path.join(IMPORTS, "mangled.ghidra.jsonl"), 0x100000),
]

# The wchar_t reproducers: wchar.so has a C++ demangled function using wchar_t *, so the
# Demangled Signatures analyzer makes a root StructureDataType("wchar_t") before Apply Data
# Archives; wchar_c.so has no such function. The archive's wchar_t is a 4-byte built-in; only
# the prototype checks apply (these two shared objects also have unresolved externals that
# Ghidra creates and Enigma does not, which the record-kind checks would report).
WCHAR_FIXTURES = [
    (os.path.join(IMPORTS, "wchar.so"), os.path.join(IMPORTS, "wchar.ghidra.jsonl"), 0x100000),
    (os.path.join(IMPORTS, "wchar_c.so"), os.path.join(IMPORTS, "wchar_c.ghidra.jsonl"), 0x100000),
]

# Ghidra TypeDump.java dumps of the fixtures' data types
TYPES = {
    "x64_dyn.elf": "x64_dyn.types.jsonl",
    "thunk.elf": "thunk.types.jsonl",
    "mangled.elf": "mangled.types.jsonl",
    "wchar.so": "wchar.types.jsonl",
    "wchar_c.so": "wchar_c.types.jsonl",
}

# The fields of an imported function record that this comparison covers: where it is, what it is
# called, and its flags. Signatures of imports are the separate signature differential.
FIELDS = ("min", "max", "size", "ranges", "name", "thunk", "thunked", "inline", "library", "external")


def load(path):
    records = [json.loads(line) for line in open(path)]
    return {
        "meta": next(r for r in records if r["k"] == "meta"),
        "blocks": [r for r in records if r["k"] == "blk"],
        "functions": [r for r in records if r["k"] == "fn"],
    }


def hexint(s):
    if not isinstance(s, str) or not s or ":" in s:
        return None
    try:
        return int(s, 16)
    except ValueError:
        return None


def shift_addr(s, shift):
    v = hexint(s)
    return f"{v - shift:x}" if v is not None else s


def in_block(blocks, name, address):
    v = hexint(address)
    return v is not None and any(
        b["name"] == name and hexint(b["start"]) <= v <= hexint(b["end"]) for b in blocks)


def check_external_location(g, e, shift, wrong):
    """An external function has no body; its name, library and flags are the external record's."""
    ghidra = {f["entry"]: f for f in g["functions"] if f["entry"].startswith("external ")}
    enigma = {f["entry"]: f for f in e["functions"] if f["entry"].startswith("external ")}
    for key in sorted(set(ghidra) | set(enigma)):
        gf, ef = ghidra.get(key), enigma.get(key)
        if ef is None:
            wrong.append(f"{key}: no external function record in Enigma")
            continue
        if gf is None:
            wrong.append(f"{key}: Enigma has an external function record Ghidra does not ({ef['name']})")
            continue
        for field in FIELDS:
            if gf.get(field) != ef.get(field):
                wrong.append(f"{key}: {field} Ghidra {gf.get(field)!r}, Enigma {ef.get(field)!r}")


def block_functions(d):
    """{offset within the EXTERNAL block: function record}, and the block, if the program has one."""
    blk = next((b for b in d["blocks"] if b["name"] == "EXTERNAL"), None)
    if blk is None:
        return None, {}
    base, end = hexint(blk["start"]), hexint(blk["end"])
    out = {}
    for f in d["functions"]:
        v = hexint(f["entry"])
        if v is not None and base <= v <= end:
            out[v - base] = f
    return blk, out


def check_external_block(g, e, shift, wrong):
    """The function in the EXTERNAL block: a one-byte thunk of the external function, same name and library."""
    gb, gf = block_functions(g)
    eb, ef = block_functions(e)
    if gb is None:
        return
    if eb is None:
        wrong.append("Enigma has no block EXTERNAL")
        return
    gbase, ebase = hexint(gb["start"]), hexint(eb["start"])
    for off in sorted(set(gf) | set(ef)):
        x, y = gf.get(off), ef.get(off)
        if y is None:
            wrong.append(f"EXTERNAL+{off:#x}: no function in Enigma ({x['name']})")
            continue
        if x is None:
            wrong.append(f"EXTERNAL+{off:#x}: Enigma has a function Ghidra does not ({y['name']})")
            continue
        for field in ("size", "ranges", "name", "thunk", "thunked", "inline", "library", "external"):
            if x.get(field) != y.get(field):
                wrong.append(f"EXTERNAL+{off:#x}: {field} Ghidra {x.get(field)!r}, Enigma {y.get(field)!r}")
        for field, gbase, ebase in (("min", gbase, ebase), ("max", gbase, ebase)):
            gv, ev = hexint(x.get(field)), hexint(y.get(field))
            if (gv is None) != (ev is None) or (gv is not None and gv - gbase != ev - ebase):
                wrong.append(f"EXTERNAL+{off:#x}: {field} Ghidra {x.get(field)!r}, Enigma {y.get(field)!r}")


def is_import_stub(f, block, block_base, block_end):
    """A function of memory (not the EXTERNAL-block thunk) whose thunk target is an imported function."""
    if not f["thunk"] or f["external"]:
        return False
    entry = hexint(f["entry"])
    if entry is None or (block_base is not None and block_base <= entry <= block_end):
        return False
    target = f["thunked"]
    if target.startswith("external "):
        return True
    return block_base is not None and hexint(target) is not None and block_base <= hexint(target) <= block_end


def check_plt_stub(g, e, shift, wrong):
    """The PLT stub of an import thunks to its EXTERNAL-block function (or to its external function)."""
    enigma = {f["entry"]: f for f in e["functions"]}
    gb, gf = block_functions(g)
    eb, _ = block_functions(e)
    gbase = hexint(gb["start"]) if gb else None
    gend = hexint(gb["end"]) if gb else None
    ebase = hexint(eb["start"]) if eb else None
    eend = hexint(eb["end"]) if eb else None
    seen = set()
    for gf_ in g["functions"]:
        if gbase is not None and gbase <= (hexint(gf_["entry"]) or -1) <= gend:
            continue  # the function in the EXTERNAL block itself, checked by external-block
        if not is_import_stub(gf_, gb, gbase, gend):
            continue
        target = gf_["thunked"]
        gf_ = dict(gf_)
        key = shift_addr(gf_["entry"], shift)
        seen.add(key)
        en = enigma.get(key)
        name = gf_["entry"] + f" ({gf_['name']})"
        if en is None:
            wrong.append(f"{name}: no PLT stub function in Enigma")
            continue
        for field in ("name", "thunk", "inline", "library", "external"):
            if gf_[field] != en[field]:
                wrong.append(f"{name}: {field} Ghidra {gf_[field]!r}, Enigma {en[field]!r}")
        for field in ("size", "ranges"):
            if gf_[field] != en[field]:
                wrong.append(f"{name}: {field} Ghidra {gf_[field]!r}, Enigma {en[field]!r}")
        for field in ("min", "max"):
            gv = hexint(gf_[field])
            gv = gv - shift if gv is not None else None
            ev = hexint(en[field])
            if gv != ev:
                wrong.append(f"{name}: {field} Ghidra {gf_[field]!r}, Enigma {en[field]!r}")
        if target.startswith("external "):
            want = target
        else:
            want = f"{ebase + (hexint(target) - gbase):x}"
        if en["thunked"] != want:
            wrong.append(f"{name}: thunked Ghidra {target!r}, Enigma {en['thunked']!r}, want {want!r}")
    for ef in e["functions"]:
        if not is_import_stub(ef, eb, ebase, eend):
            continue
        if ef["entry"] in seen:
            continue
        # An extra Enigma stub need not be in the Ghidra dump; without the union it was invisible.
        wrong.append(f"{ef['entry']} ({ef['name']}): Enigma has a PLT stub function Ghidra does not")


def self_test():
    """A negative case: a spurious Enigma external or PLT stub record must be flagged."""
    def fn(entry, **kw):
        r = {field: None for field in FIELDS}
        r.update(entry=entry, name="", thunk=False, thunked="", external=False)
        r.update(kw)
        return r

    wrong = []
    check_external_location(
        {"blocks": [], "functions": [fn("external a", name="a")]},
        {"blocks": [], "functions": [fn("external a", name="a"), fn("external ghost", name="ghost")]},
        0, wrong)
    ok_external = any("external ghost" in w for w in wrong)
    print(("[PASS] " if ok_external else "[FAIL] ") + "negative.external-location")

    blk = {"name": "EXTERNAL", "start": "1000", "end": "100f"}
    stub = fn("200", name="f", thunk=True, external=False, thunked="external f",
              min="200", max="205", size=6, ranges=1, inline=False, library="<EXTERNAL>")
    extra = fn("208", name="ghost", thunk=True, external=False, thunked="external f",
               min="208", max="20d", size=6, ranges=1, inline=False, library="<EXTERNAL>")
    wrong = []
    check_plt_stub(
        {"blocks": [blk], "functions": [fn("external f", name="f"), dict(stub)]},
        {"blocks": [dict(blk)], "functions": [dict(stub), extra]},
        0, wrong)
    ok_plt = any("208" in w and "ghost" in w for w in wrong)
    print(("[PASS] " if ok_plt else "[FAIL] ") + "negative.plt-stub")
    return 0 if ok_external and ok_plt else 1


def import_pairs(g, e, shift):
    """(label, Ghidra record, Enigma record) for imported functions Ghidra gives a library
    prototype (signature source IMPORTED): the external function, its EXTERNAL-block function and
    its PLT stub."""
    enigma = {f["entry"]: f for f in e["functions"]}
    gb, gf = block_functions(g)
    _, ef = block_functions(e)
    gbase = hexint(gb["start"]) if gb else None
    for f in g["functions"]:
        if f["entry"].startswith("external ") and f.get("src") == "IMPORTED":
            yield f["entry"], f, enigma.get(f["entry"])
    for off, f in sorted(gf.items()):
        if f.get("src") == "IMPORTED":
            yield f"EXTERNAL+{off:#x}", f, ef.get(off)
    for f in g["functions"]:
        if not f["thunk"] or f["external"] or f.get("src") != "IMPORTED":
            continue
        entry = hexint(f["entry"])
        if gbase is not None and entry is not None and gbase <= entry <= hexint(gb["end"]):
            continue  # the function in the EXTERNAL block itself
        target = f["thunked"]
        is_import = target.startswith("external ") or (
            gbase is not None and hexint(target) is not None and gbase <= hexint(target) <= hexint(gb["end"]))
        if is_import:
            yield f["entry"], f, enigma.get(shift_addr(f["entry"], shift))


def check_prototype_field(g, e, shift, wrong, fields):
    for label, gf, ef in import_pairs(g, e, shift):
        if ef is None:
            wrong.append(f"{label}: no Enigma function record ({gf['name']})")
            continue
        for field in fields:
            if gf.get(field) != ef.get(field):
                wrong.append(f"{label} ({gf['name']}): {field} Ghidra {gf.get(field)!r}, Enigma {ef.get(field)!r}")


def check_prototype_params(g, e, shift, wrong):
    check_prototype_field(g, e, shift, wrong, ("nparams", "params"))


def check_prototype_return(g, e, shift, wrong):
    check_prototype_field(g, e, shift, wrong, ("ret",))


def check_prototype_varargs(g, e, shift, wrong):
    check_prototype_field(g, e, shift, wrong, ("varargs",))


def check_prototype_source(g, e, shift, wrong):
    check_prototype_field(g, e, shift, wrong, ("src",))


def check_prototype_storage(g, e, shift, wrong):
    check_prototype_field(g, e, shift, wrong, ("storage",))


def load_types(path):
    out = []
    for line in open(path):
        r = json.loads(line)
        if r.get("k") == "typ":
            out.append(r)
    return out


def normalize_type(t):
    """(name, path) without PointerDataType's bit-size suffix on a pointer name; that suffix is
    not part of Ghidra's pointer name, and the path carries the same name."""
    m = re.match(r"^(.* \*)\d+$", t["name"])
    if not m:
        return t["name"], t["path"]
    name = m.group(1)
    suffix = "/" + t["name"]
    path = t["path"][:-len(suffix)] + "/" + name if t["path"].endswith(suffix) else t["path"]
    return name, path


def check_type_set(etypes, gtypes, wrong):
    """One data type per name (Ghidra's type manager has one per name), and Ghidra's length and
    category path for every name both sides have. PointerDataType names a pointer with its bit
    size after the '*'; that suffix is not part of Ghidra's pointer name."""
    by_name = collections.defaultdict(list)
    for t in etypes:
        by_name[t["name"]].append(t)
    for name, items in sorted(by_name.items()):
        if len(items) > 1:
            wrong.append(f"{name}: {len(items)} Enigma types: " +
                         ", ".join(f"{x['path']}:{x['length']}" for x in items))
    normalized = collections.defaultdict(list)
    paths = {}
    for t in etypes:
        name, path = normalize_type(t)
        normalized[name].append(t)
        paths[id(t)] = path
    compared = 0
    for g in gtypes:
        items = normalized.get(g["name"])
        if not items:
            continue
        compared += 1
        if len(items) != 1:
            wrong.append(f"{g['name']}: Ghidra {g['path']}:{g['length']}, Enigma has {len(items)} types: " +
                         ", ".join(f"{x['path']}:{x['length']}" for x in items))
        else:
            if items[0]["length"] != g["length"]:
                wrong.append(f"{g['name']}: length Ghidra {g['length']}, Enigma {items[0]['length']} "
                             f"({items[0]['path']})")
            if paths[id(items[0])] != g["path"]:
                wrong.append(f"{g['name']}: path Ghidra {g['path']!r}, Enigma {paths[id(items[0])]!r}")
    if compared == 0:
        wrong.append("no Ghidra type name found in Enigma's types")


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        return self_test()
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    tool, work, checks = sys.argv[1], sys.argv[2], (sys.argv[3:] or
                                                    ["external-location", "external-block", "plt-stub",
                                                     "prototype-params", "prototype-return",
                                                     "prototype-varargs", "prototype-source",
                                                     "prototype-storage", "type-set"])
    os.makedirs(work, exist_ok=True)
    for check in checks:
        if globals().get("check_" + check.replace("-", "_")) is None:
            sys.exit(f"no check '{check}'")
    failed = compared = 0
    runs = [(elf, ghidra, shift, checks) for elf, ghidra, shift in FIXTURES]
    wchar_checks = [c for c in checks if c.startswith("prototype-") or c == "type-set"]
    if wchar_checks:
        runs += [(elf, ghidra, shift, wchar_checks) for elf, ghidra, shift in WCHAR_FIXTURES]
    for elf, ghidra, shift, fixture_checks in runs:
        base = os.path.basename(elf)
        out = os.path.join(work, base + ".jsonl")
        types_out = os.path.join(work, base + ".types.jsonl")
        cmd = [tool, elf, out]
        if "type-set" in fixture_checks:
            cmd += ["--types", types_out]
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if r.returncode != 0:
            print(r.stdout[-2000:])
            sys.exit(f"enigma_model_dump failed on {elf}")
        g, e = load(ghidra), load(out)
        wrong = []
        for check in fixture_checks:
            if check == "type-set":
                if base not in TYPES:
                    wrong.append(f"no Ghidra type dump for {base}")
                else:
                    check_type_set(load_types(types_out),
                                   load_types(os.path.join(IMPORTS, TYPES[base])), wrong)
            else:
                fn = globals().get("check_" + check.replace("-", "_"))
                fn(g, e, shift, wrong)
        compared += len(g["functions"])
        if wrong:
            failed += 1
            print(f"[FAIL] {base}: " + ", ".join(fixture_checks))
            for w in wrong[:30]:
                print("   ", w)
        else:
            print(f"[PASS] {base}: " + ", ".join(fixture_checks))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
