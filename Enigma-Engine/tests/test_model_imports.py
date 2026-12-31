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
With no CHECK all three run.
"""
import json
import os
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


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        return self_test()
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    tool, work, checks = sys.argv[1], sys.argv[2], (sys.argv[3:] or
                                                    ["external-location", "external-block", "plt-stub"])
    os.makedirs(work, exist_ok=True)
    failed = compared = 0
    for elf, ghidra, shift in FIXTURES:
        out = os.path.join(work, os.path.basename(elf) + ".jsonl")
        r = subprocess.run([tool, elf, out], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if r.returncode != 0:
            print(r.stdout[-2000:])
            sys.exit(f"enigma_model_dump failed on {elf}")
        g, e = load(ghidra), load(out)
        wrong = []
        for check in checks:
            fn = globals().get("check_" + check.replace("-", "_"))
            if fn is None:
                sys.exit(f"no check '{check}'")
            fn(g, e, shift, wrong)
        compared += len(g["functions"])
        if wrong:
            failed += 1
            print(f"[FAIL] {os.path.basename(elf)}: " + ", ".join(checks))
            for w in wrong[:30]:
                print("   ", w)
        else:
            print(f"[PASS] {os.path.basename(elf)}: " + ", ".join(checks))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
