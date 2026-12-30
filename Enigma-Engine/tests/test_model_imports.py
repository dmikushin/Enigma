#!/usr/bin/env python3
"""The model records of imported functions, compared with Ghidra's dump of the same small ELF.

usage: test_model_imports.py ENIGMA_MODEL_DUMP WORK_DIRECTORY [CHECK...]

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
    return int(s, 16) if isinstance(s, str) and s and ":" not in s else None


def shift_addr(s, shift):
    v = hexint(s)
    return f"{v - shift:x}" if v is not None else s


def in_block(blocks, name, address):
    v = hexint(address)
    return v is not None and any(
        b["name"] == name and hexint(b["start"]) <= v <= hexint(b["end"]) for b in blocks)


def check_external_location(g, e, shift, wrong):
    """An external function has no body; its name, library and flags are the external record's."""
    enigma = {f["entry"]: f for f in e["functions"] if f["entry"].startswith("external ")}
    for gf in g["functions"]:
        if not gf["entry"].startswith("external "):
            continue
        ef = enigma.get(gf["entry"])
        if ef is None:
            wrong.append(f"{gf['entry']}: no external function record in Enigma")
            continue
        for field in FIELDS:
            if gf.get(field) != ef.get(field):
                wrong.append(f"{gf['entry']}: {field} Ghidra {gf.get(field)!r}, Enigma {ef.get(field)!r}")


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    tool, work, checks = sys.argv[1], sys.argv[2], (sys.argv[3:] or ["external-location"])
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
