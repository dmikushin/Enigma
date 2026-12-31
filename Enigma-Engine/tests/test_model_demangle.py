#!/usr/bin/env python3
"""The demangled name and calling convention of defined C++ functions, against Ghidra's dump.

usage: test_model_demangle.py ENIGMA_MODEL_DUMP WORK_DIRECTORY [CHECK...]

cxx.elf is a small C++ program without DWARF: a class in a namespace with a method, a const
method, a static method, a virtual method and a destructor, plus namespace and global free
functions. tests/corpus/demangle/cxx.ghidra.jsonl is Ghidra 12.1.2's model of it (ModelDump.java).
The checks are:
    demangled-name   a defined C++ function is named by the last component of its demangled
                     path (method, ~C, operator.delete), as Ghidra's Demangler GNU names it
    thiscall         a class method takes `this` and __thiscall; a static method and a free
                     function do not
With no CHECK the default checks run.
"""
import json
import os
import subprocess
import sys

CORPUS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "corpus")
FIXTURE = os.path.join(CORPUS, "demangle", "cxx.elf")
GHIDRA = os.path.join(CORPUS, "demangle", "cxx.ghidra.jsonl")
SHIFT = 0x100000  # Ghidra loads cxx.elf at 0x100000, Enigma at 0
CPP_NAMES = {"method", "const_method", "static_method", "vmethod", "~C", "free_fun", "global_fun",
             "operator.delete"}


def load(path):
    functions = {}
    for line in open(path):
        r = json.loads(line)
        if r["k"] == "fn":
            functions[r["entry"]] = r
    return functions


def check_demangled_name(g, e, wrong):
    for entry, gf in g.items():
        if gf.get("external") or gf.get("thunk") or gf["name"] not in CPP_NAMES:
            continue
        v = int(entry, 16) - SHIFT
        ef = e.get(f"{v:x}")
        if ef is None:
            wrong.append(f"{entry} ({gf['name']}): no function record in Enigma")
            continue
        if ef["name"] != gf["name"]:
            wrong.append(f"{entry}: name Ghidra {gf['name']!r}, Enigma {ef['name']!r}")


def check_thiscall(g, e, wrong):
    for entry, gf in g.items():
        if gf.get("external") or gf.get("thunk") or gf["name"] not in CPP_NAMES:
            continue
        v = int(entry, 16) - SHIFT
        ef = e.get(f"{v:x}")
        if ef is None:
            wrong.append(f"{entry} ({gf['name']}): no function record in Enigma")
            continue
        for field in ("cc", "nparams", "params"):
            if ef[field] != gf[field]:
                wrong.append(f"{entry} ({gf['name']}): {field} Ghidra {gf[field]!r}, Enigma {ef[field]!r}")


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    tool, work, checks = sys.argv[1], sys.argv[2], (sys.argv[3:] or ["demangled-name", "thiscall"])
    os.makedirs(work, exist_ok=True)
    out = os.path.join(work, "cxx.jsonl")
    r = subprocess.run([tool, FIXTURE, out], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if r.returncode != 0:
        print(r.stdout[-2000:])
        sys.exit("enigma_model_dump failed on cxx.elf")
    g, e = load(GHIDRA), load(out)
    wrong = []
    for check in checks:
        fn = globals().get("check_" + check.replace("-", "_"))
        if fn is None:
            sys.exit(f"no check '{check}'")
        fn(g, e, wrong)
    if wrong:
        print(f"[FAIL] cxx.elf: " + ", ".join(checks))
        for w in wrong[:30]:
            print("   ", w)
        return 1
    print(f"[PASS] cxx.elf: " + ", ".join(checks))
    return 0


if __name__ == "__main__":
    sys.exit(main())
