#!/usr/bin/env python3
"""Demangled names, namespaces and calling conventions of defined C++ functions, against Ghidra.

usage: test_model_demangle.py ENIGMA_MODEL_DUMP WORK_DIRECTORY [CHECK...]

Fixtures (with Ghidra 12.1.2 dumps made by ModelDump.java):
    cxx.elf         a class in a namespace with method, const method, static method, virtual
                    method and destructor, and namespace/global free functions
    free.elf        namespace free functions and a static class method with an enum or struct
                    passed by value (Demangled Signatures refuses the whole signature)
    dwarf_this.elf  a hand-written DWARF definition DIE with DW_AT_low_pc inside a structure
                    DIE, whose anonymous first formal parameter is a pointer to that structure
                    (Ghidra's fourth isThisParam case)
The checks are:
    demangled-name  a defined C++ function has the last component of its demangled path as name
    namespace       its parent namespace chain is the demangled path minus the name
    thiscall        a class method takes `this` and __thiscall; a static method and a free
                    function do not
    free-static     a namespace free function or static class method whose by-value signature is
                    refused gets no fabricated `this` (and stays __stdcall)
    dwarf-this      the fourth DWARF isThisParam case gives the member its `this` and __thiscall
With no CHECK all checks run.
"""
import json
import os
import subprocess
import sys

CORPUS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "corpus")
FIXTURES = {
    "cxx": (os.path.join(CORPUS, "demangle", "cxx.elf"),
            os.path.join(CORPUS, "demangle", "cxx.ghidra.jsonl"), 0x100000),
    "free": (os.path.join(CORPUS, "demangle", "free.elf"),
             os.path.join(CORPUS, "demangle", "free.ghidra.jsonl"), 0x100000),
    "dwarf": (os.path.join(CORPUS, "demangle", "dwarf_this.elf"),
              os.path.join(CORPUS, "demangle", "dwarf_this.ghidra.jsonl"), 0),
}
SHIFT = 0x100000  # cxx.elf and free.elf are loaded at 0x100000 by Ghidra; dwarf_this.elf is not
CPP_NAMES = {"method", "const_method", "static_method", "vmethod", "~C", "free_fun", "global_fun"}
FREE_NAMES = {"free_enum", "free_struct", "static_enum", "method"}


def load(path):
    functions = {}
    for line in open(path):
        r = json.loads(line)
        if r["k"] == "fn":
            functions[r["entry"]] = r
    return functions


def matched(g, e, names, shift=SHIFT):
    for entry, gf in g.items():
        if gf.get("external") or gf.get("thunk") or gf["name"] not in names:
            continue
        v = int(entry, 16) - shift
        ef = e.get(f"{v:x}")
        yield entry, gf, ef


def check_demangled_name(d, wrong):
    g, e = d["cxx"]
    for entry, gf, ef in matched(g, e, CPP_NAMES):
        if ef is None:
            wrong.append(f"cxx {entry} ({gf['name']}): no function record in Enigma")
        elif ef["name"] != gf["name"]:
            wrong.append(f"cxx {entry}: name Ghidra {gf['name']!r}, Enigma {ef['name']!r}")


def check_namespace(d, wrong):
    for fixture, names in (("cxx", CPP_NAMES), ("free", FREE_NAMES - {"method"})):
        g, e = d[fixture]
        for entry, gf, ef in matched(g, e, names):
            if ef is None:
                wrong.append(f"{fixture} {entry} ({gf['name']}): no function record in Enigma")
            elif ef.get("namespace", "") != gf.get("namespace", ""):
                wrong.append(f"{fixture} {entry} ({gf['name']}): namespace Ghidra {gf.get('namespace')!r}, "
                             f"Enigma {ef.get('namespace')!r}")


def check_thiscall(d, wrong):
    g, e = d["cxx"]
    for entry, gf, ef in matched(g, e, CPP_NAMES):
        if ef is None:
            wrong.append(f"cxx {entry} ({gf['name']}): no function record in Enigma")
            continue
        for field in ("cc", "nparams", "params"):
            if ef[field] != gf[field]:
                wrong.append(f"cxx {entry} ({gf['name']}): {field} Ghidra {gf[field]!r}, Enigma {ef[field]!r}")


def check_free_static(d, wrong):
    g, e = d["free"]
    for entry, gf, ef in matched(g, e, {"free_enum", "free_struct", "static_enum"}):
        if ef is None:
            wrong.append(f"free {entry} ({gf['name']}): no function record in Enigma")
            continue
        if gf["cc"] != "__stdcall" or ef["cc"] != "__stdcall":
            wrong.append(f"free {entry} ({gf['name']}): cc Ghidra {gf['cc']!r}, Enigma {ef['cc']!r}")
        if ef["params"]:
            wrong.append(f"free {entry} ({gf['name']}): fabricated parameters {ef['params']!r}")


def check_dwarf_this(d, wrong):
    g, e = d["dwarf"]
    for entry, gf, ef in matched(g, e, {"f"}, 0):
        if ef is None:
            wrong.append(f"dwarf {entry} (f): no function record in Enigma")
            continue
        for field in ("cc", "nparams", "params"):
            if ef[field] != gf[field]:
                wrong.append(f"dwarf {entry} (f): {field} Ghidra {gf[field]!r}, Enigma {ef[field]!r}")


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    tool, work, checks = sys.argv[1], sys.argv[2], (sys.argv[3:] or
        ["demangled-name", "namespace", "thiscall", "free-static", "dwarf-this"])
    os.makedirs(work, exist_ok=True)
    data = {}
    for name, (elf, ghidra, _) in FIXTURES.items():
        out = os.path.join(work, name + ".jsonl")
        r = subprocess.run([tool, elf, out], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if r.returncode != 0:
            print(r.stdout[-2000:])
            sys.exit(f"enigma_model_dump failed on {elf}")
        data[name] = (load(ghidra), load(out))
    wrong = []
    for check in checks:
        fn = globals().get("check_" + check.replace("-", "_"))
        if fn is None:
            sys.exit(f"no check '{check}'")
        fn(data, wrong)
    if wrong:
        print("[FAIL] " + ", ".join(checks))
        for w in wrong[:30]:
            print("   ", w)
        return 1
    print("[PASS] " + ", ".join(checks))
    return 0


if __name__ == "__main__":
    sys.exit(main())
