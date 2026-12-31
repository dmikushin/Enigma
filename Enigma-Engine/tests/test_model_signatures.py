#!/usr/bin/env python3
"""Known Function Signatures types, compared with Ghidra's model dump of the same small ELF.

usage: test_model_signatures.py ENIGMA_MODEL_DUMP WORK_DIRECTORY [CHECK...]

The fixture tests/corpus/signatures/signatures.elf has two one-byte code functions named
strlen and memcpy, so Enigma's Known Function Signatures analyzer applies its library table
to them; Ghidra's Apply Data Archives gives the same functions the generic_clib_64 prototypes
(signature source IMPORTED). Its Ghidra 12.1.2 dumps were made by tools/facts/ModelDump.java
and tools/facts/TypeDump.java.
The checks are the type groups the analyzer resolves:
    known-size_t        a function whose Ghidra return type is size_t returns size_t, and the
                        program's size_t type has Ghidra's length
    known-void-pointer  a function whose Ghidra return type is void *, or that takes a void *
                        parameter, has that type in Enigma, and the program's void * type has
                        Ghidra's length
With no CHECK all checks run.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "corpus", "signatures")
ELF = os.path.join(CORPUS, "signatures.elf")
GHIDRA = os.path.join(CORPUS, "signatures.ghidra.jsonl")
GHIDRA_TYPES = os.path.join(CORPUS, "signatures.types.jsonl")
sys.path.insert(0, HERE)
import test_model_imports as model_imports  # noqa: E402


def load_functions(path):
    out = {}
    for line in open(path):
        r = json.loads(line)
        if r.get("k") == "fn":
            out[r["entry"]] = r
    return out


def normalized_types(types):
    """{Ghidra name: [(path, length)]}, pointer *N suffix normalized like test_model_imports."""
    out = {}
    for t in types:
        name, path = model_imports.normalize_type(t)
        out.setdefault(name, []).append((path, t["length"]))
    return out


def check_type_by_name(gtypes, etypes, name, wrong):
    g = [(t["path"], t["length"]) for t in gtypes if t["name"] == name]
    e = normalized_types(etypes).get(name, [])
    if not g:
        wrong.append(f"no {name} in Ghidra's type dump (vacuous check)")
    elif not e:
        wrong.append(f"{name}: no type in Enigma")
    elif len(e) != 1:
        wrong.append(f"{name}: {len(e)} Enigma types: " +
                     ", ".join(f"{p}:{l}" for p, l in e))
    elif e[0] != g[0]:
        wrong.append(f"{name}: Ghidra {g[0][0]}:{g[0][1]}, Enigma {e[0][0]}:{e[0][1]}")


def check_known_size_t(d, wrong):
    check_type_by_name(d["gtypes"], d["etypes"], "size_t", wrong)
    matched = 0
    for entry, gf in sorted(d["g"].items()):
        if gf.get("ret") != "size_t":
            continue
        matched += 1
        ef = d["e"].get(entry)
        if ef is None:
            wrong.append(f"{entry} ({gf['name']}): no function record in Enigma")
        elif ef.get("ret") != gf["ret"]:
            wrong.append(f"{entry} ({gf['name']}): ret Ghidra {gf['ret']!r}, Enigma {ef.get('ret')!r}")
    if matched == 0:
        wrong.append("no Ghidra function returns size_t (vacuous check)")


def check_known_void_pointer(d, wrong):
    check_type_by_name(d["gtypes"], d["etypes"], "void *", wrong)
    matched = 0
    for entry, gf in sorted(d["g"].items()):
        gparams = gf.get("params") or []
        void_params = [i for i, t in enumerate(gparams) if t == "void *"]
        void_ret = gf.get("ret") == "void *"
        if not void_ret and not void_params:
            continue
        matched += 1
        ef = d["e"].get(entry)
        if ef is None:
            wrong.append(f"{entry} ({gf['name']}): no function record in Enigma")
            continue
        if void_ret and ef.get("ret") != "void *":
            wrong.append(f"{entry} ({gf['name']}): ret Ghidra {gf['ret']!r}, Enigma {ef.get('ret')!r}")
        eparams = ef.get("params") or []
        for i in void_params:
            got = eparams[i] if i < len(eparams) else None
            if got != "void *":
                wrong.append(f"{entry} ({gf['name']}): param[{i}] Ghidra 'void *', Enigma {got!r}")
    if matched == 0:
        wrong.append("no Ghidra function uses void * (vacuous check)")


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    tool, work = sys.argv[1], sys.argv[2]
    checks = sys.argv[3:] or ["known-size_t", "known-void-pointer"]
    for check in checks:
        if globals().get("check_" + check.replace("-", "_")) is None:
            sys.exit(f"no check '{check}'")
    os.makedirs(work, exist_ok=True)
    out = os.path.join(work, "signatures.enigma.jsonl")
    types_out = os.path.join(work, "signatures.enigma.types.jsonl")
    r = subprocess.run([tool, ELF, out, "--types", types_out],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if r.returncode != 0:
        print(r.stdout[-2000:])
        sys.exit(f"enigma_model_dump failed on {ELF}")
    d = {
        "g": load_functions(GHIDRA),
        "e": load_functions(out),
        "gtypes": model_imports.load_types(GHIDRA_TYPES),
        "etypes": model_imports.load_types(types_out),
    }
    failed = 0
    for check in checks:
        wrong = []
        globals()["check_" + check.replace("-", "_")](d, wrong)
        if wrong:
            failed += 1
            print(f"[FAIL] signatures.elf: {check}")
            for w in wrong[:30]:
                print("   ", w)
        else:
            print(f"[PASS] signatures.elf: {check}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
