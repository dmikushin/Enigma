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
    sret_fn.elf     std::function instantiation: static std::_Function_handler::_M_invoke
                    returns std::string by value (hidden sret buffer in RDI, not `this`)
    funcptr.elf     a method with function-pointer parameters, whose Ghidra type names are
                    _func_int_int * and _func_void_int_ptr *
    cdecl32.elf     a 32-bit i386 C++ program whose namespace function Ghidra calls __cdecl;
                    the decompiler itself already returns __cdecl here, so this only checks the
                    32-bit calling convention, not the stack-purge conversion branch
    self2.elf       C::self() { return this; } (`mov %rdi,%rax; ret`): returning RDI in RAX is
                    not a hidden sret buffer; this/__thiscall must be kept
    setter.elf      noinline C* C::set(int v) { x = v; return this; } (`mov %esi,(%rdi);
                    mov %rdi,%rax; ret`): touching `this` and returning it is still a member
    template_const.elf  a member of Holder<Tag<(E)1>>: the class template argument contains a
                    parenthesized constant inside nested <>, which is not a function type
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
    "sret": (os.path.join(CORPUS, "demangle", "sret_fn.elf"), None, 0),
    "funcptr": (os.path.join(CORPUS, "demangle", "funcptr.elf"),
                os.path.join(CORPUS, "demangle", "funcptr.ghidra.jsonl"), 0x100000),
    "cdecl32": (os.path.join(CORPUS, "demangle", "cdecl32.elf"),
                os.path.join(CORPUS, "demangle", "cdecl32.ghidra.jsonl"), 0x10000),
    "self2": (os.path.join(CORPUS, "demangle", "self2.elf"),
              os.path.join(CORPUS, "demangle", "self2.ghidra.jsonl"), 0x100000),
    "setter": (os.path.join(CORPUS, "demangle", "setter.elf"),
               os.path.join(CORPUS, "demangle", "setter.ghidra.jsonl"), 0x100000),
    "template_const": (os.path.join(CORPUS, "demangle", "template_const.elf"),
                       os.path.join(CORPUS, "demangle", "template_const.ghidra.jsonl"), 0x100000),
}
import test_model_imports as model_imports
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


def check_static_sret(d, wrong):
    g, e = d["sret"]
    found = False
    for entry, ef in e.items():
        if ef["name"] != "_M_invoke":
            continue
        found = True
        if ef["cc"] != "__stdcall" or ef["nparams"] != 3 or ef["params"] != ["_Any_data *", "string *", "bool *"]:
            wrong.append(f"sret {entry} (_M_invoke): Enigma {ef['cc']} {ef['nparams']} {ef['params']}, "
                         "expected the static member's __stdcall with 3 parameters (no this)")
    if not found:
        wrong.append("sret: no _M_invoke function record in Enigma")


def check_funcptr(d, wrong):
    g, e = d["funcptr"]
    for entry, gf, ef in matched(g, e, {"perform"}):
        if ef is None:
            wrong.append(f"funcptr {entry} (perform): no function record in Enigma")
            continue
        for field in ("cc", "nparams", "params"):
            if ef[field] != gf[field]:
                wrong.append(f"funcptr {entry} (perform): {field} Ghidra {gf[field]!r}, Enigma {ef[field]!r}")


def check_cdecl32(d, wrong):
    g, e = d["cdecl32"]
    for entry, gf, ef in matched(g, e, {"add", "method"}, 0x10000):
        if ef is None:
            wrong.append(f"cdecl32 {entry} ({gf['name']}): no function record in Enigma")
            continue
        for field in ("namespace", "cc", "nparams", "params"):
            if ef[field] != gf[field]:
                wrong.append(f"cdecl32 {entry} ({gf['name']}): {field} Ghidra {gf[field]!r}, Enigma {ef[field]!r}")


def check_self_this(d, wrong):
    g, e = d["self2"]
    for entry, gf, ef in matched(g, e, {"self"}):
        if ef is None:
            wrong.append(f"self2 {entry} (self): no function record in Enigma")
            continue
        for field in ("namespace", "cc", "nparams", "params"):
            if ef[field] != gf[field]:
                wrong.append(f"self2 {entry} (self): {field} Ghidra {gf[field]!r}, Enigma {ef[field]!r}")


def check_setter(d, wrong):
    g, e = d["setter"]
    for entry, gf, ef in matched(g, e, {"set"}):
        if ef is None:
            wrong.append(f"setter {entry} (set): no function record in Enigma")
            continue
        for field in ("namespace", "cc", "nparams", "params"):
            if ef[field] != gf[field]:
                wrong.append(f"setter {entry} (set): {field} Ghidra {gf[field]!r}, Enigma {ef[field]!r}")


def check_template_const(d, wrong):
    g, e = d["template_const"]
    for entry, gf, ef in matched(g, e, {"touch"}):
        if ef is None:
            wrong.append(f"template_const {entry} (touch): no function record in Enigma")
            continue
        for field in ("namespace", "cc", "nparams", "params"):
            if ef[field] != gf[field]:
                wrong.append(f"template_const {entry} (touch): {field} Ghidra {gf[field]!r}, Enigma {ef[field]!r}")


def check_type_set(d, wrong):
    g, e = d["cxx"]
    cxx_types = os.path.join(CORPUS, "demangle", "cxx.types.jsonl")
    model_imports.check_type_set(model_imports.load_types(d["cxx_types"]),
                                 model_imports.load_types(cxx_types), wrong)


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    tool, work, checks = sys.argv[1], sys.argv[2], (sys.argv[3:] or
        ["demangled-name", "namespace", "thiscall", "free-static", "dwarf-this", "static-sret",
         "funcptr", "cdecl32", "self-this", "setter", "template_const", "type-set"])
    os.makedirs(work, exist_ok=True)
    data = {}
    for name, (elf, ghidra, _) in FIXTURES.items():
        out = os.path.join(work, name + ".jsonl")
        cmd = [tool, elf, out]
        types_out = os.path.join(work, name + ".types.jsonl")
        if name == "cxx":
            cmd += ["--types", types_out]
        r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if r.returncode != 0:
            print(r.stdout[-2000:])
            sys.exit(f"enigma_model_dump failed on {elf}")
        data[name] = (load(ghidra) if ghidra else {}, load(out))
        if name == "cxx":
            data["cxx_types"] = types_out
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
