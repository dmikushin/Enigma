#!/usr/bin/env python3
"""What the differences found by parity_onefunc.py mean: harmless spelling, types, or another program.

    parity_semantics.py report WORK --tag T [--json OUT] [--list CLASS]
    parity_semantics.py show   WORK --tag T --id ID      # both canonical token streams, as a diff
    parity_semantics.py selftest

WORK is a directory of parity_onefunc.py: per function one.elf, ghidra.c and T.c.

Neither text is repaired: `exact` compares the files as they are. Every other verdict compares canonical
copies, in which only these spellings are unified (canonical()): white space, comments, `_Z` names against
their demangled form, scopes and template arguments of names, `(void)`, calling convention, the base of
literals, `long`/`int64_t`, and the names made from an address (`DAT_1234` and `uRam1234`).
Local names and labels are matched one to one, not ignored.

The class of a function is the first that holds:
  exact       the same bytes
  harmless    canonical copies equal, declarations included
  types       equal without declarations, casts and return type
  expression  the same signature arity, calls, strings, cases, loops and gotos, but other operands or operators
  structure   one of those differs (the columns say which)
  none        Enigma printed nothing
The input is the referee where both programs can be wrong. `callee recall` counts the direct callees in the
machine code of one.elf that a text names. `right arity` counts the calls in a text whose number of
arguments is the one the callee takes: the parameters of its mangled name, and `this` for constructors,
destructors and the functions listed in `members`. Callees of which this is not known (C names, variadic
functions, methods missing in `members`, as they may be static) are not counted; a hidden pointer to a
returned object is not known either and counts against both sides alike.
"""
import argparse
import collections
import difflib
import json
import re
import subprocess
from pathlib import Path

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM
from elftools.elf.elffile import ELFFile

import parity_onefunc as base

CLASSES = ("exact", "harmless", "types", "expression", "structure", "none")
CLONE = r"(?:[._](?:isra|part|constprop|cold|lto_priv|localalias|clone)(?:[._]\d+)?)+$"
MANGLED = re.compile(r"_+Z(?:L|N|G|T|S|K|[a-z]|\d)[\w$]*(?:\.(?:isra|part|constprop|cold|lto_priv|localalias|clone)(?:\.\d+)?)*")
ADDRESS_NAME = re.compile(r"^_?(?:(?:DAT|UNK|FUN|PTR_FUN|PTR_LAB|LAB|L|G|D|data|sub|func|code|ptr)_(?:0x)?|[a-z]+Ram(?:0x)?)([0-9a-f]{4,16})$")
LOCAL = re.compile(r"^(?:[a-z]+Var\d+|[a-z]+Stack_?\w*|local_\w+|extraout_\w+|this_\d+|in_stack_\w+|(?:joined|switchD|dup)\w*|auVar\d+|register0x\w+)$")
STORAGE = re.compile(r"^(?:param_\d+|(?:in|unaff)_\w+)$")
LOOP = ("while", "do", "for")
BUILTIN = {"CONCAT", "SUB", "ZEXT", "SEXT"}


def strip_templates(text):
    """`name<...>` without its arguments; a comparison has a space before `<`."""
    out, i = [], 0
    for m in re.finditer(r"(?<=[\w])<", text):
        at = m.start()
        if at < i or re.search(r"operator$", text[max(0, at - 8):at]):
            continue
        depth, j = 0, at
        while j < len(text) and text[j] not in ";{}\"":
            depth += (text[j] == "<") - (text[j] == ">" and text[j - 1] != "-")
            j += 1
            if not depth:
                break
        if depth:
            continue
        out.append(text[i:at])
        i = j
    return "".join(out) + text[i:]


def operators(text):
    """`operator<<` and the like as one word that no tokenizer splits."""
    text = re.sub(r"\boperator[ _](new|delete)(\[\]|__\b)?", lambda m: f"operator_{m[1]}" + ("_array" if m[2] else ""), text)
    return re.sub(r"\boperator(\(\)|\[\]|->\*?|<<=|>>=|<=>|<<|>>|&&|\|\||\+\+|--|[-+*/%^&|~!=<>]=?|,)",
                  lambda m: "operator_" + "_".join(str(ord(c)) for c in m[1]), text)


def last_name(name):
    """The last component of a qualified name, without parameters, templates and clone suffix."""
    name = re.sub(r"^(guard variable for |vtable for |typeinfo for |(non-)?virtual thunk to )", "", name)
    name = re.sub(r"\[abi:\w+\]", "", re.sub(r" ?\[?\(?\.(isra|part|constprop|cold|lto_priv|localalias|clone)[^)]*\)?\]?", "", name))
    name = name.replace("(anonymous namespace)", "_GLOBAL__N_1")
    name = re.sub(r"\)(?: ?const)?::", "):::", name)
    if ":::" in name:
        name = name.rsplit(":::", 1)[1]
    name = strip_templates(re.sub(r"(operator_\w+) <", r"\1<", operators(name))).replace("'", "")
    if "operator " in name:  # a conversion
        return "operator_" + re.sub(r"\W+", "_", name.split("operator ", 1)[1].split("(")[0]).strip("_")
    name = name.split("(")[0].rstrip()
    return name.split("::")[-1].split(" ")[-1]


class Names:
    """Demangled names, asked of llvm-cxxfilt once."""

    def __init__(self):
        self.known = {}

    def learn(self, texts):
        wanted = sorted({m.lstrip("_") for t in texts for m in MANGLED.findall(t)} - set(self.known))
        if wanted:
            asked = "\n".join("_" + re.sub(CLONE, "", w) for w in wanted)
            out = subprocess.run(["llvm-cxxfilt"], input=asked, capture_output=True, text=True, check=True).stdout
            self.known.update(zip(wanted, map(last_name, out.splitlines())))

    def __call__(self, mangled):
        key = mangled.lstrip("_")
        if key not in self.known:  # with the suffix GCC gave a clone, if MANGLED does not know it
            key = MANGLED.search(mangled)[0].lstrip("_")
            self.learn([mangled])
        return self.known[key]


def word(t):
    """One name or literal in its canonical spelling."""
    if t[0] in "\"":
        return t
    if t[0] == "'" or t.startswith("L'"):
        body = t[t.index("'") + 1:-1]
        try:
            return str(ord(body.encode().decode("unicode_escape")))
        except (TypeError, UnicodeDecodeError):
            return t
    if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", t):
        return str(int(t, 0) if t.startswith("0x") or t == "0" else int(t))
    if not re.match(r"[A-Za-z_~:]", t):
        return t
    t = re.sub(r"\s", "", t).split("::")[-1] or t
    t = base.SPELLING.get(t, t)
    if t.startswith("halt_"):
        return re.sub(r"_0x[0-9a-f]+$", "", t)
    m = ADDRESS_NAME.match(t)
    if m:
        return f"@{int(m[1], 16):x}"
    t = re.sub(r"_abi_cxx11_$", "", t)
    # Ghidra's demangler says std::string where llvm-cxxfilt says std::basic_string<...>
    return re.sub(r"^(~?)basic_(?=string|filebuf|[io]*stream|[io]*f?stringstream|streambuf|[io]*fstream|stringbuf|ios)", r"\1", re.sub(CLONE, "", t)) or t


def canonical(text, names):
    """(header tokens, declarations, body tokens) of a text; see the module's comment."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    parts = re.split(r'("(?:\\.|[^"\\])*")', text)
    for i in range(0, len(parts), 2):
        p = strip_templates(operators(MANGLED.sub(lambda m: names(m[0]), parts[i])))
        parts[i] = re.sub(r"[\w:~]+\([^()\s;{}]*\)(?:_?const)?::", "", p)
    all_, _ = base.statements("".join(parts))
    all_ = [[word(t) for t in s if t not in base.CONVENTION] for s in all_]
    if not all_:
        return [], [], []
    header, rest = all_[0], all_[1:]
    declared = []
    while rest and base.is_declaration(rest[0]):
        declared.append(rest.pop(0))
    body = [t for s in rest for t in s]
    # Every declared name is a local, also one Ghidra took from a callee's parameter (`__n`).
    own = {next((t for t in reversed(s[:-1]) if re.match(r"[A-Za-z_]\w*$", t)), "") for s in declared}
    own |= {p[-1] for p in signature(header[:-1])[1] if len(p) > 1}
    mark = lambda ts: ["$" + t if t in own or LOCAL.match(t) or STORAGE.match(t) else t for t in ts]
    return header[:-1], [mark(s) for s in declared], mark(body)


def signature(header):
    """(return type tokens, list of parameter token lists) of a header."""
    if "(" not in header:
        return header, []
    start = header.index("(")
    inside, out, now, depth = header[start + 1:-1], [], [], 0
    for t in inside:
        if t == "," and depth == 0:
            out.append(now)
            now = []
            continue
        depth += (t == "(") - (t == ")")
        now.append(t)
    if now and now != ["void"]:
        out.append(now)
    return header[:start - 1], out


def calls(body):
    """Counter of (callee, number of arguments); a computed callee is `*`."""
    out = collections.Counter()
    for i, t in enumerate(body[:-1]):
        if body[i + 1] != "(" or t in base.KEYWORD:
            continue
        previous = body[i - 1] if i else ";"
        if t == ")":  # (**(code **)x)(...) is a call, (type)(...) a cast
            depth, k = 0, i
            while k >= 0:
                depth += (body[k] == ")") - (body[k] == "(")
                if not depth:
                    break
                k -= 1
            if body[k + 1] != "*":
                continue
            name = "*"
        elif t != "~" and re.match(r"[$A-Za-z_~@]", t) and not (previous == "(" and body[i + 1:i + 3] == ["(", "*"]):
            name = "*" if t[0] == "$" else t
        else:
            continue
        depth, commas, k = 0, 0, i + 1
        while k < len(body):
            depth += (body[k] == "(") - (body[k] == ")")
            commas += body[k] == "," and depth == 1
            if not depth:
                break
            k += 1
        if re.sub(r"\d+$", "", name) in BUILTIN or name.startswith("halt_") or base.TYPE.match(name):  # `char (*p)[4]`
            continue
        out[name, 0 if k == i + 2 else commas + 1] += 1
    return out


def uncast(tokens):
    """The tokens without `(type)` casts."""
    out, i = [], 0
    while i < len(tokens):
        if tokens[i] == "(" and (not out or not re.match(r"[$\w~@)\]]", out[-1]) or out[-1] in base.KEYWORD):
            j = i + 1
            while j < len(tokens) and (re.match(r"[A-Za-z_]\w*$", tokens[j]) or tokens[j] in "*[]" or tokens[j].isdigit()):
                j += 1
            inner = tokens[i + 1:j]
            if inner and j + 1 < len(tokens) and tokens[j] == ")" and (inner[-1] in "*]" or base.TYPE.match(inner[0])) \
                    and re.match(r"[$\w~@(*&\"!-]", tokens[j + 1]):
                i = j + 1
                continue
        out.append(tokens[i])
        i += 1
    return out


def bare(tokens):
    """Without casts and parentheses, which come and go with them."""
    return [t for t in uncast(tokens) if t not in "()"]


def matched(left, right):
    """Whether two token lists are equal after one one-to-one renaming of locals; and that renaming."""
    there, back = {}, {}
    if len(left) != len(right):
        return None
    for x, y in zip(left, right):
        if x[0] == y[0] == "$":
            if there.setdefault(x, y) != y or back.setdefault(y, x) != x:
                return None
        elif x != y:
            return None
    return there


def features(c):
    header, declared, body = c
    result, parameters = signature(header)
    count = collections.Counter(t for t in body if t in base.KEYWORD)
    called = calls(body)
    names = collections.Counter()
    for (name, _), n in called.items():
        names[name] += n
    return {
        "returns": [t for t in result],
        "arity": len(parameters),
        "parameter types": [p[:-1] for p in parameters],
        "strings": collections.Counter(t for t in body if t[0] == '"'),
        "calls": names,
        "arguments": called,
        "cases": collections.Counter(next((x for x in body[i + 1:i + 12] if x[0] in "-0123456789@"), "?")  # past a cast
                                     for i, t in enumerate(body[:-1]) if t == "case"),
        "switches": count["switch"],
        "loops": sum(count[k] for k in LOOP),
        "ifs": count["if"],
        "gotos": count["goto"],
        "return values": sum(1 for i, t in enumerate(body[:-1]) if t == "return" and body[i + 1] != ";"),
        "bad code": sum(1 for t in body if t.startswith("halt_")),
        "ram zero": sum(1 for t in body if t == "@0"),
        "shift-or": len(re.findall(r"<< 32 \|", " ".join(body))),
        "concat": sum(1 for t in body if t.startswith("CONCAT")),
    }


STRUCTURE = ("arity", "strings", "calls", "arguments", "cases", "switches", "loops", "gotos", "return values", "bad code")


def skeleton(tokens):
    """Tokens with every local as one word, for a similarity that a shifted variable number does not destroy."""
    return ["$" if t[0] == "$" else t for t in tokens]


def ratio(x, y):
    """2 * (longest common subsequence) / (both lengths); the bit-parallel form, as difflib is quadratic."""
    if not x and not y:
        return 1.0
    where = collections.defaultdict(int)
    for i, t in enumerate(x):
        where[t] |= 1 << i
    full = (1 << len(x)) - 1
    row = full
    for t in y:
        hit = row & where.get(t, 0)
        row = ((row + hit) | (row - hit)) & full
    return 2 * (len(x) - row.bit_count()) / (len(x) + len(y))


def judge(reference, candidate, names):
    a, b = canonical(reference, names), canonical(candidate, names)
    fa, fb = features(a), features(b)
    differ = [k for k in fa if fa[k] != fb[k]]
    renaming = matched(a[2], b[2])
    if reference == candidate:
        verdict = "exact"
    elif renaming is not None and not differ and sorted(
            [renaming.get(t, t) for t in d] for d in a[1]) == sorted(b[1]):
        verdict = "harmless"
    elif not any(k in STRUCTURE for k in differ):
        verdict = "types" if matched(bare(a[2]), bare(b[2])) is not None else "expression"
    else:
        verdict = "structure"
    return {"class": verdict, "differ": differ, "features": (fa, fb), "canonical": (a, b),
            "similarity": ratio(skeleton(a[2]), skeleton(b[2])),
            "raw similarity": ratio(base.tokens(reference), base.tokens(candidate))}


# ---------------------------------------------------------------- the machine code

def parameters(demangled):
    """Number of parameters in a demangled name; None if it has no parameter list or is variadic."""
    text = strip_templates(re.sub(r"operator\(\)", "operator_call", demangled))
    text = re.sub(r" ?[\[(]\.(isra|part|constprop|cold|lto_priv|localalias|clone).*$", "", text)
    text = re.sub(r"( const| volatile|&+| \[clone.*)+$", "", text)
    if not text.endswith(")"):
        return None
    depth, commas = 0, 0
    for i in range(len(text) - 1, -1, -1):
        depth += (text[i] == ")") - (text[i] == "(")
        commas += text[i] == "," and depth == 1
        if not depth:
            break
    inside = text[i + 1:-1].strip()
    return None if "..." in inside else 0 if inside in ("", "void") else commas + 1


def machine(work, entry, size, names):
    """(canonical names of the direct callees, {name: right numbers of arguments}) of one function."""
    with open(work / "one.elf", "rb") as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name(".symtab")
        symbols = {s["st_value"]: s.name for s in table.iter_symbols() if s["st_shndx"] != "SHN_UNDEF" and s.name
                   and s["st_info"]["type"] == "STT_FUNC"}
        code = next(s.data() for s in elf.iter_sections() if s["sh_addr"] == entry and s["sh_size"])[:size]
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    out = set()
    for ins in decoder.disasm(code, entry):
        if ins.mnemonic[0] in "cj" and ins.operands and ins.operands[0].type == X86_OP_IMM:
            to = ins.operands[0].imm
            if to in symbols and not entry <= to < entry + size:
                name = symbols[to]
                name = word(names(name) if name.startswith("_Z") else name)
                if ins.mnemonic == "call" or name[0] != "@":  # a jump to an unnamed place is a part of this function
                    out.add(name)
    members = {int(l, 16) for l in (work / "members").read_text().split()} if (work / "members").exists() else set()
    mangled = {a: n for a, n in symbols.items() if n.startswith("_Z") and a != entry}
    asked = "\n".join(re.sub(CLONE, "", n) for n in mangled.values())
    plain = subprocess.run(["llvm-cxxfilt"], input=asked, capture_output=True, text=True, check=True).stdout.splitlines()
    arity, unknown = collections.defaultdict(set), set()
    for (address, symbol), demangled in zip(mangled.items(), plain):
        name, n = word(names(symbol)), parameters(demangled)
        special = re.match(r"_ZNK?.*[CD][0-3]E", symbol) and (name[0] == "~" or f"{name}::{name}(" in strip_templates(demangled)
                                                              or name == "string")
        free = not symbol.startswith(("_ZN", "_ZZ", "_ZT"))
        if n is None or re.search(CLONE, symbol) or not (special or free or address in members):
            unknown.add(name)
        else:
            arity[name].add(n + (not free or address in members))
    return out, {k: v for k, v in arity.items() if k not in unknown}


# ---------------------------------------------------------------- commands

def size_class(n):
    return next(f"size <{limit}" for limit in (64, 256, 1024, 4096, 1 << 60) if n < limit).replace(str(1 << 60), "max")


def groups(f, fa):
    """The classes a function belongs to, from the index and from Ghidra's text."""
    yield "all"
    yield "image " + f["id"].split("-")[0]
    yield "shell " + (f["state"] if f["state"] == "grouped" else "own, " + f.get("evidence", "?"))
    yield size_class(f["size"])
    for name, key in (("switches", "switches"), ("loops", "loops"), ("strings", "strings"), ("gotos", "gotos"), ("Ghidra bad code", "bad code")):
        if fa[key]:
            yield "has " + name
    if not fa["calls"]:
        yield "leaf"
    elif fa["calls"]["*"]:
        yield "has indirect calls"


def rows_of(a):
    names = Names()
    sample = base.load_sample(a)
    texts = {}
    for f in sample:
        work = a.work / f["id"]
        texts[f["id"]] = [p.read_text() if p.exists() else None for p in (work / "ghidra.c", work / f"{a.tag}.c")]
    names.learn(t for pair in texts.values() for t in pair if t)
    for f in sample:
        reference, candidate = texts[f["id"]]
        if reference is None:
            print("no Ghidra text:", f["id"])
            continue
        r = judge(reference, candidate or "", names)
        if not candidate or not candidate.strip():
            r["class"] = "none"
        wanted, arity = machine(a.work / f["id"], int(f["addr"], 16), f["size"], names)
        r["machine"], r["arity known"] = wanted, set(arity)
        for side, i in (("ghidra", 0), ("enigma", 1)):
            have = set(r["canonical"][i][2])
            r[side + " callees"] = (len(wanted & have), len(wanted), sorted(wanted - have))
            known = [(n in arity[name], name, n, k) for (name, n), k in r["features"][i]["arguments"].items() if name in arity]
            r[side + " arity"] = (sum(k for ok, *_, k in known if ok), sum(k for *_, k in known),
                                  sorted(f"{name}/{n}" for ok, name, n, _ in known if not ok))
        yield f, r


def report(a):
    table = collections.defaultdict(collections.Counter)
    similar = collections.defaultdict(list)
    differ, out = collections.Counter(), []
    for f, r in rows_of(a):
        fa, fb = r["features"]
        for g in groups(f, fa):
            table[g][r["class"]] += 1
            similar[g].append(r["similarity"])
            for side in ("ghidra", "enigma"):
                table[g][side] += r[side + " callees"][0]
                for i, part in enumerate(("right", "calls")):
                    table[g][side + part] += r[side + " arity"][i]
            table[g]["callees"] += r["ghidra callees"][1]
        if r["class"] != "none":
            differ.update(r["differ"])
        if a.list == r["class"] or a.list in r["differ"]:
            print(f["id"], f["size"], f"{r['similarity']:.3f}", ", ".join(r["differ"]))
        plain = lambda v: {" ".join(map(str, k)) if isinstance(k, tuple) else k: n for k, n in v.items()} if isinstance(v, dict) else v
        out.append({**f, "class": r["class"], "differ": r["differ"], "similarity": round(r["similarity"], 4),
                    "raw_similarity": round(r["raw similarity"], 4), "ghidra_callees": r["ghidra callees"],
                    "enigma_callees": r["enigma callees"], "ghidra_arity": r["ghidra arity"], "enigma_arity": r["enigma arity"],
                    "features": {k: [plain(fa[k]), plain(fb[k])] for k in r["differ"]}})
    print(f"{'functions':24}{'n':>5}" + "".join(f"{c:>11}" for c in CLASSES) + f"{'similarity':>12}{'>=0.95':>8}"
          f"{'callee recall G / E':>24}{'right arity G / E':>26}")
    for g in sorted(table, key=lambda g: (g != "all", not g.startswith("image"), g)):
        t, s = table[g], sorted(similar[g])
        n = len(s)
        print(f"{g:24}{n:5}" + "".join(f"{t[c]:11}" for c in CLASSES) + f"{s[n // 2]:12.3f}{sum(x >= .95 for x in s):8}"
              f"{t['ghidra']:12} / {t['enigma']} of {t['callees']}"
              f"{t['ghidraright']:9}/{t['ghidracalls']} {t['enigmaright']:6}/{t['enigmacalls']}")
    print("\nfunctions in which this differs: " + ", ".join(f"{k} {n}" for k, n in differ.most_common()))
    if a.json:
        a.json.write_text(json.dumps(out, indent=1))


def show(a):
    for f, r in rows_of(a):
        if f["id"] == a.id:
            left, right = (sum(([" ".join(s)] for s in base.statements(" ".join(c[0] + ["{"] + sum(c[1], []) + c[2]))[0]), [])
                           for c in r["canonical"])
            print(r["class"], r["differ"], f"{r['similarity']:.3f}")
            print("\n".join(difflib.unified_diff(left, right, "ghidra", "enigma", lineterm="", n=1)))


def selftest(_):
    names = Names()
    one = "void A::f(T<int> *a1,uint a2)\n\n{\n  int iVar1;\n  \n  /* c */\n  iVar1 = B::g(a1,'a');\n  if (iVar1 < 3) {\n" \
          "    puRam0000000000001234 = \"s<t\";\n    h(iVar1);\n  }\n  return;\n}\n"

    def verdict(other, first=one):
        r = judge(first, other, names)
        return r["class"], [k for k in r["differ"]]
    assert verdict(one) == ("exact", [])
    spelled = one.replace("A::f(", "_ZN1A1fEP1TIiEj (").replace("B::g(", "_ZN1B1gEP1TIiEc (").replace("puRam0000000000001234", "DAT_00001234")
    assert verdict(spelled.replace("iVar1", "iVar7").replace("'a'", "0x61").replace("/* c */", "")) == ("harmless", [])
    assert verdict(one.replace("(iVar1);", "((long)iVar1);")) == ("types", [])
    assert verdict(one.replace("int iVar1", "uint iVar1")) == ("types", [])
    assert verdict(one.replace("iVar1 < 3", "iVar1 < 4")) == ("expression", [])
    assert verdict(one.replace("00001234", "00001238"))[0] == "expression"
    assert verdict(one.replace("h(iVar1)", "h()")) == ("structure", ["arguments"])
    assert verdict(one.replace("h(iVar1)", "k(iVar1)")) == ("structure", ["calls", "arguments"])
    assert verdict(one.replace('"s<t"', "0x99")) == ("structure", ["strings"])
    assert verdict(one.replace(",uint a2)", ")")) == ("structure", ["arity", "parameter types"])
    assert verdict(one.replace("void A", "int A")) == ("types", ["returns"])
    # two locals merged into one are not a renaming
    two = "void f(void)\n{\n  int iVar1;\n  int iVar2;\n  g(iVar1,iVar2);\n}"
    assert verdict(two.replace("iVar1,iVar2", "iVar1,iVar1"), two)[0] == "expression"
    assert ratio("abcd", "axcd") == .75 and ratio("abc", "abc") == 1 and ratio("abc", "xyz") == 0
    assert last_name("std::vector<int, std::allocator<int> >::push_back(int const&)") == "push_back"
    assert last_name("f(A const*)::p") == "p"
    assert last_name("std::ostream& std::operator<< <char>(int)") == "operator_60_60" == operators("operator<<")
    assert last_name("operator delete[](void*)") == "operator_delete_array" == operators("operator_delete[]")
    assert verdict(two, two.replace("iVar2", "__n")) == ("harmless", [])
    assert last_name("A<int>::~A()") == "~A"
    assert last_name("void g<int>(int)") == "g"
    assert last_name("operator new(unsigned long)") == "operator_new"
    assert [parameters(x) for x in ("f(int, A<int, int>*)", "A::g() const", "h(char const*, ...)", "x", "k(void (*)(int, int), int)")] \
        == [2, 0, None, None, 2]
    assert calls(["(", "*", "x", ")", "(", "1", ",", "2", ")", ";"]) == {("*", 2): 1}
    print("selftest: ok")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("report", "show", "selftest"))
    ap.add_argument("work", type=Path, nargs="?")
    ap.add_argument("--tag", default="enigma")
    ap.add_argument("--id", help="for show")
    ap.add_argument("--list", help="also print the functions of this class, or in which this column differs")
    ap.add_argument("--json", type=Path)
    a = ap.parse_args()
    if a.command != "selftest" and not a.work:
        ap.error("WORK is missing")
    {"report": report, "show": show, "selftest": selftest}[a.command](a)


if __name__ == "__main__":
    main()
