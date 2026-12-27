#!/usr/bin/env python3
"""Text parity of Enigma with Ghidra's DecompileOne.java on one-function ELFs.

    parity_onefunc.py sample    WORK --strata DIR [--per-image N]   # choose functions, link one ELF each
    parity_onefunc.py relink    WORK --strata DIR --from OLD       # the functions of another WORK, linked anew
    parity_onefunc.py reference WORK --strata DIR [--jobs N]        # Ghidra's text (kept, never recomputed)
    parity_onefunc.py candidate WORK --tool EXE --tag T [--jobs N]  # Enigma's text
    parity_onefunc.py compare   WORK --tag T [--json OUT] [--examples N]
    parity_onefunc.py selftest

DIR holds onefunc.py, functions.py and DecompileOne.java. WORK gets one directory per function:
one.elf and members from onefunc.link_one, ghidra.c, and one TAG.c per candidate run.

`compare` never edits either text before counting an exact match. It then splits both texts into
statements, aligns them by kind of token and puts each difference into one class (see differences()).
"""
import argparse
import collections
import difflib
import json
import random
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HEADLESS = "/opt/ghidra/support/analyzeHeadless"


# ---------------------------------------------------------------- inputs

def strata(a):
    """The modules of DIR, reading shells and programs of the package at --root."""
    sys.path.insert(0, str(a.strata))
    import functions
    import onefunc
    functions.ROOT = a.root or functions.ROOT
    # The shells were made from the vendor's program; bin/vcs1 may be patched.
    functions.IMAGES.update({"vcsnew": functions.ROOT / "lib/libvcsnew.so", "vcs1": functions.ROOT / "bin/vcs1.vendor",
                             "vcs1fe": functions.ROOT / "bin/vcs1fe"})
    return functions, onefunc


def relink(a):
    functions, onefunc = strata(a)
    wanted = json.loads((a.source / "sample.json").read_text())
    images = {}
    for name in functions.IMAGES:
        rows = functions.load(name)
        images[name] = image = onefunc.Image(name)
        onefunc.attach(image, rows)
        image.rows = {r["addr"]: r for r in rows}

    def one(f):
        image = images[f["id"].split("-")[0]]
        work = a.work / f["id"]
        work.mkdir(parents=True, exist_ok=True)
        try:
            onefunc.link_one(image, image.rows[f["addr"]], work)
        except (subprocess.CalledProcessError, RuntimeError, KeyError, OSError) as e:
            print(f"skip {f['id']}: {str(getattr(e, 'stderr', None) or repr(e)).strip()[:200]}", file=sys.stderr)
            return None
        return {**f, "evidence": image.rows[f["addr"]]["evidence"], "this": image.rows[f["addr"]]["this"]}
    done = [f for f in map(one, wanted) if f]
    (a.work / "sample.json").write_text(json.dumps(done, indent=1))
    print(len(done), "of", len(wanted), "functions")


def sample(a):
    functions, onefunc = strata(a)
    chosen = []
    known = {f["id"] for old in a.exclude for f in json.loads((old / "sample.json").read_text())}
    for name in functions.IMAGES:
        rows = functions.load(name)
        image = onefunc.Image(name)
        onefunc.attach(image, rows)
        rng = random.Random(f"{a.seed}-{name}")
        grouped = a.per_image // 4
        for state, want in (("own", a.per_image - grouped), ("grouped", grouped)):
            pool = [r for r in rows if r["state"] == state and 16 <= r["size"] <= a.max_size
                    and f"{name}-{r['addr']}" not in known]
            rng.shuffle(pool)
            for row in pool:
                if not want:
                    break
                at = int(row["addr"], 16)
                if a.switches and not onefunc.references(image, image.decode(at, row["size"]), at, at + row["size"])[2]:
                    continue
                work = a.work / f"{name}-{row['addr']}"
                work.mkdir(parents=True, exist_ok=True)
                try:
                    onefunc.link_one(image, row, work)
                except (subprocess.CalledProcessError, RuntimeError) as e:
                    detail = getattr(e, "stderr", None) or str(e)
                    print(f"skip {work.name}: link_one: {str(detail).strip()[:200]}", file=sys.stderr)
                    for f in work.iterdir():
                        f.unlink()
                    work.rmdir()
                    continue
                chosen.append({"id": work.name, "addr": row["addr"], "size": row["size"], "state": state,
                               "symbol": row["symbol"], "evidence": row["evidence"], "this": row["this"]})
                want -= 1
    (a.work / "sample.json").write_text(json.dumps(chosen, indent=1))
    print(len(chosen), "functions")


def capped(command):
    """The command inside its own memory and CPU limit: a loader fed a bad file must not take the machine."""
    return ["systemd-run", "--user", "--scope", "--quiet", "-p", "MemoryMax=8G", "-p", "CPUQuota=1600%", "--",
            *map(str, command)]


def load_sample(a):
    return json.loads((a.work / "sample.json").read_text())


def each(a, job):
    with ThreadPoolExecutor(a.jobs) as pool:
        results = list(pool.map(job, load_sample(a)))
    print(dict(collections.Counter(results)))


def reference(a):
    def job(f):
        work = a.work / f["id"]
        if (work / "ghidra.c").exists():
            return "kept"
        r = subprocess.run(capped([HEADLESS, work, "one", "-import", work / "one.elf", "-deleteProject",
                                   "-scriptPath", a.strata, "-postScript", "DecompileOne.java", f["addr"],
                                   work / "ghidra.c", work / "members"]), capture_output=True, text=True)
        (work / "ghidra.log").write_text(r.stdout + r.stderr)
        return "ok" if (work / "ghidra.c").exists() else "failed"
    each(a, job)


def candidate(a):
    def job(f):
        work = a.work / f["id"]
        out = work / f"{a.tag}.c"
        out.unlink(missing_ok=True)
        if a.driver:  # enigma-decompile-one: the text on standard output
            r = subprocess.run(capped([a.tool, work / "one.elf", f["addr"],
                                       *([work / "members"] if a.members else [])]), capture_output=True, text=True, errors="replace")
            if r.returncode == 0:
                out.write_text(r.stdout)
            (work / f"{a.tag}.log").write_text(f"exit {r.returncode}\n" + r.stderr)
        else:
            r = subprocess.run(capped([a.tool, *a.option, "-no-crt", "-max-func", "1", "-entry", f["addr"], "-o", out,
                                       work / "one.elf"]), capture_output=True, text=True, errors="replace")
            (work / f"{a.tag}.log").write_text(f"exit {r.returncode}\n" + r.stdout + r.stderr)
        return f"exit {r.returncode}" + ("" if out.exists() else ", no output")
    each(a, job)


# ---------------------------------------------------------------- comparison

TOKEN = re.compile(r"""/\*.*?\*/|//[^\n]*|L?"(?:\\.|[^"\\])*"|L?'(?:\\.|[^'\\])*'|"""
                   r"""(?:::)?[A-Za-z_~][\w$~]*(?:\s*::\s*~?[\w$]+)*|0x[0-9a-fA-F]+|\d[\w.]*|"""
                   r"""<<=|>>=|->|\+\+|--|[-+*/%&|^=!<>]=|&&|\|\||<<|>>|\s+|.""", re.S)
CONVENTION = {"__stdcall", "__thiscall", "__cdecl", "__fastcall", "__regcall", "processEntry"}
KEYWORD = {"if", "else", "while", "do", "for", "goto", "break", "switch", "case", "default", "return", "true", "false"}
# One data type under the names Ghidra gives it and the names Enigma gives it.
SPELLING = {"int8_t": "sbyte", "int16_t": "short", "int32_t": "int", "int64_t": "long", "uint8_t": "byte",
            "uint16_t": "ushort", "uint32_t": "uint", "uint64_t": "ulong", "float4": "float", "float8": "double"}
UNDEFINED = re.compile(r"^(undefined\d*|xunknown\d+|unk(int|uint|byte|float)\d+)$")
TYPE = re.compile(r"^(void|bool|byte|sbyte|u?char|u?short|u?int\d*(_t)?|u?long(long)?|float\d*|(long)?double|"
                  r"code|s?[dq]?word|wchar\w*|undefined\d*|xunknown\d+|unk[a-z]+\d+)$")
PARAMETER = re.compile(r"^(param_\d+|in_\w+|arg_\w+|unaff_\w+|this)$")
LOCAL = re.compile(r"^([a-z]+Var\d+|v_\d+|[a-z]+Stack_?\w*|local_\w+|extraout_\w+|out_\w+|this_\w+)$")
DATA = re.compile(r"^(_?(DAT|PTR|UNK)_\w+|[a-z]+Ram[0-9a-f]+|ptr_0x\w+)$")
LABEL = re.compile(r"^(LAB|L|G|code|joined|dup|switchD)_\w+$")
FUNCTION = re.compile(r"^(FUN|func|sub|function)_\w+$")


def tokens(text):
    return [t for t in TOKEN.findall(text) if not t.isspace()]


def kind(t):
    """What the alignment sees: generated names, types and literals only by their kind."""
    if t in KEYWORD:
        return t
    if t in CONVENTION:
        return "<convention>"
    if TYPE.match(t):
        return "<type>"
    if PARAMETER.match(t) or LOCAL.match(t) or DATA.match(t):
        return "<variable>"
    if LABEL.match(t):
        return "<label>"
    if re.match(r"(::)?[A-Za-z_~]", t):
        return "<name>"
    return "<literal>" if re.match(r"[\d'\"]", t) else t


def name_class(x, y):
    """The class of two different tokens that stand in the same place."""
    if TYPE.match(x) and TYPE.match(y):
        if SPELLING.get(y) == x:
            return "type: same type, other spelling"
        return "type: undefined on one side" if UNDEFINED.match(x) or UNDEFINED.match(y) else "type: other type"
    if TYPE.match(x) or TYPE.match(y):
        return "type: named type on one side"
    if PARAMETER.match(x) or PARAMETER.match(y):
        return "name: parameter or input"
    if DATA.match(x) or DATA.match(y):
        return "name: data"
    if LOCAL.match(x) or LOCAL.match(y):
        return "name: local variable"
    if LABEL.match(x) or LABEL.match(y):
        return "name: label"
    if x[0] in "\"" or y[0] in "\"":
        return "string literal"
    if re.match(r"[\d']", x) or re.match(r"[\d']", y):
        return "constant"
    if y.startswith("_Z"):
        return "name: C++ symbol not demangled"
    if FUNCTION.match(x) or FUNCTION.match(y):
        return "name: function"
    return "name: other"


def token_classes(left, right):
    """(class, Ghidra's tokens, Enigma's tokens) of each difference inside one statement."""
    matcher = difflib.SequenceMatcher(None, [kind(t) for t in left], [kind(t) for t in right], False)
    for op, i, j, k, l in matcher.get_opcodes():
        a, b = left[i:j], right[k:l]
        if op == "equal":
            yield from ((name_class(x, y), [x], [y]) for x, y in zip(a, b) if x != y)
            continue
        both = a + b
        plain = [t for t in both if t not in "()*"]
        if all(t in CONVENTION for t in both):
            yield "convention", a, b
        elif both == ["void"]:
            yield "(void)", a, b
        elif len(a) == len(b) == 1 and kind(a[0])[0] == kind(b[0])[0] == "<":
            yield name_class(a[0], b[0]), a, b
        elif (not a or not b) and both[0] in "()*" and all(kind(t) in ("<type>", "<name>") for t in plain):
            yield "cast", a, b
        else:
            yield "expression", a, b


def statements(text):
    """Token lists of the header, the statements and the braces; comments apart."""
    out, comments, now, depth = [], [], [], 0
    for t in tokens(text):
        if t.startswith(("/*", "//")):
            comments.append(re.sub(r"\s+", " ", t))
            continue
        now.append(t)
        depth += (t == "(") - (t == ")")
        if depth == 0 and t in ";{}" or t == ":" and now[0] in ("case", "default") or t == ":" and len(now) == 2 and LABEL.match(now[0]):
            out.append(now)
            now = []
    return out + ([now] if now else []), comments


def is_declaration(s):
    return s[-1] == ";" and len(s) > 2 and "=" not in s and "(" not in s and kind(s[0]) in ("<type>", "<name>") \
        and kind(s[-2] if s[-2] != "]" else s[1]) != "<type>" and s[0] not in KEYWORD


def closeness(a, b):
    x, y = collections.Counter(map(kind, a)), collections.Counter(map(kind, b))
    return 2 * sum((x & y).values()) / (len(a) + len(b))


def pair(left, right):
    """Statement pairs of two stretches, in order, that maximise the total closeness."""
    if len(left) * len(right) > 250000:
        return [(i, i) for i in range(min(len(left), len(right)))]
    best = [[0.0] * (len(right) + 1) for _ in range(len(left) + 1)]
    score = [[closeness(a, b) for b in right] for a in left]
    for i in range(len(left) - 1, -1, -1):
        for j in range(len(right) - 1, -1, -1):
            take = score[i][j] - 0.5
            best[i][j] = max(best[i + 1][j], best[i][j + 1], best[i + 1][j + 1] + take if take > 0 else 0)
    i = j = 0
    out = []
    while i < len(left) and j < len(right):
        take = score[i][j] - 0.5
        if take > 0 and best[i][j] == best[i + 1][j + 1] + take:
            out.append((i, j))
            i, j = i + 1, j + 1
        elif best[i][j] == best[i + 1][j]:
            i += 1
        else:
            j += 1
    return out


def differences(reference_text, candidate_text):
    """(class, Ghidra's tokens, Enigma's tokens) of every difference between two texts."""
    (left, left_comments), (right, right_comments) = statements(reference_text), statements(candidate_text)
    for one, other, who in ((left_comments, right_comments, 0), (right_comments, left_comments, 1)):
        for c in (collections.Counter(one) - collections.Counter(other)).elements():
            yield "comment", *(([c], []) if who == 0 else ([], [c]))
    declared = [[s for s in side if is_declaration(s)] for side in (left, right)]
    left, right = ([s for s in side if not is_declaration(s)] for side in (left, right))
    if len(declared[0]) != len(declared[1]):
        yield "declarations: other count", *([str(len(side))] for side in declared)
    else:
        yield from (("declarations: other text", x, y) for x, y in zip(*declared) if x != y)
    keys = [[" ".join(map(kind, s)) for s in side] for side in (left, right)]
    lost, extra = [], []
    for op, i, j, k, l in difflib.SequenceMatcher(None, *keys, False).get_opcodes():
        a, b = left[i:j], right[k:l]
        pairs = [(n, n) for n in range(len(a))] if op == "equal" else pair(a, b)
        for x, y in pairs:
            yield from token_classes(a[x], b[y])
        lost += [a[n] for n in range(len(a)) if n not in {x for x, _ in pairs}]
        extra += [b[n] for n in range(len(b)) if n not in {y for _, y in pairs}]
    for s in lost:
        same = next((e for e in extra if list(map(kind, e)) == list(map(kind, s))), None) if len(s) > 1 else None
        if same:
            extra.remove(same)
            yield "statement order", s, same
        else:
            yield "statement only in Ghidra", s, []
    for s in extra:
        yield "statement only in Enigma", [], s


def neutral(text):
    """The text without layout, comments and convention, its generated names numbered by first use."""
    names, out = {}, []
    for s in statements(text)[0]:
        for t in s if not is_declaration(s) else ():
            if t not in CONVENTION:
                generated = PARAMETER.match(t) or LOCAL.match(t) or DATA.match(t) or LABEL.match(t) or FUNCTION.match(t)
                out.append(names.setdefault(t, f"${len(names)}") if generated else SPELLING.get(t, t))
    return out


def compare_one(reference_text, candidate_text):
    lines = [collections.Counter(l for l in t.splitlines() if l.strip()) for t in (reference_text, candidate_text)]
    r = {"exact": reference_text == candidate_text,
         "tokens": tokens(reference_text) == tokens(candidate_text),
         "neutral": neutral(reference_text) == neutral(candidate_text),
         "lines": sum(lines[0].values()), "same_lines": sum((lines[0] & lines[1]).values()),
         "classes": collections.Counter(), "examples": {}}
    if not r["exact"]:
        if r["tokens"]:
            r["classes"]["layout only"] = 1
        for name, x, y in differences(reference_text, candidate_text):
            r["classes"][name] += 1
            r["examples"].setdefault(name, (" ".join(x)[:120], " ".join(y)[:120]))
    return r


def compare(a):
    functions_, hits, examples, rows = collections.Counter(), collections.Counter(), collections.defaultdict(list), []
    totals = collections.Counter()
    for f in load_sample(a):
        work = a.work / f["id"]
        if not (work / "ghidra.c").exists():
            totals["no reference"] += 1
            continue
        if not (work / f"{a.tag}.c").exists():
            totals["no candidate"] += 1
            rows.append({"id": f["id"], "state": f["state"], "missing": True})
            continue
        r = compare_one((work / "ghidra.c").read_text(), (work / f"{a.tag}.c").read_text())
        totals["compared"] += 1
        for k in ("exact", "tokens", "neutral", "lines", "same_lines"):
            totals[k] += r[k]
        for name, n in r["classes"].items():
            functions_[name] += 1
            hits[name] += n
        for name, pair in r["examples"].items():
            examples[name].append((f["id"], *pair))
        rows.append({"id": f["id"], "state": f["state"], **{k: r[k] for k in ("exact", "tokens", "neutral", "lines", "same_lines")},
                     "classes": dict(r["classes"])})
    print(f"functions compared          {totals['compared']}  (no Enigma output {totals['no candidate']}, "
          f"no Ghidra output {totals['no reference']})")
    print(f"exact text                  {totals['exact']}")
    print(f"equal without white space   {totals['tokens']}")
    print(f"equal but for generated names, type spelling, comments, convention, declarations   {totals['neutral']}")
    print(f"Ghidra's lines found unchanged   {totals['same_lines']} of {totals['lines']}  "
          f"({100 * totals['same_lines'] / max(1, totals['lines']):.1f} %)")
    print(f"\n{'class':34}{'functions':>10}{'places':>8}")
    for name, n in functions_.most_common():
        print(f"{name:34}{n:10}{hits[name]:8}")
        for where, x, y in examples[name][:a.examples]:
            print(f"      {where}: ghidra [{x}]  enigma [{y}]")
    if a.json:
        a.json.write_text(json.dumps({"totals": totals, "functions": functions_, "places": hits, "rows": rows}, indent=1))


def selftest(_):
    def classes(x, y):
        return dict(compare_one(x, y)["classes"])
    same = "int f(int param_1)\n\n{\n  int iVar1;\n  \n  iVar1 = g(param_1);\n  return iVar1 + 1;\n}\n"
    assert compare_one(same, same)["exact"] and not classes(same, same)
    assert classes(same, same.replace("  ", "    ")) == {"layout only": 1}
    other = same.replace("iVar1", "v_1")
    assert classes(same, other) == {"declarations: other text": 1, "name: local variable": 2}
    assert compare_one(same, other)["neutral"] and not compare_one(same, same.replace("+ 1", "- 1"))["neutral"]
    assert compare_one(same, other)["same_lines"] == 3
    assert classes("x = (long)y;", "x = y;") == {"cast": 1}
    assert classes("x = (long *)y;", "x = (int64_t *)y;") == {"type: same type, other spelling": 1}
    assert classes("x = (long)y;", "x = (undefined8)y;") == {"type: undefined on one side": 1}
    assert classes("f(void)\n{\n}", "f()\n{\n}") == {"(void)": 1}
    assert classes("void f(void)\n{\n}", "void __stdcall f(void)\n{\n}") == {"convention": 1}
    assert classes("a = 1;\nb(2);", "b(2);\na = 1;") == {"statement order": 1}
    assert classes("x = 'a';", "x = 0x61;") == {"constant": 1}
    assert classes("f(\"a\");", "f(0x61);") == {"string literal": 1}
    assert classes("A::b();", "_ZN1A1bEv();") == {"name: C++ symbol not demangled": 1}
    assert classes("/* WARNING: w */\nf();", "f();") == {"comment": 1}
    assert classes("f();\nreturn;", "f();") == {"statement only in Ghidra": 1}
    print("selftest: ok")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("sample", "relink", "reference", "candidate", "compare", "selftest"))
    ap.add_argument("work", type=Path, nargs="?")
    ap.add_argument("--strata", type=Path, help="directory of onefunc.py and DecompileOne.java")
    ap.add_argument("--per-image", type=int, default=67)
    ap.add_argument("--max-size", type=int, default=4096, help="largest function, in bytes of code")
    ap.add_argument("--seed", default="parity", help="another seed draws another sample")
    ap.add_argument("--exclude", type=Path, action="append", default=[], help="a WORK whose functions are not drawn again")
    ap.add_argument("--root", type=Path, help="the openvcs package, if DIR is not inside it")
    ap.add_argument("--from", dest="source", type=Path, help="for relink")
    ap.add_argument("--members", action="store_true", help="give the driver the callees that take `this`, as Ghidra gets them")
    ap.add_argument("--switches", action="store_true", help="draw only functions with a jump table, which are rare")
    ap.add_argument("--tool", type=Path, help="enigma_decompile_full, or enigma-decompile-one with --driver")
    ap.add_argument("--driver", action="store_true", help="the tool is enigma-decompile-one")
    ap.add_argument("--option", action="append", default=[], help="one more argument for the tool, as --option=-x")
    ap.add_argument("--tag", default="enigma")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--examples", type=int, default=2)
    ap.add_argument("--json", type=Path)
    a = ap.parse_args()
    need = {"sample": "work strata", "relink": "work strata source", "reference": "work strata", "candidate": "work tool", "compare": "work"}
    for name in need.get(a.command, "").split():
        if getattr(a, name) is None:
            ap.error(f"{a.command} needs {name}")
    if a.work:
        a.work = a.work.resolve()
    globals()[a.command](a)


if __name__ == "__main__":
    main()
