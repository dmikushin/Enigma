#!/usr/bin/env python3
"""Exact field-by-field comparison of two model dumps (SCHEMA.md).
usage: compare.py GHIDRA.jsonl ENIGMA.jsonl [--out MISMATCHES.jsonl] | compare.py --runs DIR [--ids A,B] [--out F]
Every mismatch is one JSON line {class, fn, item, ghidra, enigma}. Nothing is tolerated silently: the
normalisations are (1) both images are rebased to 0, (2) kind and field names are those of SCHEMA.md."""
import argparse, collections, json, sys
from pathlib import Path

FIELDS = ("min", "max", "size", "ranges", "name", "nparams", "params", "ret", "cc", "varargs", "noreturn", "thunk", "thunked",
          "inline", "custom", "library", "fixup")
ADDRESSES = ("entry", "min", "max", "thunked", "at", "from", "to", "fn", "start", "end")

def rebase(value, base):
    try: return f"{int(value, 16) - base:x}"
    except (ValueError, TypeError): return value

def load(path, side_base=None):
    d = {"meta": None, "blk": [], "fn": {}, "ref": collections.defaultdict(set), "sw": collections.defaultdict(dict),
         "str": collections.defaultdict(set), "sdata": {}}
    base = 0
    for line in open(path):
        r = json.loads(line); k = r.pop("k")
        if k == "meta":
            d["meta"] = r; base = side_base if side_base is not None else 0
            continue
        if base:
            for a in ADDRESSES:
                if a in r and isinstance(r[a], str): r[a] = rebase(r[a], base)
            for a in ("base", "targets"):
                if isinstance(r.get(a), list): r[a] = [rebase(x, base) for x in r[a]]
            if r.get("default"): r["default"] = rebase(r["default"], base)
        if k == "blk": d["blk"].append(r)
        elif k == "fn":
            e = r["entry"]
            while e in d["fn"]: e += "'"
            d["fn"][e] = r
        elif k == "ref": d["ref"][r["fn"]].add((r["from"], r["to"], r["kind"]))
        elif k == "sw": d["sw"][r["fn"]][r["at"]] = r
        elif k == "str": d["str"][r["fn"]].add((r["from"], r["at"], r["hash"]))
        elif k == "sdata": d["sdata"][r["at"]] = r
    return d

def compare(g, e):
    out = []
    def miss(cls, fn, item, a, b): out.append({"class": cls, "fn": fn, "item": item, "ghidra": a, "enigma": b})
    for f in sorted(g["fn"].keys() | e["fn"].keys()):
        x, y = g["fn"].get(f), e["fn"].get(f)
        if y is None: miss("function:external-only-ghidra" if x["external"] else "function:only-ghidra", f, "function", x["name"], None); continue
        if x is None: miss("function:external-only-enigma" if y["external"] else "function:only-enigma", f, "function", None, y["name"]); continue
        for c in FIELDS:
            a, b = x[c], y[c]
            if c == "custom" and b is None:
                if a: miss("custom:not-modelled", f, c, a, b)
                continue
            if a != b:
                cls = c
                if c == "name": cls = "name:mangled-in-enigma" if b.startswith("_Z") else "name:other"
                if c == "cc": cls = f"cc:{a}->{b}"
                if c == "ret": cls = "ret:unset-in-enigma" if b == "undefined" else "ret:unset-in-ghidra" if a == "undefined" else "ret:type"
                if c == "nparams": cls = "nparams:fewer-in-enigma" if b < a else "nparams:more-in-enigma"
                if c == "params" and x["nparams"] != y["nparams"]: cls = "params:count"
                elif c == "params": cls = "params:type"
                if isinstance(a, bool): cls = f"{c}:only-{'ghidra' if a else 'enigma'}"
                miss(cls, f, c, a, b)
        ra, rb = g["ref"].get(f, set()), e["ref"].get(f, set())
        pa, pb = {(r[0], r[1]): r[2] for r in ra - rb}, {(r[0], r[1]): r[2] for r in rb - ra}
        for p in sorted(pa.keys() | pb.keys()):
            a, b = pa.get(p), pb.get(p)
            stack = "stack-" if p[1].startswith("stack:") else ""
            cls = f"ref:{stack}kind:{a}->{b}" if a and b else f"ref:{stack}only-ghidra:{a}" if a else f"ref:{stack}only-enigma:{b}"
            miss(cls, f, f"{p[0]}->{p[1]}", a, b)
        sa, sb = g["sw"].get(f, {}), e["sw"].get(f, {})
        for at in sorted(sa.keys() | sb.keys()):
            a, b = sa.get(at), sb.get(at)
            if not a or not b:
                miss("switch:only-" + ("ghidra" if a else "enigma"), f, at, a and a["targets"], b and b["targets"]); continue
            for c in ("targets", "base", "cases", "default"):
                if a[c] != b[c]:
                    miss(f"switch:{c}" + (":not-modelled" if b[c] is None else ""), f, f"{at}.{c}", a[c], b[c])
        ta, tb = g["str"].get(f, set()), e["str"].get(f, set())
        for s in sorted(ta ^ tb): miss("string-ref:only-" + ("ghidra" if s in ta else "enigma"), f, f"{s[0]}->{s[1]}", s[2] if s in ta else None, s[2] if s in tb else None)
    return out

def base_of(d, other):
    return d

if __name__ == "__main__":
    p = argparse.ArgumentParser(); p.add_argument("files", nargs="*"); p.add_argument("--runs"); p.add_argument("--ids"); p.add_argument("--out")
    p.add_argument("--base", nargs=2, type=lambda v: int(v, 16), default=(0, 0), help="image bases (hex) subtracted from ghidra's and enigma's addresses")
    p.add_argument("--top", type=int, default=60)
    a = p.parse_args()
    pairs = [("", *a.files)] if a.files else [(q.name[:-len(".ghidra.jsonl")], q, str(q).replace(".ghidra.", ".enigma.")) for q in sorted(Path(a.runs).glob("*.ghidra.jsonl"))]
    if a.ids: pairs = [q for q in pairs if q[0] in a.ids.split(",")]
    per, funcs, bad, total = collections.Counter(), collections.defaultdict(set), set(), set()
    example = {}
    sink = open(a.out, "w") if a.out else None
    matched = refs = 0
    for ident, gp, ep in pairs:
        g, e = load(gp, a.base[0]), load(ep, a.base[1])
        total |= {(ident, f) for f in g["fn"].keys() | e["fn"].keys()}
        matched += len(g["fn"].keys() & e["fn"].keys())
        for m in compare(g, e):
            per[m["class"]] += 1; funcs[m["class"]].add((ident, m["fn"])); bad.add((ident, m["fn"])); example.setdefault(m["class"], (ident, m))
            if sink: sink.write(json.dumps({"input": ident, **m} if ident else m) + "\n")
    print(f"functions={len(total)} in_both={matched} mismatchedFunctions={len(bad)} mismatches={sum(per.values())}")
    for c, n in per.most_common(a.top):
        i, m = example[c]
        print(f"{n:8} in {len(funcs[c]):7} functions  {c:45} e.g. {i} {m['fn']} {m['item']}: {str(m['ghidra'])[:70]} | {str(m['enigma'])[:70]}")
