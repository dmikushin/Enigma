#!/usr/bin/env python3
"""Go or no-go for replacing Ghidra by Enigma in the drafts: exit status 0 only if every criterion holds.

    parity_gate.py WORK... --tag T --judged JUDGED.json [--explained REASONS.json] [--minimum N]
    parity_gate.py selftest

WORK are directories of parity_onefunc.py that nobody tuned the engine on; T.c is Enigma's text there.
JUDGED.json is a list with one entry per pair of drafts, {"id", "better": "ghidra" | "enigma" | "same",
"ghidra_faithful": bool, "enigma_faithful": bool}, from judges who did not know the sides.

Each difference of structure (calls, arguments, strings, cases, loops, gotos, returned values, parameter count)
needs a cause. reasons() finds those the input proves; REASONS.json {id: reason} holds what a person read.
"""
import argparse
import collections
import json
import math
import sys
import types
from pathlib import Path

import parity_semantics as sem

ARGUMENTS = 0.99
PAIRS = 100


def extra(a, b):
    """What Counter `a` has more of than `b`."""
    return +(collections.Counter(a) - collections.Counter(b))


def reasons(f, r):
    """The structural features that differ, each with a cause the input proves, or None."""
    ghidra, enigma = r["features"]
    found = {}
    known = set(r["machine"])
    own = ghidra["arity"] != enigma["arity"]
    unnamed = [c for c in extra(ghidra["calls"], enigma["calls"]) if c[0] == "@"]
    for k in r["differ"]:
        if k not in sem.STRUCTURE:
            continue
        cause = None
        if k == "arity":
            cause = "parameters of the function itself: " + ("Enigma states them, Ghidra has (void)" if not ghidra["arity"]
                                                             else "other count")
            if not enigma["arity"]:
                cause = None
        elif k == "calls":
            less, more = extra(ghidra[k], enigma[k]), extra(enigma[k], ghidra[k])
            if all(c[0] == "@" for c in less) and all(c in known or c == "_Unwind_Resume" or less for c in more):
                cause = "Ghidra calls a part of the function by its address, Enigma follows it" if less else \
                    "Enigma names a call the machine code has"
        elif k == "arguments":
            less, more = extra(ghidra[k], enigma[k]), extra(enigma[k], ghidra[k])
            names = {n for n, _ in more} | {n for n, _ in less}
            wrong = {x.rsplit("/", 1)[0] for x in r["enigma arity"][2]}
            right = {n for n in names if n in r["arity known"] and n not in wrong}
            if names <= right | {c for c in unnamed} | (known if unnamed else set()) | {"_Unwind_Resume"}:
                cause = "Enigma passes the number of arguments the callee's name states"
            elif own and names <= right | {"*"} | {n for n in names if n not in r["arity known"]}:
                cause = "arguments that are parameters of the function itself, which Ghidra does not state"
        found[k] = cause
    return found


def lower_bound(good, n):
    """Lower end of the 95 % Wilson interval of good/n."""
    if not n:
        return 0.0
    z, p = 1.96, good / n
    return (p + z * z / 2 / n - z * math.sqrt(p * (1 - p) / n + z * z / 4 / n / n)) / (1 + z * z / n)


def gate(works, tag, judged, explained, minimum):
    count = collections.Counter()
    listed = collections.defaultdict(list)
    causes = collections.Counter()
    for work in works:
        for f, r in sem.rows_of(types.SimpleNamespace(work=work, tag=tag)):
            count["functions"] += 1
            count[r["class"]] += 1
            log = (work / f["id"] / f"{tag}.log")
            if r["class"] == "none" or not log.exists() or not log.read_text(errors="replace").startswith("exit 0\n"):
                listed["output"].append(f["id"])
                continue
            missing = set(r["enigma callees"][2]) - set(r["ghidra callees"][2])
            if missing:
                listed["callees"].append(f"{f['id']} {sorted(missing)[:3]}")
            blocks = [(work / f["id"] / n).read_text().count("Removing unreachable block") for n in ("ghidra.c", f"{tag}.c")]
            if blocks[1] > blocks[0]:
                listed["blocks"].append(f"{f['id']} {blocks[0]} -> {blocks[1]}")
            for side in ("ghidra", "enigma"):
                count[side + " right"] += r[side + " arity"][0]
                count[side + " calls"] += r[side + " arity"][1]
            count["similar"] += r["similarity"] >= .95
            if r["class"] == "structure":
                open_ = {k for k, cause in reasons(f, r).items() if cause is None}
                for cause in set(filter(None, reasons(f, r).values())):
                    causes[cause] += 1
                if open_ and f["id"] in explained:
                    causes["read by a person: " + explained[f["id"]]] += 1
                elif open_:
                    listed["structure"].append(f"{f['id']} {sorted(open_)}")
    n = count["functions"]
    share = {s: count[s + " right"] / max(1, count[s + " calls"]) for s in ("ghidra", "enigma")}
    pairs = [j for j in judged if j.get("better") in ("ghidra", "enigma", "same")]
    better = collections.Counter(j["better"] for j in pairs)
    faithful = {s: sum(bool(j[s + "_faithful"]) for j in pairs) for s in ("ghidra", "enigma")}
    decided = better["ghidra"] + better["enigma"]
    # Not worse: the sides would have to be equal at least to explain the votes (one-sided sign test, 5 %).
    worse = sum(math.comb(decided, k) for k in range(better["enigma"] + 1)) / 2 ** decided if decided else 1.0
    rows = [
        (f"at least {minimum} functions", n >= minimum, f"{n}"),
        ("text for every function, exit status 0", not listed["output"], f"{len(listed['output'])} without"),
        ("no direct callee lost that Ghidra names", not listed["callees"], f"{len(listed['callees'])} functions"),
        ("no function with more removed blocks than Ghidra", not listed["blocks"], f"{len(listed['blocks'])} functions"),
        (f"right argument count in {ARGUMENTS:.0%} of the calls, and not below Ghidra",
         share["enigma"] >= ARGUMENTS and share["enigma"] >= share["ghidra"] - .001,
         f"{count['enigma right']}/{count['enigma calls']} = {share['enigma']:.2%}, Ghidra {share['ghidra']:.2%}"),
        ("similarity >= 0.95 in 90 % of the functions", count["similar"] >= .9 * n, f"{count['similar']}/{n}"),
        ("a cause for every difference of structure", not listed["structure"],
         f"{len(listed['structure'])} of {count['structure']} without"),
        (f"at least {PAIRS} pairs of drafts judged blind", len(pairs) >= PAIRS, f"{len(pairs)}"),
        ("drafts from Enigma's text not judged worse", len(pairs) >= PAIRS and worse >= .05,
         f"better: Enigma {better['enigma']}, Ghidra {better['ghidra']}, same {better['same']}; p = {worse:.3f}"),
        ("... and as often faithful, within 5 points", len(pairs) >= PAIRS and
         faithful["enigma"] >= faithful["ghidra"] - .05 * len(pairs),
         f"Enigma {faithful['enigma']}, Ghidra {faithful['ghidra']} of {len(pairs)}; "
         f"at least {lower_bound(faithful['enigma'], len(pairs)):.0%} at 95 %"),
    ]
    print(", ".join(f"{c} {count[c]}" for c in sem.CLASSES))
    for name, ok, detail in rows:
        print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")
    for name, entries in listed.items():
        for e in entries[:20]:
            print(f"      {name}: {e}")
    for cause, k in causes.most_common():
        print(f"      {k:4}  {cause}")
    verdict = all(ok for _, ok, _ in rows)
    print("GO" if verdict else "NO-GO")
    return verdict


def selftest():
    c = collections.Counter
    def row(ga, ea, differ, **k):
        blank = {"arity": 0, "calls": c(), "arguments": c()}
        return {"features": ({**blank, **ga}, {**blank, **ea}), "differ": differ, "machine": k.get("machine", ()),
                "arity known": k.get("known", ()), "enigma arity": (0, 0, k.get("wrong", []))}
    assert reasons({}, row({}, {"arity": 1}, ["arity"]))["arity"]
    assert not reasons({}, row({"arity": 1}, {}, ["arity"]))["arity"]
    assert not reasons({}, row({"calls": c({"f": 1})}, {}, ["calls"]))["calls"]  # a lost call is never explained
    assert reasons({}, row({"calls": c({"@1": 1})}, {"calls": c({"g": 1})}, ["calls"], machine=("g",)))["calls"]
    args = ({"arguments": c({("f", 1): 1})}, {"arguments": c({("f", 2): 1})}, ["arguments"])
    assert reasons({}, row(*args, known=("f",)))["arguments"]
    assert not reasons({}, row(*args, known=("f",), wrong=["f/2"]))["arguments"]
    assert not reasons({}, row(*args))["arguments"]
    assert not reasons({}, row({}, {}, ["strings"]))["strings"]
    assert .94 < lower_bound(100, 100) < 1
    print("selftest: ok")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("work", nargs="+", help="directories, or `selftest`")
    ap.add_argument("--tag", default="enigma")
    ap.add_argument("--judged", type=Path)
    ap.add_argument("--explained", type=Path)
    ap.add_argument("--minimum", type=int, default=276)
    a = ap.parse_args()
    if a.work == ["selftest"]:
        return selftest()
    read = lambda p, empty: json.loads(p.read_text()) if p else empty
    sys.exit(not gate([Path(w) for w in a.work], a.tag, read(a.judged, []), read(a.explained, {}), a.minimum))


if __name__ == "__main__":
    main()
