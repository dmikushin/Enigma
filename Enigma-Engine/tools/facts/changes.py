#!/usr/bin/env python3
"""Functions each analyzer changed, per side. usage: changes.py DIR [ID]  (reads DIR/*.trace.jsonl)"""
import collections, json, sys
from pathlib import Path
d = Path(sys.argv[1]); only = sys.argv[2] if len(sys.argv) > 2 else None
t = {"ghidra": collections.defaultdict(lambda: collections.defaultdict(set)), "enigma": collections.defaultdict(lambda: collections.defaultdict(set))}
for f in sorted(d.glob("*.trace.jsonl")):
    ident, side = f.name.split(".")[:2]
    if only and ident != only: continue
    for line in open(f):
        r = json.loads(line)
        if r["k"] == "chg":
            for g in r["groups"]: t[side][r["an"]][g].add((ident, r["fn"]))
            t[side][r["an"]]["all"].add((ident, r["fn"]))
for side, rows in t.items():
    print(f"## {side}\n| analyzer | functions changed | by group |\n|---|---|---|")
    for a, gs in rows.items(): print(f"| {a} | {len(gs['all'])} | " + ", ".join(f"{g} {len(s)}" for g, s in sorted(gs.items()) if g != "all") + " |")
