#!/usr/bin/env python3
"""Exact comparison of the C texts of both decompilers: ID.ghidra.c against ID.enigma.c in DIR.

    compare_text.py DIR [--comments] [--show N]

Without --comments, comments and the empty lines they leave are removed from both texts; nothing else is changed.
--show prints the first differing lines of the N functions with the fewest.
"""
import argparse
import difflib
import re
from pathlib import Path


def lines_of(path, comments):
    text = path.read_text()
    if not comments:  # a string may hold the beginning of a comment
        text = re.sub(r'("(?:\\.|[^"\\])*")|/\*.*?\*/', lambda m: m[1] or "", text, flags=re.S)
        text = re.sub(r"\n\s*\n+", "\n", text).strip()
    return text.split("\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dir", type=Path)
    ap.add_argument("--comments", action="store_true")
    ap.add_argument("--show", type=int, default=0)
    a = ap.parse_args()
    left = []
    files = sorted(a.dir.glob("*.ghidra.c"))
    for g in files:
        name = g.name.removesuffix(".ghidra.c")
        x, y = lines_of(g, a.comments), lines_of(a.dir / f"{name}.enigma.c", a.comments)
        d = [l for l in difflib.unified_diff(x, y, lineterm="", n=0) if l[0] in "+-" and l[:3] not in ("+++", "---")]
        if d:
            left.append((len(d), name, d))
    left.sort()
    print(f"identical {len(files) - len(left)} of {len(files)}, differing lines {sum(n for n, *_ in left)}")
    for n, name, d in left[:a.show]:
        print(f"{n:5} {name}", *(f"          {l[:130]}" for l in d[:6]), sep="\n")


if __name__ == "__main__":
    main()
