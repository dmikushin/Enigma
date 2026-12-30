#!/usr/bin/env python3
"""Print the replacement src/decompiler block for NOTICE (up to `sleigh`)."""

import argparse
from pathlib import Path
import re
from textwrap import fill


NAMESPACE = re.compile(rb"(\bnamespace\s+)ghidra_decompiler\b|\bghidra_decompiler(?=\s*::)")
GHIDRA_CPP = "Ghidra/Features/Decompiler/src/decompile/cpp"
ENIGMA_CPP = Path(__file__).resolve().parents[1] / "src/decompiler"


def files(root):
    if not root.is_dir():
        raise ValueError(f"decompiler source directory does not exist: {root}")
    return {path.relative_to(root).as_posix(): path
            for path in root.rglob("*") if path.is_file()}


def source(path):
    return path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def version(root):
    properties = root / "Ghidra/application.properties"
    for line in properties.read_text(encoding="utf-8").splitlines():
        key, _, value = line.partition("=")
        if key == "application.version" and value.strip():
            return value.strip()
    raise ValueError(f"{properties} does not identify application.version")


def section(ghidra_root):
    release = version(ghidra_root)
    upstream = files(ghidra_root / GHIDRA_CPP)
    enigma = files(ENIGMA_CPP)
    differing = {name for name in enigma.keys() & upstream.keys()
                 if NAMESPACE.sub(rb"\1ghidra", source(enigma[name])) != source(upstream[name])}

    lines = [
        "src/decompiler",
        f"    {GHIDRA_CPP}, the C++ decompiler and SLEIGH",
        f"    library. Enigma was compared file by file with Ghidra {release}, ignoring",
        "    line endings and Enigma's namespace rename from ghidra to",
        "    ghidra_decompiler. File names below are relative to src/decompiler.",
    ]
    for label, names in (
        ("Differing shared files", differing),
        ("Files added by Enigma", enigma.keys() - upstream.keys()),
        ("Ghidra files not present in Enigma", upstream.keys() - enigma.keys()),
    ):
        lines.append(f"    {label} ({len(names)}):")
        if names:
            lines.append(fill(" ".join(sorted(names)), width=78, initial_indent="      ",
                              subsequent_indent="      ", break_long_words=False,
                              break_on_hyphens=False))
    lines.extend([
        "    The parsers grammar.cc, pcodeparse.cc, slghparse.cc, slghparse.hh and xml.cc",
        "    contain the Bison skeleton, copyright Free Software Foundation, under the",
        "    exception stated in those files.",
    ])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ghidra_root", nargs="?", type=Path, default=Path("/opt/ghidra"),
                        help="Ghidra source root (default: /opt/ghidra)")
    args = parser.parse_args()
    try:
        print(section(args.ghidra_root))
    except (OSError, ValueError) as error:
        parser.exit(1, f"{parser.prog}: cannot compare decompiler files: {error}\n")


if __name__ == "__main__":
    main()
