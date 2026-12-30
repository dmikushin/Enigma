"""The strings Enigma's ASCII Strings analyzer defines, compared with Ghidra's.

The ELF is made here, because its blocks hold printable runs of 300,000 bytes: an analyzer that
reads such a run again from each of its bytes needs hours, so the ctest timeout is part of the test.
tests/corpus/strings/strings.ghidra holds the strings of Ghidra's dump of the same ELF
(tools/facts/ModelDump.java; see regenerate.sh there).

Compared are the address, the type and the bytes without trailing NULs, not the length: Ghidra adds
the NULs up to the next multiple of four to a string, Enigma does not. The texts here are words,
because Ghidra also drops what its trigram model finds implausible, which Enigma does not do either.

usage: test_strings.py ENIGMA_MODEL_DUMP WORK_DIRECTORY | --write ELF
"""
import json
import os
import struct
import subprocess
import sys

ENGINE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ENGINE_ROOT, "tests", "corpus", "strings")
RUN = 300000
LONG = (b"the analyzer reads this text only once, " * (RUN // 40 + 1))[:RUN]

SECTIONS = [  # name, address, flags, bytes; gaps between the sections keep Ghidra's searches apart
    # Text that is code: MOV RDI,imm64, then seven XOR EAX,imm32
    (".text", 0x401000, 6, b"\x48\xbfanalyze\0" + b"5the 5file5 can5not 5be o5pen 5ed.\0" + b"\xc3"),
    (".mixed", 0x402000, 2, b"".join((
        b"cannot open file\0",
        b"file\0",                            # one character too short
        b"error\0",                           # just long enough
        b"no terminator here\x01",
        b"after a control character\0\0\0",
        b"\x80after a high byte\0",
        b"\x7fafter a delete\0",
        b"first line\n\tsecond line\r\n\0",
        b"a string before two others\0a second string\0a third string\0",
        b"the end of the block has no NUL"))),
    (".run", 0x410000, 2, b"before the run\0" + LONG),
    (".run_control", 0x460000, 2, LONG + b"\x01behind the run\0"),
    (".run_nul", 0x4b0000, 2, LONG + b"\0behind the string\0"),
]


def elf():
    """ET_EXEC for x86-64: one PT_LOAD and one section for each entry of SECTIONS, entry at .text."""
    n = len(SECTIONS)
    names = b"\0" + b"".join(s[0].encode() + b"\0" for s in SECTIONS) + b".shstrtab\0"
    body, segments, headers = bytearray(), b"", bytes(64)
    base = 64 + 56 * n
    for name, address, flags, data in SECTIONS:
        body += bytes((address - base - len(body)) % 0x1000)
        offset = base + len(body)
        segments += struct.pack("<IIQQQQQQ", 1, 5 if flags & 4 else 4, offset, address, address, len(data), len(data), 0x1000)
        headers += struct.pack("<IIQQQQIIQQ", names.index(name.encode() + b"\0"), 1, flags, address, offset, len(data), 0, 0, 1, 0)
        body += data
    headers += struct.pack("<IIQQQQIIQQ", names.index(b".shstrtab\0"), 3, 0, 0, base + len(body), len(names), 0, 0, 1, 0)
    body += names
    header = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\2\1\1", 2, 62, 1, SECTIONS[0][1], 64, base + len(body), 0, 64, 56, n, 64, n + 2, n + 1)
    return header + segments + bytes(body) + headers


def strings(path):
    """{(address, type, hash of the bytes)} of the defined strings in loaded memory (Ghidra also has .shstrtab)"""
    with open(path) as f:
        records = [json.loads(line) for line in f]
    return {(r["at"], r["dt"], r["hash"]) for r in records if r["k"] == "sdata" and ":" not in r["at"]}


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    if sys.argv[1] == "--write":
        with open(sys.argv[2], "wb") as f:
            f.write(elf())
        return 0
    path = os.path.join(sys.argv[2], "strings")
    with open(path + ".elf", "wb") as f:
        f.write(elf())
    subprocess.run([sys.argv[1], path + ".elf", path + ".jsonl", "--only", os.path.join(CORPUS, "analyzers.enigma")], check=True)
    want, have = strings(os.path.join(CORPUS, "strings.ghidra")), strings(path + ".jsonl")
    for s in sorted(want - have):
        print("[FAIL] only Ghidra:", *s)
    for s in sorted(have - want):
        print("[FAIL] only Enigma:", *s)
    print(f"{len(want & have)} of {len(want)} strings are Ghidra's")
    return 0 if want and want == have else 1


if __name__ == "__main__":
    sys.exit(main())
