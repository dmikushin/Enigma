#!/usr/bin/env python3
"""The model dump is identical when two dumps of the same ELF run concurrently.

usage: test_model_determinism.py ENIGMA_MODEL_DUMP WORK_DIRECTORY [ELF]

Runs two enigma_model_dump processes at the same time on wave.elf (200 C++ functions in
separate sections, so the Call Convention ID wave worker pool and the program memory cache are
used concurrently) and compares the complete JSONL dumps byte for byte. This guards against the
shared Memory::getBlock cache or wave worker results making the model depend on thread timing.
"""
import os
import subprocess
import sys

CORPUS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "corpus")
DEFAULT_ELF = os.path.join(CORPUS, "demangle", "wave.elf")


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    tool, work = sys.argv[1], sys.argv[2]
    elf = sys.argv[3] if len(sys.argv) > 3 else DEFAULT_ELF
    os.makedirs(work, exist_ok=True)
    out1 = os.path.join(work, "det1.jsonl")
    out2 = os.path.join(work, "det2.jsonl")
    p1 = subprocess.Popen([tool, elf, out1], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    p2 = subprocess.Popen([tool, elf, out2], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    o1, _ = p1.communicate()
    o2, _ = p2.communicate()
    if p1.returncode != 0 or p2.returncode != 0:
        print((o1 + o2).decode(errors="replace")[-2000:])
        sys.exit("enigma_model_dump failed on " + elf)
    d1 = open(out1, "rb").read()
    d2 = open(out2, "rb").read()
    if d1 != d2:
        print("[FAIL] concurrent model dumps differ")
        a = d1.decode(errors="replace").splitlines()
        b = d2.decode(errors="replace").splitlines()
        for i, (x, y) in enumerate(zip(a, b)):
            if x != y:
                print(f"  line {i + 1}:\n   A {x[:300]}\n   B {y[:300]}")
                break
        return 1
    print("[PASS] concurrent model dumps identical")
    return 0


if __name__ == "__main__":
    sys.exit(main())
