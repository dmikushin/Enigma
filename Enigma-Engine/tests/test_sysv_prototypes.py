"""Prototypes of gcc-built System V x86-64 functions, compared with Ghidra's.

tests/corpus/sysv/NAME.ghidra holds the signatures Ghidra headless prints for NAME.elf (see
regenerate.sh there). Enigma must recover the same parameters and return type and, like Ghidra,
print no convention name, because all of these functions follow the default model of
x86-64-gcc.cspec. Enigma spells types its own way (int64_t for long), so types are compared by
kind and size; parameter names and order are compared as they are.
"""
import os
import re
import subprocess
import sys

ENGINE_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ENGINE_ROOT, "tests", "corpus", "sysv")
os.environ["ENIGMA_SLEIGH_DIR"] = os.path.join(ENGINE_ROOT, "sleigh")
os.environ["ENIGMA_DEBUG"] = "1"

SAME_TYPE = {
    "int8_t": "char", "int16_t": "short", "int32_t": "int", "int64_t": "long",
    "uint8_t": "byte", "uint16_t": "ushort", "uint32_t": "uint", "uint64_t": "ulong",
    "float4": "float", "float8": "double",
    # enigma_decompile_full may spell an undefinedN type as uintN_t, so the two count as equal.
    "undefined1": "byte", "undefined2": "ushort", "undefined4": "uint", "undefined8": "ulong",
}


def find_exe():
    for d in ("build", "build-cmake"):
        for name in ("enigma_decompile_full.exe", "enigma_decompile_full"):
            p = os.path.join(ENGINE_ROOT, d, name)
            if os.path.exists(p):
                return p
    sys.exit("Error: enigma_decompile_full not found in build/ or build-cmake/")


def signatures(text):
    """{function name: signature}, whitespace and type spelling normalised."""
    found = {}
    # A signature starts in column 0 and may span lines; it ends at the parenthesis before { or ;
    for m in re.finditer(r"^([A-Za-z_][^;{}()]*\([^;{}()]*\))\s*[;{]", text, re.M):
        s = re.sub(r"\w+", lambda w: SAME_TYPE.get(w.group(), w.group()), m.group(1))
        s = re.sub(r"\s*([*,()\[\]])\s*", r"\1", " ".join(s.split())).replace("(void)", "()")
        found[re.search(r"(\w+)\(", s).group(1)] = s
    return found


def main():
    exe = sys.argv[1] if len(sys.argv) > 1 else find_exe()
    failures = 0

    def check(name, ok, detail=""):
        nonlocal failures
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + ("" if ok else f": {detail}"))
        failures += not ok

    for sample in ("ints", "floats", "structs"):
        elf = os.path.join(SAMPLES, sample + ".elf")
        r = subprocess.run([exe, "-all", elf], capture_output=True, text=True, timeout=30)
        check(f"{sample}: exit code", r.returncode == 0, r.returncode)
        check(f"{sample}: language is attached", "Language attach failed" not in r.stderr,
              "the language of x86:LE:64:default:gcc was not found")
        with open(os.path.join(SAMPLES, sample + ".ghidra")) as f:
            expected = signatures(f.read())
        actual = signatures(r.stdout)
        for name, want in expected.items():
            check(f"{sample}: {name}", actual.get(name) == want,
                  f"\n    Ghidra: {want}\n    Enigma: {actual.get(name)}")

    # Without symbols nothing names the runtime, and the tool used to fall back to MSVC.
    r = subprocess.run([exe, "-all", os.path.join(SAMPLES, "stripped.elf")],
                       capture_output=True, text=True, timeout=30)
    runtime = re.findall(r"Runtime detected: (\S+)", r.stderr)
    check("stripped: runtime of an ELF is unknown", runtime == ["unknown"], runtime)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
