#!/bin/sh
# Rebuild the System V samples with gcc and take the reference signatures from Ghidra headless.
# usage: GHIDRA=/opt/ghidra SCRATCH=existing-directory tests/corpus/sysv/regenerate.sh
set -e
here=$(cd "$(dirname "$0")" && pwd)
: "${GHIDRA:?}" "${SCRATCH:?}"
for s in ints floats structs; do
    gcc -O2 -fcf-protection=none -fno-asynchronous-unwind-tables -nostdlib -static \
        -Wl,-z,noseparate-code -Wl,--build-id=none -o "$here/$s.elf" "$here/$s.c"
    "$GHIDRA/support/analyzeHeadless" "$SCRATCH" "sysv_$s" -import "$here/$s.elf" -deleteProject \
        -scriptPath "$here" -postScript DumpSignatures.java "$here/$s.ghidra"
done
strip -o "$here/stripped.elf" "$here/ints.elf"
