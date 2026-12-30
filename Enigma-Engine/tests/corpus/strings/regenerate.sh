#!/bin/sh
# Take the reference strings of tests/test_strings.py from Ghidra headless.
# usage: GHIDRA=/opt/ghidra SCRATCH=existing-directory tests/corpus/strings/regenerate.sh
set -e
here=$(cd "$(dirname "$0")" && pwd)
: "${GHIDRA:?}" "${SCRATCH:?}"
python3 "$here/../../test_strings.py" --write "$SCRATCH/strings.elf"
"$GHIDRA/support/analyzeHeadless" "$SCRATCH" strings -import "$SCRATCH/strings.elf" -deleteProject \
    -scriptPath "$here/../../../tools/facts" -preScript ModelPre.java - only "$here/analyzers.ghidra" \
    -postScript ModelDump.java "$SCRATCH/strings.jsonl"
grep -e '"k":"meta"' -e '"k":"sdata"' "$SCRATCH/strings.jsonl" > "$here/strings.ghidra"
