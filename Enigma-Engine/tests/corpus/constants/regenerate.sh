#!/bin/sh
# Rebuild constants.elf, and constants.refs with Ghidra: regenerate.sh /opt/ghidra WORKDIR
# One line per reference to data: from, to (stack:N on the stack), kind.
set -e
cd "$(dirname "$0")"
clang --target=x86_64-linux-gnu -nostdlib -static -fuse-ld=lld -Wl,--build-id=none -o constants.elf constants.s
facts=../../../tools/facts
"$1/support/analyzeHeadless" "$2" constants -import constants.elf -deleteProject -scriptPath "$facts" \
    -postScript ModelDump.java "$2/constants.jsonl"
python3 - "$2/constants.jsonl" > constants.refs <<'EOF'
import json, sys
refs = {(r["from"], r["to"], r["kind"]) for r in map(json.loads, open(sys.argv[1])) if r["k"] == "ref"}
for ref in sorted(refs): print(*ref)
EOF
