# Model dump, JSONL, one record per line, the same from both sides

Writers: scripts/ModelDump.java + ModelRecords.java (Ghidra postScript, arg OUT), tools/enigma_model_dump.cpp (ELF OUT).
Reader and exact comparison: scripts/compare.py. Addresses are lower-case hex without prefix in the program's own
address space (image base in `meta`), `stack:N` (decimal) for stack addresses, `space:hex` for others, `none` if unset.
An external function has the key `external NAME`.

Type sets (test_model_imports.py `type-set`): tools/facts/TypeDump.java (Ghidra postScript, arg OUT) and
`enigma_model_dump --types OUT` write one JSON line `{"k":"typ","path":...,"name":...,"length":N}` per data type of
the program, sorted by path and name. The comparison requires one type per name and Ghidra's length for every
name both sides have (PointerDataType's ` *N` bit-size suffix in Enigma's name is not part of Ghidra's name).

| k | fields |
|---|---|
| meta | side, program, base, language, instructions |
| blk | name, start, end, perm (rwx), init: memory blocks |
| fn | entry; min, max, size (bytes), ranges: body; name, namespace (parent namespace path), nparams, params[], storage[], ret, cc, varargs, src: signature, types by display name, parameter storage, signature source; noreturn, thunk, thunked, inline, custom (custom storage), external, library, fixup: flags |
| ref | fn, from, to, kind (RefType name), op: references for which RefType.isData() holds, whose source lies in the body of fn. `op` is not compared |
| sw | fn, at (the jump), targets[] (COMPUTED_JUMP references), base[] (labels switchdataD_), cases (labels caseD_, one per table entry), default |
| str | fn, from, at, len, hash, dt: data reference of fn into a defined string; hash = FNV-1a 64 of the bytes without trailing NULs |
| sdata | at, len, hash, dt: every defined string |

Trace files (`*.trace.jsonl`): `an` {name, default, enabled, type, priority}, and `chg` {an, seq, fn, groups[]}: analyzer
`an`, in its call number `seq`, changed `groups` (+created, -removed, body, sig, flags, refs, switches, strings) of `fn`.

Null means "the model has no such field" (Enigma: custom, sw.base, sw.cases, sw.default). Enigma's null return type is
written as "undefined" and its null calling convention as "unknown", Ghidra's words for the unset state.

Signature source (`src`) is compared after mapping Enigma's SignatureSource vocabulary onto Ghidra's SourceType
taxonomy (the dumps themselves keep each side's own spelling): `unknown` -> `DEFAULT`, `import_heuristic` ->
`ANALYSIS`, `known_library` -> `IMPORTED`, `dwarf` -> `IMPORTED`, `pdb` -> `IMPORTED`, `IMPORTED` -> `IMPORTED`,
`user` -> `USER_DEFINED`, `analysis` -> `ANALYSIS`. Ghidra writes `DEFAULT`, `ANALYSIS`, `IMPORTED`,
`USER_DEFINED` already.

# Bridge: what the decompiler is told

Not JSONL but the decompiler's own `<save_state>`, which both sides can write, one file per decompiled function:

- Ghidra: `DumpBridge.java DIR` as postScript. It prepares the program with DecompileOne.java and records with DecompInterface.enableDebug() what
  the client answers. One analyzeHeadless can import many files.
- Enigma: `enigma_model_dump ELF OUT --bridge ADDRESS MEMBERS XML`, through `DecompInterface::encodeState()`, after decompiling.

`compare_bridge.py DIR` compares them fact by fact; its head says what is not compared and why.
