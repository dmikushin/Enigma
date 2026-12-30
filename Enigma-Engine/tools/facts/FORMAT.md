# Facts: one dump format for Ghidra and Enigma

A dump is a set of lines. Each line is one fact with five fields, separated by tabs:

    SECTION  KIND  KEY  FIELD  VALUE

`SECTION KIND KEY FIELD` is unique in a dump; VALUE is what both programs must agree on. Lines are sorted bytewise and there are no duplicates.
Two dumps agree if the files are equal. `compare.py` prints every fact that is missing on a side or has another value. There is no
tolerance and no score. Something that is not known is not left out silently: a writer that cannot supply a field at all writes the line
`meta  writer  -  lacks  SECTION/KIND/FIELD`, once for each such field, and compare.py lists these fields instead of comparing them.

## Encoding

- Addresses: hexadecimal without 0x and leading zeros, as linked in the file. An address outside of the default space: `SPACE:HEX`, e.g. `EXTERNAL:1`,
  `register:38`, `stack:-18` (stack offsets are signed).
- Numbers: decimal. Booleans: `true`, `false`. Bytes: lower-case hexadecimal. No value: `-`.
- Text (names, strings): UTF-8; backslash, tab, newline, carriage return and bytes that are not UTF-8 as `\\ \t \n \r \xHH`.
- Lists: joined with one space, in the order that means something (parameters), else sorted.
- Names of types, conventions, sources and references: Ghidra's spelling. Enigma's writer translates its own only where the thing is the same
  (`SourceType::USER_DEFINED` to `USER_DEFINED`); it does not hide that a type or name is another one.

## Sections

| section | kind | key | fields |
|---|---|---|---|
| `meta` | `program` | `-` | `language` `compiler` `imagebase` |
| | `writer` | `-` | `lacks` (may repeat with other values; the only exception to uniqueness) |
| `load` | `block` | start | `end` `name` `perm` (`rwx`, `-` for a missing one) `type` `initialized` `sha256` (`-` if not initialized) |
| | `reloc` | address | `type` `status` `values` `symbol` |
| | `entry` | address | `external` = `true` (external entry points) |
| `model` | `symbol` | address `/` full name | `type` `source` `primary` |
| | `function` | entry | `name` (full, with namespaces) `source` `body` (`START-END ...`) `thunk` (target or `-`) `noreturn` `external` `inline` `convention` `signaturesource` `return` (type) `varargs` `fixup` `purge` |
| | `param` | entry `/` index | `name` `type` `storage` `auto` |
| | `ins` | address | `length` `mnemonic` (lower case) `flow` (flow type) `override` (flow override) |
| | `ref` | from `/` operand index `/` to | `type` `primary` `source` |
| | `data` | address | `length` `type` `string` (the text, only if the data is a string) |
| `bridge` | `scope` | full name | `id` is not compared and not written; `parent` |
| | `function` | entry | `name` (in its scope) `scope` `model` `inputlock` `outputlock` `return` `params` (`TYPE NAME@STORAGE` joined by ` ; `) `dotdotdot` `noreturn` `inline` `extrapop` |
| | `symbol` | address | `name` `scope` `type` `size` `namelock` `typelock` `readonly` `volatile` |
| | `property` | start | `end` `readonly` `volatile` |
| | `override` | address | `flow` or `prototype` |
| `ir` | `call` | address `/` n | `target` `args` |
| | `varnode` | def address `/` n | `space` `size` `op` `inputs` |

The operand index of a mnemonic reference is `-1`. `n` counts from 0 where one address has several.
A switch needs no kind of its own: its cases are the `COMPUTED_JUMP` references of the jump. The same for strings: `data` with `string`.

## State

The file name of a dump says when it was taken: `ID.STAGE.SIDE.facts`, SIDE is `ghidra` or `enigma`, and STAGE

- `loaded`: after the import, before any analysis,
- `only-ANALYZER`: after this analyzer alone,
- `without-ANALYZER`: after all analyzers but this one,
- `analyzed`: after the analysis,
- `prepared`: as the decompiler gets it: after DecompileOne.java's changes, or `DecompInterface::openProgram()`.

## Writers

- Ghidra: `tools/facts/DumpFacts.java`, a script for analyzeHeadless. One run can import many files.
- Enigma: `enigma_dump_facts`.
- `tools/facts/compare.py LEFT RIGHT`: the exact differences, by section, kind and field.
