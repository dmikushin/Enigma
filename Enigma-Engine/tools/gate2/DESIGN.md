# Gate v2: may Enigma replace Ghidra in the drafts?

Status: design and scripts, revised after an independent review with 16 remarks. The gate has not been run. `criteria.json` holds the
thresholds; the numbers there count, not those in this text.

## Order of steps

    parity_gate2.py freeze  RUN --build DIR --openvcs DIR --landed REF [--package DIR]
    parity_gate2.py draw    RUN
    parity_gate2.py texts   RUN
    parity_gate2.py oracle  RUN                      # may be repeated, changes nothing
    parity_gate2.py review  RUN                      # packets for the reviewers
    parity_gate2.py drafts  RUN                      # production's prompts, the model's answers
    parity_gate2.py packets RUN                      # packets for the judges
    parity_gate2.py submit  RUN PACKET --by WHO      # once per packet: checks and locks the answers
    parity_gate2.py verdict RUN                      # exit status 0 only for GO

**freeze** refuses unless
- the engine's whole repository, with `api/` and `driver/`, and openvcs' `tools/strata` have no uncommitted or untracked files,
- the last commit that touched `tools/strata` is contained in REF, the branch on which the input fix has landed,
- `src/` of the package, which holds the shells, is as committed, and
- production's endpoints.json asks for the model that criteria.json names, and for no other.

It then builds the engine and, from the committed files of `tools/strata`, production's `strata-drafter` linked with it, both into RUN. The
index and the library lists of `$STRATA_WORK` are copied into RUN, because production makes them anew at any time; the gate reads only the copy.
Vendor programs are the package's, with `bin/vcs1.vendor` as vcs1: the shells were made from it, `bin/vcs1` may be patched.

Hashed into the **stamp**: the files in `SCORER` with thresholds and this design, the engine's binaries, every file of `tools/strata` with the drafter,
index and lists, the git tree of `src/`, the three vendor programs, Ghidra, its decompiler, capstone, pyelftools, llvm-cxxfilt, Python, and the
model's digest with the name it answers under. Each command computes the hashes again and refuses if one differs.
The **candidate** is the hash of engine and `tools/strata` alone.

**draw** takes its seed from the candidate. It draws 150 functions per image and 20 more with a jump table, 510 in all, without those in
`seen.txt` (used for tuning or testing before) and all earlier draws. A candidate is drawn once. Functions link_one refuses are replaced by
the next in order and printed. The draw hash covers functions, programs and production's prompt for each function without a decompiler's text.

**Once.** draw, texts, review, drafts, packets and verdict are refused a second time.

**Ledger**: `~/scratch/enigma-integration/gate2-ledger.jsonl`. Each line has the hash of the line before, and its own hash goes into the system's journal
(`journalctl -t parity-gate2`), which a user can add to but not change. Edited, removed and missing lines are refused, also the last one. The script
prints each hash; the operator sends it to somebody else. The journal keeps a month, so a run has to end within that time.

## Oracle

`parity_arguments.sites_of()` finds the calls that the flow of the function and its `.cold` part reaches, without any name, and for each
- its target;
- *proven*: how many arguments the registers prove, integers, floats, and stack arguments that are pushed. A write that nothing reads before a call is
  an argument of it, unless the register is read again behind the call;
- *possible*: the largest number the registers can hold;
- the constants or fixed addresses that every path gives a proven argument.

Both decompilers list their calls by address, with target and arguments: Enigma under ENIGMA_DEBUG, Ghidra through `ExportCalls.java`, which also
checks that it has the same text as DecompileOne.java.

| criterion | limit |
|---|---|
| no text or no list of calls, on either side | 0 functions |
| a text whose calls have other argument counts than its list | 0 functions |
| call that Ghidra has and Enigma lacks | 0 |
| wrong callee where Ghidra has the right one | 0 |
| fewer arguments than proven, and fewer than Ghidra | 0 |
| fewer arguments than proven | at most 7 % of the calls Enigma has; and, where both have the call, not more than Ghidra |
| more arguments than possible | not more than Ghidra |
| wrong constant where Ghidra is right | 0 |
| more "Removing unreachable block" warnings than Ghidra | 0 functions |

Measured beforehand on 753 used functions with the input of task/input-reconcile: 653 of Enigma's 11641 calls are below (5.6 %; vcsnew 9.3 %, vcs1
3.9 %, vcs1fe 4.5 %). For 510 functions like these the share exceeds 7 % with a chance of 2 %. 14 of the 653, drawn at random, were read in the listing:
13 are real losses; for one, with 202 pushed words, it is unclear how many arguments these are.
Power, with one error at a time in calls of these functions that were clean before; noticed were:

- call removed: 10968 of 10968 = 100%
- argument added: 5873 of 10968 = 54%
- last argument dropped: 9001 of 9506 = 95%
- two arguments exchanged: 417 of 5349 = 8%
- other callee: 8232 of 8232 = 100%
- constant changed: 3021 of 3342 = 90%

**The first criterion can fail by bad luck.** In 2100 used functions there were 2 for which both decompilers fail. At that rate one of 510 is
affected with a chance of 38 %, and the gate says NO-GO although neither side is better. This is what the review asked for; the alternative
is to accept functions where both fail, up to a fixed number.

Not covered: values that are not constant (two exchanged arguments are noticed in 8 % of the cases), stack arguments stored with MOV, floats returned and passed on, the order of calls, conditions,
memory offsets. Review and drafts have to find those. "Proven" is a lower bound; a call without proof counts as fine.

## Review of the texts

Reviewed is every function
- whose texts differ by more than spelling, that is, classes `types`, `expression` and `structure` of `parity_semantics.py`. Any changed operator, constant,
  cast, offset or argument puts a function there; the self test tries eight kinds;
- for which the oracle has anything against Enigma's text, or the numbers of removed blocks differ.

Two texts with the same bytes are not reviewed: neither can be wrong alone. 60 controls are drawn from the functions that differ in spelling only;
they test whether the scorer overlooks something.

A reviewer sees the listing with symbols and data, and both texts as A and B in random order, but not why the function was chosen. For each text he
lists statements the listing contradicts, each with the address of the instruction. An error found by one of the two reviewers counts.
9 items hold the same text twice, once with an error: a condition turned round, a constant changed, or an argument dropped.

| criterion | limit |
|---|---|
| reviewed by both | all of the above, and 60 controls |
| planted errors found, by each reviewer | 7 of 9 |
| wrong only in Enigma | at most 2 % of the reviewed functions, and not more than wrong only in Ghidra |
| ... among the controls | 0 |

## Drafts

300 functions, 100 per image, with a shell of their own and 64 to 3000 bytes. The prompts are made by production's `strata-drafter --prompts`
with `--backend ghidra` and `--backend enigma`, so its own C++ link_one, decompiler call and prompt are on trial. The script refuses if such a prompt does not hold
the text that oracle and reviewers saw, or differs from the prompt without a decompiler in more than this text. The model is asked once, with
temperature 0 and production's limit. An answer under another model's name is refused, and the digest is compared before and after.
Production would ask a second time, with another seed, if an answer has no complete code block; the gate does not.

Three judges judge every pair, each in his own order and with his own A and B. **One judge is one person or agent for all his packets.** `submit --by`
records the name, and refuses a second name for a judge and a second role for a name, reviewers included.

| criterion | limit |
|---|---|
| planted errors, by each judge: this draft unfaithful, and the original better | 10 of 12 |
| drafts that the majority calls faithful, on each side | between 10 and 90 % |
| Fleiss' kappa of "faithful" | 0.60 for all, and 0.50 on each side |
| Enigma's drafts less often faithful | lower one-sided 95 % limit of (b - c) / n above -0.07 |

A draft is faithful if at least two of three judges say so; b counts pairs where only Enigma's is, c where only Ghidra's is.
**A margin of 0.07 permits that Enigma's drafts are up to 7 points less often faithful.** Chance of passing this criterion with 300 pairs, simulated:

| pairs that differ | truly equal | truly 3 points worse | truly 7 points worse |
|---|---|---|---|
| 15 % | 93 % | 57 % | 6 % |
| 24.5 % | 79 % | 41 % | 5 % |
| 35 % | 65 % | 32 % | 5 % |

In round 1, 24.5 % of the pairs differed, with another model and one judge per pair. The rate for `glimmer:latest` is not known.

A packet's answers are accepted once, as valid JSON with every item answered. Nothing is repaired. After that the lock refuses other content.

## Verdict

GO needs every criterion. There is no override. `verdict` puts its result into the ledger, also a NO-GO, and names all earlier ones.
After a NO-GO the way back is another candidate, and with it a new freeze and draw. GO allows the owner to decide on a switch; it does not switch anything.

## How the gate can still be wrong

- It compares with Ghidra. It does not say that the texts or drafts are right: in round 1 about 40 % of the drafts were faithful with either.
- Errors both sides share do not count, apart from arguments and planted errors.
- The rules that supply `this` (task/input-reconcile) are the same for both sides; where they are wrong, both texts are.
- The names given to `--by` and what a reader looks at outside of his packet cannot be checked.
- Any change of engine or tools/strata, also of a comment in the latter, makes a new candidate with a new draw. The ledger shows all of them.
