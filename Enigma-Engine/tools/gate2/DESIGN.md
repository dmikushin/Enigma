# Gate v2: may Enigma replace Ghidra in the drafts?

Status: design and scripts. The gate has not been run. `criteria.json` holds the thresholds; the numbers there count, not those in this text.

## Why v1 does not count

| v1 | v2 |
|---|---|
| The scorer was changed after its results were seen. | `freeze` hashes scorer, thresholds, design, engine and input. Every later command refuses if one of them changed. |
| Two engine defects were fixed on the holdout. | The draw comes after the freeze. A changed engine needs a new freeze, and all earlier draws are excluded from the next one. |
| Arguments were judged by callee names, which the engine reads too. | The oracle reads registers in the machine code. Calls are matched by address; no name is used. |
| 60 of 68 differences of structure were explained by rules. | No rule explains anything. Two reviewers read each such function without knowing the sides. |
| One judge per pair, and one changed his marks. | Three judges per pair, locked when submitted, with a measure of agreement and planted errors. |
| "Not judged worse" meant no significant difference. | Non-inferiority: the data must exclude that Enigma is worse by the margin or more. |

## Order of steps

    parity_gate2.py freeze  RUN --build DIR --openvcs DIR --landed REF
    parity_gate2.py draw    RUN
    parity_gate2.py texts   RUN
    parity_gate2.py oracle  RUN
    parity_gate2.py review  RUN                      # packets for the reviewers
    parity_gate2.py drafts  RUN                      # model answers
    parity_gate2.py packets RUN                      # packets for the judges
    parity_gate2.py submit  RUN PACKET               # once per packet: checks and locks the answers
    parity_gate2.py verdict RUN                      # exit status 0 only for GO

**freeze** refuses unless
- the worktrees of engine and openvcs are clean, and
- the last commit that touched openvcs' `tools/strata` is contained in REF, the branch on which the input fix has landed.

It builds the engine from that commit in DIR and copies the binaries into RUN. It records the hashes of the files in `SCORER`, `criteria.json`, this design, `seen.txt`, the engine's binaries, the files of `tools/strata`,
the function index and the three vendor images, the versions of Ghidra, capstone, pyelftools and llvm-cxxfilt, and the model the drafts use.
The hash of that record is the **stamp**. Each command computes it again, and refuses to run if it differs.

**draw** takes its seed from the stamp and the number of earlier draws, so nobody can choose one. It draws 85 functions per image and 20
more with a jump table, 315 in all, and excludes `seen.txt` (every function used for tuning or testing before) and all earlier draws. The
**draw hash** covers the list of functions and their linked programs. It goes into the ledger, `~/scratch/enigma-integration/gate2-ledger.jsonl`,
where each line contains the hash of the line before. A RUN is drawn once. Functions link_one refuses are replaced by the next in order and listed.

## Oracle

`parity_arguments.sites_of()` finds the calls in the listing, and for each of them
- *proven*: the number of integer arguments the registers prove. A write that no instruction reads before a call is an argument of it;
- *possible*: the largest number the registers can hold;
- the value of a proven argument that a single instruction sets to a constant.

Both decompilers list their calls by address: Enigma under ENIGMA_DEBUG, Ghidra through `ExportCalls.java`, which also checks that it has the same
text as DecompileOne.java. As a tie to the text, the calls printed in it must have the same argument counts as the list, as a multiset without
names. A function in which they differ goes to review.

A jump into the function's `.cold` part is no lost call if the text shows the calls that are there, by their addresses. Ghidra often prints
such a jump as a call and stops. The function goes to review in any case.

| criterion | limit |
|---|---|
| no text from Enigma where Ghidra has one | 0 functions |
| call in the listing that Ghidra has and Enigma lacks | 0 calls |
| fewer arguments than proven, and fewer than Ghidra | 0 calls |
| fewer arguments than proven, in all | at most 5 % of the calls, and not more than Ghidra |
| more arguments than possible | not more than Ghidra |
| wrong constant where Ghidra has the right one | 0 calls |
| more "Removing unreachable block" warnings than Ghidra | 0 functions |

Power, measured on 24 functions with 775 calls by putting one error at a time into Enigma's list: a removed call is found in 771 of 771
cases, a dropped last argument in 544 of 651 (84 %), a changed constant in 164 of 202 (81 %), an argument too many in 380 of 771 (49 %).

Blind spots: argument values that are not constants, stack and floating-point arguments, wrong conditions and wrong memory offsets. Review and drafts
have to find those. "Proven" is a lower bound; a call without proof counts as fine.

## Review of structure

A function is reviewed if
- `parity_semantics.py` finds a difference in calls, arguments, strings, cases, loops, gotos, returned values or parameter count,
- its similarity is below 0.7,
- the oracle finds anything in either text, or the text and the list of calls disagree, or
- it is one of 30 controls, drawn from the functions without any of these. They test whether the scorer overlooks something.

A reviewer sees the listing with symbols and data, and both texts as A and B in random order, and not why the function was chosen. For each text he lists
statements the listing contradicts, each with the address of the instruction; an address outside of the function is refused. "Different" is no error.
Two reviewers read every function. If either finds an error in a text, the text counts as wrong.

| criterion | limit |
|---|---|
| functions reviewed by both | all |
| wrong only in Enigma | at most 2 % of the drawn functions, and not more than wrong only in Ghidra |
| ... among the controls | 0 |

## Drafts

156 functions of the draw, 52 per image, with a shell of their own and 64 to 3000 bytes. Each gets one draft per decompiler, with production's
prompt, model and settings. Three judges judge every pair, each in his own order and with his own A and B. The answers may come from
several people or agents per judge (5 parts), but no one may judge a pair twice.

- **Primary result:** a draft is faithful if at least two of three judges say so. With b pairs in which only Enigma's draft is faithful and c with
  only Ghidra's, the lower one-sided 95 % limit of (b - c) / n must be above -0.10.
  In round 1, 24.5 % of the pairs differed. At this rate 156 pairs find a truly equal Enigma not inferior with a chance of 80 %.
  A margin of 0.05 would need about 600 pairs.
- **Agreement:** Fleiss' kappa of "faithful" must be at least 0.40. Below that the judges do not measure the same thing, and the result is NO-GO.
- **Planted errors:** 9 additional pairs hold one draft twice, once with `==` and `!=` exchanged in one condition. Each judge must prefer the
  original in at least 7.
- "Better" is reported and does not decide.

A judge's file is accepted once, as valid JSON with every pair answered. Nothing is repaired. After that the lock refuses any other content.

## Verdict

GO needs every criterion. There is no override. `verdict` appends its result to the ledger, also a NO-GO. After a NO-GO the way back is: change the
engine, freeze, draw again. GO allows the owner to decide on a switch; it does not switch anything.

The gate says whether Enigma is as good as Ghidra for this purpose. It does not say that the drafts are good: in round 1 about 40 % were faithful with either.
