#!/usr/bin/env python3
"""Gate v2: may Enigma replace Ghidra in the drafts? The reasons for each step are in gate2/DESIGN.md.

    parity_gate2.py freeze  RUN --build DIR --openvcs DIR --landed REF [--package DIR]
    parity_gate2.py draw    RUN
    parity_gate2.py texts   RUN [--jobs N]
    parity_gate2.py oracle  RUN
    parity_gate2.py review  RUN
    parity_gate2.py drafts  RUN [--jobs N]
    parity_gate2.py packets RUN
    parity_gate2.py submit  RUN PACKET
    parity_gate2.py verdict RUN
    parity_gate2.py pilot   RUN --from WORK --build DIR --openvcs DIR   # try the steps on used functions; never GO
    parity_gate2.py selftest

Every command but freeze, pilot and selftest computes the stamp again and refuses to run if anything it covers has changed.
"""
import argparse
import collections
import hashlib
import json
import math
import os
import random
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import types
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True
from elftools.elf.elffile import ELFFile

import parity_arguments as args_
import parity_onefunc as base
import parity_semantics as sem

HERE = Path(__file__).resolve().parent
SCORER = ["parity_gate2.py", "parity_arguments.py", "parity_semantics.py", "parity_onefunc.py", "gate2/criteria.json",
          "gate2/DESIGN.md", "gate2/seen.txt", "ghidra_scripts/ExportCalls.java"]
LEDGER = Path(os.environ.get("GATE2_LEDGER", Path.home() / "scratch/enigma-integration/gate2-ledger.jsonl"))
GHIDRA = Path("/opt/ghidra")
SIDES = ("ghidra", "enigma")
MODEL = "omen/strata"
# systemd-run finds the user's manager through these, and the compiler its linker; a shell of an agent may lack them.
os.environ.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
os.environ.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
os.environ.setdefault("DBUS_SESSION_BUS_ADDRESS", f"unix:path={os.environ['XDG_RUNTIME_DIR']}/bus")
UNSEEN = 99  # Ghidra does not show the call: it is no excuse for the other side


class Refused(Exception):
    pass


# ---------------------------------------------------------------- stamp and ledger

def sha(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode()).hexdigest()


def file_sha(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def tree_sha(directory, skip=()):
    """One hash for names and contents of all files below a directory."""
    h = hashlib.sha256()
    for p in sorted(Path(directory).rglob("*")):
        if p.is_file() and p.name not in skip:
            h.update(f"{p.relative_to(directory)}\0{file_sha(p)}\n".encode())
    return h.hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def run(command, **k):
    r = subprocess.run([str(c) for c in command], capture_output=True, text=True, **k)
    if r.returncode:
        raise Refused(f"{' '.join(map(str, command))}: exit status {r.returncode}: {(r.stdout + r.stderr).strip()[-600:]}")
    return r.stdout.strip()


def git(where, *command):
    return run(["git", "-C", where, *command])


def model_identity():
    with urllib.request.urlopen("http://127.0.0.1:11498/v1/models", timeout=10) as r:
        return [{k: m.get(k) for k in ("id", "created")} for m in json.load(r)["data"]]


def strata_modules(record):
    """(functions, onefunc, recon) of the frozen openvcs, reading programs and shells of the package."""
    where = str(Path(record["openvcs"]) / "tools/strata")
    if where not in sys.path:
        sys.path.insert(0, where)
    functions, onefunc = base.strata(types.SimpleNamespace(strata=Path(where), root=Path(record["package"])))
    import recon
    return functions, onefunc, recon


def measure(record):
    """Everything the result depends on, as it is now."""
    functions, _, _ = strata_modules(record)
    import capstone
    import elftools
    build, strata = Path(record["bin"]), Path(record["openvcs"]) / "tools/strata"
    return {
        "scorer": {f: file_sha(HERE / f) for f in SCORER},
        "engine binaries": {p.name: file_sha(p) for p in sorted(build.iterdir())},
        "strata": {f: file_sha(strata / f) for f in ("onefunc.py", "functions.py", "recon.py", "DecompileOne.java")},
        "index": {n: sha(canonical(functions.load(n))) for n in functions.IMAGES},
        "images": {n: file_sha(p) for n, p in functions.IMAGES.items()},
        "tools": {"ghidra": file_sha(GHIDRA / "Ghidra/application.properties"),
                  "ghidra decompiler": file_sha(GHIDRA / "Ghidra/Features/Decompiler/os/linux_x86_64/decompile"),
                  "capstone": capstone.__version__, "pyelftools": elftools.__version__,
                  "llvm-cxxfilt": run(["llvm-cxxfilt", "--version"]), "python": sys.version},
    }


def load_run(a):
    path = a.run / "stamp.json"
    if not path.exists():
        raise Refused(f"{a.run} is not frozen")
    record = json.loads(path.read_text())
    if sha(canonical({k: v for k, v in record.items() if k != "stamp"})) != record["stamp"]:
        raise Refused("stamp.json was edited")
    now = measure(record)
    for part, frozen in record["measured"].items():
        if now[part] != frozen:
            names = [k for k in {**frozen, **now[part]} if frozen.get(k) != now[part].get(k)]
            raise Refused(f"changed since the freeze: {part}: {', '.join(names)}")
    return record


def ledger_lines():
    lines, before = [], ""
    for text in LEDGER.read_text().splitlines() if LEDGER.exists() else ():
        line = json.loads(text)
        if line["previous"] != sha(before):
            raise Refused(f"{LEDGER} was edited before entry {len(lines) + 1}")
        lines.append(line)
        before = text
    return lines, sha(before)


def ledger_add(record, event, **data):
    if record.get("pilot"):
        return
    _, previous = ledger_lines()
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    with open(LEDGER, "a") as f:
        f.write(canonical({"previous": previous, "event": event, "stamp": record["stamp"],
                           "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **data}) + "\n")


def take_binaries(a):
    """The engine, built now from the sources beside this script."""
    cache = (a.build / "CMakeCache.txt").read_text()
    if f"CMAKE_HOME_DIRECTORY:INTERNAL={HERE.parent}\n" not in cache:
        raise Refused(f"{a.build} builds other sources than {HERE.parent}")
    run(base.capped(["ninja", "-j", "4", "-C", a.build, "enigma-decompile-one"]))
    target = a.run / "bin"
    target.mkdir()
    shutil.copy(a.build / "driver/enigma-decompile-one", target)
    shutil.copy((a.build / "api/libenigma_decompiler.so.0").resolve(), target / "libenigma_decompiler.so.0")
    return target


def stamp(a, record):
    record["measured"] = measure(record)
    record["stamp"] = sha(canonical(record))
    (a.run / "stamp.json").write_text(json.dumps(record, indent=1))
    print("stamp", record["stamp"])


def freeze(a):
    strata = a.openvcs / "tools/strata"
    for name, where in (("engine", HERE), ("openvcs", strata)):
        if git(where, "status", "--porcelain", "--", ".." if where == HERE else "."):
            raise Refused(f"the {name} worktree has changes that are not committed")
    commit = git(strata, "log", "-1", "--format=%H", "--", ".")
    if subprocess.run(["git", "-C", strata, "merge-base", "--is-ancestor", commit, a.landed]).returncode:
        raise Refused(f"tools/strata is at {commit[:12]}, which has not landed on {a.landed}")
    a.run.mkdir(parents=True)
    try:
        record = {"engine commit": git(HERE, "rev-parse", "HEAD"), "input commit": commit, "landed on": a.landed,
                  "openvcs": str(a.openvcs), "package": str(a.package or a.openvcs), "bin": str(take_binaries(a)),
                  "model": model_identity(), "criteria": json.loads((HERE / "gate2/criteria.json").read_text())}
        stamp(a, record)
    except BaseException:
        shutil.rmtree(a.run)
        raise
    ledger_add(record, "freeze", engine=record["engine commit"], input=commit)


# ---------------------------------------------------------------- draw and texts

def sample_of(a):
    path = a.run / "work/sample.json"
    if not path.exists():
        raise Refused("nothing is drawn yet")
    return json.loads(path.read_text())


def draw_hash(run_, sample):
    return sha(canonical([[f["id"], file_sha(run_ / "work" / f["id"] / "one.elf"),
                           file_sha(run_ / "work" / f["id"] / "members")] for f in sample]))


def checked_sample(a, record):
    sample = sample_of(a)
    drawn = json.loads((a.run / "draw.json").read_text())
    if draw_hash(a.run, sample) != drawn["hash"]:
        raise Refused("the drawn functions or their programs have changed")
    if not record.get("pilot") and not any(l["event"] == "draw" and l["hash"] == drawn["hash"] for l in ledger_lines()[0]):
        raise Refused("this draw is not in the ledger")
    return sample


def draw(a, record):
    if (a.run / "work").exists():
        raise Refused("a run is drawn once")
    lines, _ = ledger_lines()
    earlier = [l for l in lines if l["event"] == "draw"]
    seed = sha(f"{record['stamp']} {len(earlier)}")
    rules = record["criteria"]["draw"]
    seen = [{"id": i} for i in (HERE / "gate2/seen.txt").read_text().split()] + [{"id": i} for l in earlier for i in l["ids"]]
    known = a.run / "excluded"
    known.mkdir()
    (known / "sample.json").write_text(json.dumps(seen))
    parts = []
    for name, count, switches in (("any", rules["per_image"], False), ("switch", rules["switches_per_image"], True)):
        where = a.run / f"draw-{name}"
        where.mkdir()
        base.sample(types.SimpleNamespace(
            work=where, strata=Path(record["openvcs"]) / "tools/strata", root=Path(record["package"]), per_image=count,
            max_size=rules["max_size"], seed=f"{seed}-{name}", switches=switches, exclude=[known, *parts]))
        parts.append(where)
    work = a.run / "work"
    work.mkdir()
    sample = []
    for where in parts:
        for f in json.loads((where / "sample.json").read_text()):
            (where / f["id"]).rename(work / f["id"])
            sample.append({**f, "part": where.name[5:]})
    (work / "sample.json").write_text(json.dumps(sample, indent=1))
    digest = draw_hash(a.run, sample)
    (a.run / "draw.json").write_text(json.dumps({"hash": digest, "seed": seed, "functions": len(sample)}, indent=1))
    ledger_add(record, "draw", hash=digest, seed=seed, ids=[f["id"] for f in sample])
    print("draw", digest, len(sample), "functions")


def pilot(a):
    a.run.mkdir(parents=True)
    record = {"pilot": True, "openvcs": str(a.openvcs), "package": str(a.package or a.openvcs), "bin": str(take_binaries(a)),
              "model": model_identity(), "criteria": json.loads((HERE / "gate2/criteria.json").read_text())}
    stamp(a, record)
    sample = json.loads((a.source / "sample.json").read_text())[:a.count]
    for f in sample:
        d = a.run / "work" / f["id"]
        d.mkdir(parents=True)
        for name in ("one.elf", "members"):
            shutil.copy(a.source / f["id"] / name, d)
    (a.run / "work/sample.json").write_text(json.dumps(sample, indent=1))
    (a.run / "draw.json").write_text(json.dumps({"hash": draw_hash(a.run, sample), "functions": len(sample)}))


def texts(a, record):
    scratch = a.run / "tmp"
    scratch.mkdir(exist_ok=True)
    strata = Path(record["openvcs"]) / "tools/strata"
    environment = {**os.environ, "GHIDRA_HEADLESS_MAXMEM": "512M", "GHIDRA_HEADLESS_JAVA_OPTIONS": f"-Djava.io.tmpdir={scratch}"}
    engine = {**os.environ, "ENIGMA_DEBUG": "1", "LD_LIBRARY_PATH": record["bin"]}

    def one(f):
        d = a.run / "work" / f["id"]
        if not (d / "ghidra.log").exists():
            r = subprocess.run(base.capped([
                base.HEADLESS, d, "one", "-import", d / "one.elf", "-deleteProject", "-scriptPath",
                f"{strata};{HERE / 'ghidra_scripts'}", "-postScript", "DecompileOne.java", f["addr"], d / "ghidra.c", d / "members",
                "-postScript", "ExportCalls.java", f["addr"], d / "ghidra.c", d / "ghidra.calls"]),
                capture_output=True, text=True, env=environment)
            (d / "ghidra.log").write_text(f"exit {r.returncode}\n" + r.stdout + r.stderr)
        if not (d / "enigma.log").exists():
            r = subprocess.run(base.capped([Path(record["bin"]) / "enigma-decompile-one", d / "one.elf", f["addr"], d / "members"]),
                               capture_output=True, text=True, errors="replace", env=engine)
            if r.returncode == 0:
                (d / "enigma.c").write_text(r.stdout)
                found = re.findall(rf"^\[calls\] function {f['addr']}\n(?:\[calls\] .*\n)*?\[calls\] end\n", r.stderr, re.M)
                if found:  # the switch analysis decompiles as well; the last list belongs to the text
                    (d / "enigma.calls").write_text(found[-1])
            (d / "enigma.log").write_text(f"exit {r.returncode}\n" + r.stderr)
        return tuple(s + (" ok" if (d / f"{s}.c").exists() and (d / f"{s}.calls").exists() else " INCOMPLETE") for s in SIDES)
    with ThreadPoolExecutor(a.jobs) as pool:
        print(dict(collections.Counter(pool.map(one, checked_sample(a, record)))))
    hashes = {f"{f['id']}/{n}": file_sha(p) for f in sample_of(a) for s in SIDES for n in (f"{s}.c", f"{s}.calls")
              if (p := a.run / "work" / f["id"] / n).exists()}
    (a.run / "texts.json").write_text(json.dumps(hashes, indent=1))
    ledger_add(record, "texts", hash=sha(canonical(hashes)))


def checked_texts(a):
    path = a.run / "texts.json"
    if not path.exists():
        raise Refused("the texts are not made yet")
    hashes = json.loads(path.read_text())
    for name, digest in hashes.items():
        if file_sha(a.run / "work" / name) != digest:
            raise Refused(f"{name} has changed")
    return hashes


# ---------------------------------------------------------------- oracle

def read_calls(path):
    """{address: [arguments of each call there]}; an argument is None or (value, bytes)."""
    calls = collections.defaultdict(list)
    for line in path.read_text().splitlines()[1:-1] if path.exists() else ():
        _, address, *values = line.split()
        calls[int(address, 16)].append([None if v == "?" else tuple(int(x, 16) if i == 0 else int(x) for i, x in enumerate(v.split(":")))
                                        for v in values])
    return calls


def judge_site(site, calls):
    """What one side says about a call of the listing: missing, below, above, constant (wrong values)."""
    here = calls.get(site.address)
    if not here:
        # Not a lost call: the jump goes on to the .cold part, and this side shows the calls there.
        followed = site.beyond is not None and any(at in site.beyond for at in calls)
        return {"missing": not followed, "followed": followed}
    counts = [len(c) for c in here]
    wrong = []
    if not site.floats:
        for k, (value, size) in site.constant.items():
            for c in here:
                if k < len(c) and c[k] is not None:
                    width = min(size, c[k][1])
                    if (c[k][0] ^ value) & (1 << 8 * width) - 1:
                        wrong.append((k, value, c[k][0]))
    return {"missing": False, "count": min(counts), "below": min(counts) < site.proven, "above": max(counts) > site.possible, "constant": wrong}


def text_agrees(text, calls):
    """Whether the calls printed in a text have the argument counts of the list; names are not used."""
    printed = collections.Counter()
    for (name, n), k in sem.calls(sem.canonical(text, sem.Names())[2]).items():
        if name not in ("LOCK", "UNLOCK"):  # the lock prefix, printed like a call
            printed[n] += k
    return printed == collections.Counter(len(c) for group in calls.values() for c in group)


def oracle_one(d, f, names):
    sites = args_.sites_of(d, int(f["addr"], 16), f["size"], names)
    calls = {s: read_calls(d / f"{s}.calls") for s in SIDES}
    text = {s: (d / f"{s}.c").read_text() if (d / f"{s}.c").exists() else "" for s in SIDES}
    out = {"id": f["id"], "sites": len(sites), "no text": [s for s in SIDES if not text[s].strip()], "findings": []}
    total = collections.Counter()
    for site in sites:
        g, e = (judge_site(site, calls[s]) for s in SIDES)
        where = f"{site.address:x}"
        for s, r in (("ghidra", g), ("enigma", e)):
            for k in ("missing", "followed", "below", "above"):
                total[f"{s} {k}"] += bool(r.get(k))
            total[f"{s} constant"] += bool(r.get("constant"))
        if e["missing"] and not g["missing"]:
            out["findings"].append(["missing", where])
        if e.get("below") and g.get("count", UNSEEN) > e["count"]:
            out["findings"].append(["below proven and Ghidra", where])
        if e.get("constant") and not g.get("constant"):
            out["findings"].append(["constant", where, e["constant"]])
    out["any"] = any(total.values())
    out["total"] = dict(total)
    out["list differs"] = [s for s in SIDES if text[s] and not text_agrees(text[s], calls[s])]
    out["blocks"] = [text[s].count("Removing unreachable block") for s in SIDES]
    if text["ghidra"] and text["enigma"]:
        r = sem.judge(text["ghidra"], text["enigma"], names)
        out |= {"class": r["class"], "similarity": round(r["similarity"], 4), "structure": [k for k in r["differ"] if k in sem.STRUCTURE]}
    return out


def oracle_rows(a, record):
    sample, _ = checked_sample(a, record), checked_texts(a)
    names = sem.Names()
    return [oracle_one(a.run / "work" / f["id"], f, names) for f in sample]


def oracle_criteria(rows, rules):
    total = collections.Counter()
    for r in rows:
        total.update(r["total"])
    sites = sum(r["sites"] for r in rows)
    finding = collections.Counter(f[0] for r in rows for f in r["findings"])
    lost = sum("enigma" in r["no text"] and "ghidra" not in r["no text"] for r in rows)
    blocks = sum(r["blocks"][1] > r["blocks"][0] for r in rows)
    share = total["enigma below"] / max(1, sites)
    return [
        ("text wherever Ghidra has one", lost <= rules["output_missing_where_ghidra_has_one"], f"{lost} functions without"),
        ("no call missing that Ghidra has", finding["missing"] <= rules["calls_missing_that_ghidra_has"], f"{finding['missing']} of {sites}"),
        ("no call below the proven arguments and below Ghidra", finding["below proven and Ghidra"] <=
         rules["calls_below_proven_and_below_ghidra"], f"{finding['below proven and Ghidra']}"),
        (f"at most {rules['share_of_calls_below_proven']:.0%} of the calls below the proven arguments, and not more than Ghidra",
         share <= rules["share_of_calls_below_proven"] and total["enigma below"] <= total["ghidra below"],
         f"Enigma {total['enigma below']} = {share:.1%}, Ghidra {total['ghidra below']}"),
        ("not more calls with impossible arguments than Ghidra", total["enigma above"] <= total["ghidra above"],
         f"Enigma {total['enigma above']}, Ghidra {total['ghidra above']}"),
        ("no wrong constant where Ghidra is right", finding["constant"] <= rules["calls_with_wrong_constant_where_ghidra_is_right"],
         f"{finding['constant']}; in all Enigma {total['enigma constant']}, Ghidra {total['ghidra constant']}"),
        ("no function with more removed blocks than Ghidra", blocks <= rules["functions_with_more_removed_blocks"], f"{blocks}"),
    ]


def show(rows):
    for name, ok, detail in rows:
        print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")


def oracle(a, record):
    rows = oracle_rows(a, record)
    (a.run / "oracle.json").write_text(json.dumps(rows, indent=1))
    show(oracle_criteria(rows, record["criteria"]["oracle"]))
    print("list of calls and text disagree:", {s: sum(s in r["list differs"] for r in rows) for s in SIDES})
    for r in rows:
        for f in r["findings"]:
            print("   ", r["id"], *f)


# ---------------------------------------------------------------- packets, locks

REVIEW_GUIDE = """# Review {packet}

{n} functions of a compiled x86-64 C++ program. In items/ID/ there are listing.txt, the disassembly with the names of what it refers to, and
A.txt and B.txt, two decompilations by different programs in random order. The listing is exact and the only truth here.

For each function, read the listing and both texts completely. List every statement of a text that the listing contradicts: a call that is
missing, invented or in the wrong place; a missing, additional or wrong argument; a wrong condition, loop bound, constant, string, memory
offset or width; code that is left out; a wrong returned value or number of parameters.

No errors: names, types that have the right size, casts, the form of loops, gotos against nested blocks, `(void)` in a call without arguments
that needs none, code moved without another effect. That the texts differ is not an error in itself; one, both or none may be wrong.

Write answers.json in this directory, one list with one object per function:

    {{"id": "...", "A_wrong": [{{"at": "<hex address of the instruction>", "what": "..."}}], "B_wrong": [...], "read": "one sentence on what the function does"}}

Review every function, do not sample, and read nothing outside of this directory. Do not guess which program made which text.
"""

JUDGE_GUIDE = """# Judging {packet}

{n} functions of a compiled x86-64 C++ program. In items/ID/ there are listing.txt, which holds what is known of the signature and the
disassembly, and A.txt and B.txt, two drafts of the function in C++ in random order. The listing is exact and the only truth here.

Compare each draft with the listing: every call and its order, the arguments of each call, branch conditions and signedness, loop bounds,
constants and strings, memory offsets and widths, what is written, what is returned. Style, names, comments, missing includes and invented
type names do not count.

Write answers.json in this directory, one list with one object per function:

    {{"id": "...", "better": "A" | "B" | "same", "A_faithful": true | false, "B_faithful": true | false, "A_errors": ["..."], "B_errors": ["..."]}}

- faithful: no error that changes behaviour. If a draft is not faithful, list at least one error with the address of the instruction it contradicts.
- better: the draft with fewer or less serious errors of behaviour; "same" if there is no difference.

Judge every function on its own, do not sample, and read nothing outside of this directory. Submit once: the answers are locked afterwards.
"""


def data_sections(path):
    with open(path, "rb") as file:
        return [s.name for s in ELFFile(file).iter_sections() if s["sh_flags"] & 2 and not s["sh_flags"] & 4 and s["sh_size"]]


def listing_of(run_, f):
    """What reviewers see: code with the address of every instruction, symbols and data."""
    d = run_ / "work" / f["id"]
    with open(d / "one.elf", "rb") as file:  # the function and its .cold part; the other code is stubs of one byte
        parts = [s.name for s in ELFFile(file).iter_sections() if s["sh_flags"] & 4 and s["sh_size"] > 1]
    data = data_sections(d / "one.elf")
    return run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel", *(f"--section={p}" for p in parts), d / "one.elf"]) + \
        "\n\nSymbols:\n" + run(["readelf", "-sW", d / "one.elf"]) + "\n\nData:\n" + \
        (run(["objdump", "-s", *(f"--section={n}" for n in data), d / "one.elf"]) if data else "none\n")


class Prompts:
    def __init__(self, record):
        self.functions, self.onefunc, self.recon = strata_modules(record)
        self.images = {}

    def __call__(self, f, text):
        name = f["id"].split("-")[0]
        if name not in self.images:
            rows = self.functions.load(name)
            image = self.onefunc.Image(name)
            self.onefunc.attach(image, rows)
            self.images[name] = image, {r["addr"]: r for r in rows}
        image, rows = self.images[name]
        prompt = self.recon.build_prompt(image, rows[f["addr"]], text if text is not None else "@@DECOMPILER@@").replace("vcs1.vendor", "vcs1")
        if text is not None:
            return prompt
        head = prompt.split("Ghidra's decompilation of the same function.")[0]
        listing = "Listing (Intel syntax)." + prompt.split("Listing (Intel syntax).", 1)[1].split("\nTask:\n")[0]
        if "@@DECOMPILER@@" in head + listing:
            raise Refused("the prompt has another form than this script knows")
        return head + listing


def write_packet(a, record, name, guide, items):
    """items: [(id, listing, {side: text}, note)]. Shuffles order and sides; the key stays outside of the packet."""
    where, keys = a.run / "packets" / name, a.run / "keys"
    if where.exists():
        raise Refused(f"packet {name} exists")
    keys.mkdir(mode=0o700, parents=True, exist_ok=True)
    rng = random.Random(secrets.token_hex(32))
    items = list(items)
    rng.shuffle(items)
    key = {}
    for n, (id_, listing, text, note) in enumerate(items, 1):
        sides = list(text)
        rng.shuffle(sides)
        d = where / "items" / f"{n:03}"
        d.mkdir(parents=True)
        (d / "listing.txt").write_text(listing)
        for letter, side in zip("AB", sides):
            if re.search(r"enigma", text[side], re.I):
                raise Refused(f"{id_}: the text of {side} names its origin")
            (d / f"{letter}.txt").write_text(text[side])
        key[f"{n:03}"] = {"id": id_, "A": sides[0], "B": sides[1], "note": note}
    (where / "README.md").write_text(guide.format(packet=name, n=len(items)))
    content = json.dumps({"packet": tree_sha(where), "key": key}, indent=1)
    (keys / f"{name}.json").write_text(content)
    (keys / f"{name}.json").chmod(0o600)
    ledger_add(record, "packet", name=name, key=sha(content))
    print(name, len(items), "items")


def check_review(entry, item):
    if not isinstance(entry.get("read"), str) or len(entry["read"].split()) < 3:
        return "`read` is missing"
    code = {int(x, 16) for x in re.findall(r"^\s*([0-9a-f]+):", (item / "listing.txt").read_text(), re.M)}
    for k in ("A_wrong", "B_wrong"):
        if not isinstance(entry.get(k), list):
            return f"{k} is no list"
        for e in entry[k]:
            try:
                if int(e["at"], 16) not in code or not e["what"].strip():
                    return f"{k}: {e['at']} is no instruction of the listing, or `what` is empty"
            except (KeyError, TypeError, ValueError, AttributeError):
                return f"{k}: an entry needs `at` and `what`"


def check_judge(entry, _):
    if entry.get("better") not in ("A", "B", "same"):
        return "`better` is not A, B or same"
    for s in "AB":
        if not isinstance(entry.get(f"{s}_faithful"), bool) or not isinstance(entry.get(f"{s}_errors"), list):
            return f"{s}_faithful or {s}_errors is missing"
        if entry[f"{s}_faithful"] == bool(entry[f"{s}_errors"]) and not entry[f"{s}_faithful"]:
            return f"{s} is not faithful, but no error is listed"


def submit(a, record):
    where, key = a.run / "packets" / a.packet, json.loads((a.run / "keys" / f"{a.packet}.json").read_text())
    lock = a.run / "locks" / f"{a.packet}.json"
    if lock.exists():
        raise Refused(f"{a.packet} was submitted before; its answers are locked")
    if tree_sha(where, skip=("answers.json",)) != key["packet"]:
        raise Refused("the packet is not as it was given out")
    content = (where / "answers.json").read_bytes()
    try:
        entries = json.loads(content)
        ids = [e["id"] for e in entries]
    except (ValueError, TypeError, KeyError) as e:
        raise Refused(f"answers.json: {e!r}") from e
    if sorted(ids) != sorted(key["key"]):
        raise Refused(f"answers.json: missing {sorted(set(key['key']) - set(ids))}, unknown or twice {len(ids) - len(set(ids) & set(key['key']))}")
    check = check_review if a.packet.startswith("review") else check_judge
    for e in entries:
        problem = check(e, where / "items" / e["id"])
        if problem:
            raise Refused(f"{e['id']}: {problem}")
    lock.parent.mkdir(exist_ok=True)
    lock.write_text(json.dumps({"sha256": sha(content), "answers": entries}, indent=1))
    ledger_add(record, "submit", packet=a.packet, answers=sha(content), locked=file_sha(lock))
    print(a.packet, "locked", sha(content))


def locked(a, record, prefix):
    """{packet: [(key entry, answer)]}; refuses if a packet is not submitted or a lock was edited."""
    out = {}
    lines = ledger_lines()[0]
    for path in sorted((a.run / "keys").glob(f"{prefix}*.json")):
        lock = a.run / "locks" / path.name
        if not lock.exists():
            raise Refused(f"{path.stem} has no answers yet")
        if not record.get("pilot") and not (
                any(l["event"] == "submit" and l["stamp"] == record["stamp"] and l["locked"] == file_sha(lock) for l in lines) and
                any(l["event"] == "packet" and l["stamp"] == record["stamp"] and l["key"] == file_sha(path) for l in lines)):
            raise Refused(f"{path.stem}: the locked answers or the key are not those of the ledger")
        key = json.loads(path.read_text())["key"]
        out[path.stem] = [(key[e["id"]], e) for e in json.loads(lock.read_text())["answers"]]
    if not out:
        raise Refused(f"no packets {prefix}*")
    return out


# ---------------------------------------------------------------- review

def needs_review(r, rules):
    return bool(r["any"] or r["findings"] or r["list differs"] or r["no text"] or r.get("structure") or
                r.get("similarity", 0) < rules["similarity_below"] or r["blocks"][0] != r["blocks"][1])


def review(a, record):
    rules = record["criteria"]["review"]
    rows = {r["id"]: r for r in oracle_rows(a, record)}
    sample = {f["id"]: f for f in sample_of(a)}
    chosen = [i for i in sample if needs_review(rows[i], rules)]
    rest = [i for i in sample if i not in set(chosen)]
    random.Random(record["stamp"] + "controls").shuffle(rest)
    controls = rest[:rules["controls"]]
    if len(controls) < rules["controls"]:
        print(f"only {len(controls)} functions are left as controls")
    ledger_add(record, "review", functions=chosen, controls=controls)
    text = lambda i: {s: p.read_text() if (p := a.run / "work" / i / f"{s}.c").exists() else "(no text)\n" for s in SIDES}
    ids = chosen + controls
    random.Random(record["stamp"] + "parts").shuffle(ids)
    parts = max(1, math.ceil(len(ids) / 25))
    for reviewer in range(1, rules["reviewers"] + 1):
        for part in range(parts):
            write_packet(a, record, f"review{reviewer}-{part + 1}", REVIEW_GUIDE,
                         [(i, listing_of(a.run, sample[i]), text(i), "control" if i in controls else "") for i in ids[part::parts]])


def review_criteria(packets, functions, rules):
    wrong, count, controls = collections.defaultdict(set), collections.Counter(), set()
    for entries in packets.values():
        for key, answer in entries:
            count[key["id"]] += 1
            controls |= {key["id"]} if key["note"] == "control" else set()
            for letter in "AB":
                if answer[f"{letter}_wrong"]:
                    wrong[key["id"]].add(key[letter])
    only = {s: {i for i, w in wrong.items() if w == {s}} for s in SIDES}
    share = len(only["enigma"]) / functions
    missed = only["enigma"] & controls
    return [
        (f"every function reviewed by {rules['reviewers']}", set(count.values()) == {rules["reviewers"]}, f"{len(count)} functions"),
        (f"wrong only in Enigma in at most {rules['share_wrong_only_in_enigma']:.0%} of the functions, and not more than only in Ghidra",
         share <= rules["share_wrong_only_in_enigma"] and len(only["enigma"]) <= len(only["ghidra"]),
         f"only Enigma {len(only['enigma'])} = {share:.1%}, only Ghidra {len(only['ghidra'])}, both {sum(len(w) == 2 for w in wrong.values())}"),
        ("none of these among the controls", len(missed) <= rules["wrong_only_in_enigma_among_controls"], f"{len(missed)} of {len(controls)}"),
    ], sorted(only["enigma"])


# ---------------------------------------------------------------- drafts

def plant(code):
    """The draft with == and != exchanged in one condition, or None."""
    m = next((m for m in re.finditer(r"\bif\s*\([^;{}]*?(==|!=)", code)), None)
    return None if not m else code[:m.start(1)] + {"==": "!=", "!=": "=="}[m[1]] + code[m.end(1):]


def draft_plan(a, record):
    """(functions that get two drafts, further ones for planted errors, best first), fixed by stamp and draw."""
    rules, pairs, spare = record["criteria"]["drafts"], [], {}
    low, high = rules["size"]
    sample = checked_sample(a, record)
    random.Random(record["stamp"] + "drafts").shuffle(sample)
    for image in dict.fromkeys(f["id"].split("-")[0] for f in sorted(sample, key=lambda f: f["id"])):
        pool = [f for f in sample if f["id"].startswith(image + "-") and f["state"] == "own" and low <= f["size"] <= high
                and all((a.run / "work" / f["id"] / f"{s}.c").exists() for s in SIDES)]
        pairs += pool[:rules["pairs_per_image"]]
        spare[image] = pool[rules["pairs_per_image"]:]
    return pairs, spare


def ask(a, record, prompts, f, side):
    out = a.run / "drafts" / f"{f['id']}.{side}.json"
    prompt = prompts(f, (a.run / "work" / f["id"] / f"{side}.c").read_text())
    if not out.exists():
        for attempt in range(20):
            try:
                r = prompts.recon.call_model_meta("omen", prompts.recon.REMOTE_DEFAULT, MODEL, prompt, 8192, 0.0)
                break
            except (OSError, SystemExit) as e:
                print("retry", f["id"], side, str(e)[:100], flush=True)
                time.sleep(20)
        else:
            raise Refused(f"the model gives no answer for {f['id']} {side}")
        out.write_text(json.dumps({**r, "prompt": sha(prompt)}))
        print(f["id"], side, r["finish_reason"], flush=True)
    r = json.loads(out.read_text())
    if r["prompt"] != sha(prompt):
        raise Refused(f"{out.name} answers another prompt")
    code, remarks = prompts.recon.split_answer(r["content"])
    text = code or r["content"] or "(no answer)"
    return text + ("" if code else f"\n// The answer has no complete code block; it ended with: {r['finish_reason']}\n"), bool(code)


def drafts(a, record):
    checked_texts(a)
    if not record.get("pilot") and model_identity() != record["model"]:
        raise Refused("the model has changed since the freeze")
    (a.run / "drafts").mkdir(exist_ok=True)
    prompts, (pairs, spare) = Prompts(record), draft_plan(a, record)
    lock = threading.Lock()

    def guarded(f, text):  # building a prompt is not thread-safe, asking the model is
        with lock:
            return prompts(f, text)
    guarded.recon = prompts.recon
    with ThreadPoolExecutor(a.jobs) as pool:
        list(pool.map(lambda job: ask(a, record, guarded, *job), [(f, s) for f in pairs for s in SIDES]))
    planted, want = [], record["criteria"]["drafts"]["planted_per_image"]
    for image, pool_ in spare.items():
        found = 0
        for n, f in enumerate(pool_):
            if found == want:
                break
            side = SIDES[n % 2]
            text, whole = ask(a, record, guarded, f, side)
            if whole and plant(text):
                planted.append([f["id"], side])
                found += 1
        if found < want:
            print(f"{image}: only {found} drafts for planted errors")
    done = {"pairs": [f["id"] for f in pairs], "planted": planted,
            "drafts": {p.name: file_sha(p) for p in sorted((a.run / "drafts").iterdir())}}
    (a.run / "drafts.json").write_text(json.dumps(done, indent=1))
    ledger_add(record, "drafts", hash=sha(canonical(done)))
    print(len(pairs), "pairs,", len(planted), "planted")


def packets(a, record):
    done = json.loads((a.run / "drafts.json").read_text())
    for name, digest in done["drafts"].items():
        if file_sha(a.run / "drafts" / name) != digest:
            raise Refused(f"draft {name} has changed")
    rules, prompts = record["criteria"]["drafts"], Prompts(record)
    sample = {f["id"]: f for f in sample_of(a)}
    items = [(i, prompts(sample[i], None), {s: ask(a, record, prompts, sample[i], s)[0] for s in SIDES}, "") for i in done["pairs"]]
    for i, side in done["planted"]:
        text = ask(a, record, prompts, sample[i], side)[0]
        items.append((i, prompts(sample[i], None), {"original": text, "planted": plant(text)}, "planted"))
    for judge in range(1, rules["judges"] + 1):
        random.Random(f"{record['stamp']}judge{judge}").shuffle(items)
        for part in range(rules["parts"]):
            write_packet(a, record, f"judge{judge}-{part + 1}", JUDGE_GUIDE, items[part::rules["parts"]])


def fleiss(table):
    """Fleiss' kappa; table is one Counter of answers per item, each with the same number of judges."""
    n, items = sum(table[0].values()), len(table)
    share = collections.Counter()
    for t in table:
        share.update(t)
    chance = sum((v / n / items) ** 2 for v in share.values())
    seen = sum((sum(v * v for v in t.values()) - n) / (n * (n - 1)) for t in table) / items
    return 1.0 if chance == 1 else (seen - chance) / (1 - chance)


def lower_limit(b, c, n, z):
    """One-sided lower limit of (b - c) / n for paired answers, after Agresti and Min: half a pair is added to each cell."""
    b, c, n = b + .5, c + .5, n + 2
    return (b - c) / n - z * math.sqrt(b + c - (b - c) ** 2 / n) / n


def draft_criteria(packs, rules, pairs):
    votes, better, planted = collections.defaultdict(lambda: collections.defaultdict(list)), collections.defaultdict(list), collections.Counter()
    for name, entries in packs.items():
        judge = name.split("-")[0]
        for key, answer in entries:
            side = {"A": key["A"], "B": key["B"], "same": "same"}
            if key["note"] == "planted":
                planted[judge] += side[answer["better"]] == "original"
                continue
            better[key["id"]].append(side[answer["better"]])
            for letter in "AB":
                votes[key["id"]][key[letter]].append(answer[f"{letter}_faithful"])
    n = len(votes)
    complete = n == pairs and all(len(v[s]) == rules["judges"] for v in votes.values() for s in SIDES)
    faithful = {i: {s: sum(v[s]) * 2 > len(v[s]) for s in SIDES} for i, v in votes.items()}
    b = sum(v["enigma"] and not v["ghidra"] for v in faithful.values())
    c = sum(v["ghidra"] and not v["enigma"] for v in faithful.values())
    limit = lower_limit(b, c, n, rules["z"]) if n else -1
    kappa = fleiss([collections.Counter(v[s]) for v in votes.values() for s in SIDES]) if complete else -1
    judges = {f"judge{j}" for j in range(1, rules["judges"] + 1)}
    majority = collections.Counter(next((x for x, k in collections.Counter(v).items() if k * 2 > len(v)), "no majority") for v in better.values())
    return [
        (f"{pairs} pairs, each judged by {rules['judges']}", complete and pairs > 0, f"{n} pairs"),
        (f"each judge finds {rules['planted_found_by_each_judge']} planted errors",
         all(planted[j] >= rules["planted_found_by_each_judge"] for j in judges), ", ".join(f"{j} {planted[j]}" for j in sorted(judges))),
        (f"agreement on `faithful`: kappa at least {rules['kappa']}", kappa >= rules["kappa"], f"{kappa:.2f}"),
        (f"Enigma's drafts not less often faithful by {rules['margin']:.0%} or more", limit > -rules["margin"],
         f"only Enigma's {b}, only Ghidra's {c}, both {sum(all(v.values()) for v in faithful.values())} of {n}; lower limit {limit:+.1%}"),
    ], dict(majority)


# ---------------------------------------------------------------- verdict

def verdict(a, record):
    rules = record["criteria"]
    sample = checked_sample(a, record)
    first = oracle_criteria(oracle_rows(a, record), rules["oracle"])
    second, wrong = review_criteria(locked(a, record, "review"), len(sample), rules["review"])
    pairs = rules["drafts"]["pairs_per_image"] * 3
    third, majority = draft_criteria(locked(a, record, "judge"), rules["drafts"], pairs)
    wanted = 3 * (rules["draw"]["per_image"] + rules["draw"]["switches_per_image"])
    rows = [("the whole draw", len(sample) == wanted, f"{len(sample)} of {wanted} functions")] + first + second + third
    show(rows)
    print("wrong only in Enigma:", *wrong)
    print("better draft by majority, for information:", majority)
    go = all(ok for _, ok, _ in rows)
    if record.get("pilot"):
        print("PILOT: used functions, no verdict")
        return False
    ledger_add(record, "verdict", go=go, criteria=[[n, bool(ok), d] for n, ok, d in rows])
    print("stamp", record["stamp"], "\ndraw", json.loads((a.run / "draw.json").read_text())["hash"])
    print("GO" if go else "NO-GO")
    return go


# ---------------------------------------------------------------- self test

def selftest():
    import tempfile
    global LEDGER
    site = types.SimpleNamespace(address=16, proven=3, possible=4, floats=False, beyond=None, constant={2: (0xffffffff, 4)})
    ok = [None, (1, 8), (0xffffffffffffffff, 8)]
    assert judge_site(site, {16: [ok]}) == {"missing": False, "count": 3, "below": False, "above": False, "constant": []}
    assert judge_site(site, {}) == {"missing": True, "followed": False}
    beyond = types.SimpleNamespace(**{**vars(site), "beyond": range(32, 48)})
    assert judge_site(beyond, {40: [ok]}) == {"missing": False, "followed": True} and judge_site(beyond, {50: [ok]})["missing"]
    assert judge_site(site, {16: [ok, ok[:2]]})["below"] and judge_site(site, {16: [ok + [None, None]]})["above"]
    assert judge_site(site, {16: [[None, None, (0, 8)]]})["constant"] == [(2, 0xffffffff, 0)]
    calls = {1: [[None]], 2: [[None, None]]}
    assert text_agrees("void f(void)\n{\n  g(x);\n  h(x,1);\n  return;\n}\n", calls)
    assert not text_agrees("void f(void)\n{\n  g();\n  h(x,1);\n  return;\n}\n", calls)

    assert plant("x = a == b; if (y && a == b) { }") == "x = a == b; if (y && a != b) { }" and plant("x = a == b;") is None
    c = collections.Counter
    assert fleiss([c({True: 3}), c({False: 3})]) == 1 and abs(fleiss([c({1: 2, 0: 1}), c({1: 1, 0: 2})]) + 1 / 3) < 1e-9
    assert lower_limit(12, 13, 102, 1.645) < -.05 and lower_limit(19, 19, 156, 1.645) > -.10 > lower_limit(10, 28, 156, 1.645)

    rules = json.loads((HERE / "gate2/criteria.json").read_text())
    clean = {"id": "x", "sites": 100, "no text": [], "findings": [], "total": {}, "blocks": [0, 0], "any": False, "list differs": []}
    good = lambda *rows: [k for k, (_, ok, _) in enumerate(oracle_criteria(rows, rules["oracle"])) if not ok]
    assert good(clean) == []
    assert good({**clean, "no text": ["enigma"]}) == [0] and good({**clean, "no text": ["enigma", "ghidra"]}) == []
    assert good({**clean, "findings": [["missing", "1"]]}) == [1]
    assert good({**clean, "findings": [["below proven and Ghidra", "1"]]}) == [2]
    assert good({**clean, "total": {"enigma below": 6, "ghidra below": 9}}) == [3] == good({**clean, "total": {"enigma below": 2, "ghidra below": 1}})
    assert good({**clean, "total": {"enigma above": 1}}) == [4] and good({**clean, "findings": [["constant", "1", []]]}) == [5]
    assert good({**clean, "blocks": [0, 1]}) == [6]
    quiet = {**clean, "similarity": .9, "structure": []}
    assert not needs_review(quiet, rules["review"]) and needs_review({**quiet, "structure": ["gotos"]}, rules["review"])

    def reviewed(wrong, note=""):
        entry = ({"id": "f", "A": "enigma", "B": "ghidra", "note": note}, {"A_wrong": wrong[0], "B_wrong": wrong[1]})
        quiet_ = (entry[0], {"A_wrong": [], "B_wrong": []})
        return [ok for _, ok, _ in review_criteria({"review1-1": [entry], "review2-1": [quiet_]}, 10, rules["review"])[0]]
    assert reviewed([[], []]) == [True] * 3 and reviewed([[1], []]) == [True, False, True]
    assert reviewed([[1], []], "control") == [True, False, False] and reviewed([[], [1]]) == [True] * 3

    def judged(enigma, ghidra, dissent=0, found=9, judges=3):
        packs = {}
        for j in range(1, judges + 1):
            entries = [({"id": f"p{i}", "A": "enigma", "B": "ghidra", "note": ""},
                        {"better": "same", "A_faithful": enigma(i) ^ (j == 1 and i < dissent), "B_faithful": ghidra(i)}) for i in range(156)]
            entries += [({"id": f"c{i}", "A": "original", "B": "planted", "note": "planted"},
                         {"better": "A" if i < found else "same", "A_faithful": True, "B_faithful": False}) for i in range(9)]
            packs[f"judge{j}-1"] = entries
        return [ok for _, ok, _ in draft_criteria(packs, rules["drafts"], 156)[0]]
    even = lambda i: i % 2 == 0
    assert judged(even, even) == [True] * 4
    assert judged(lambda i: i % 2 == 0 and i > 40, even) == [True, True, True, False]
    assert judged(even, even, found=6) == [True, False, True, True] and judged(even, even, judges=2)[0] is False
    assert judged(lambda i: True, lambda i: True, dissent=60)[2] is False

    scratch = Path.home() / "scratch"
    with tempfile.TemporaryDirectory(dir=scratch if scratch.is_dir() else None) as t:
        t = Path(t)
        LEDGER = t / "ledger"
        record = {"stamp": "s"}
        a = types.SimpleNamespace(run=t / "run", packet="judge1-1")
        write_packet(a, record, "judge1-1", JUDGE_GUIDE, [("f", "10: ret\n", {"ghidra": "x", "enigma": "y"}, "")])
        answers = a.run / "packets/judge1-1/answers.json"

        def refused(content):
            answers.write_text(content)
            try:
                submit(a, record)
            except Refused as e:
                return str(e)
        full = {"id": "001", "better": "A", "A_faithful": True, "B_faithful": False, "A_errors": [], "B_errors": ["10"]}
        assert refused("[{]") and "missing" in refused("[]") and "no error" in refused(json.dumps([{**full, "B_errors": []}]))
        assert refused(json.dumps([full])) is None and "locked" in refused(json.dumps([full]))
        assert len(locked(a, record, "judge")["judge1-1"]) == 1
        lock = a.run / "locks/judge1-1.json"
        lock.write_text(lock.read_text().replace('"A"', '"B"'))
        try:
            locked(a, record, "judge")
            raise AssertionError("an edited lock was accepted")
        except Refused:
            pass
        # an edited entry breaks the chain for the next one
        ledger_file = LEDGER.read_text().splitlines()
        LEDGER.write_text("\n".join([ledger_file[0].replace("packet", "Packet", 1), *ledger_file[1:]]) + "\n")
        try:
            ledger_lines()
            raise AssertionError("an edited ledger was accepted")
        except Refused:
            pass
        assert "no instruction" in check_review({"read": "it returns at once", "A_wrong": [{"at": "20", "what": "x"}], "B_wrong": []},
                                               a.run / "packets/judge1-1/items/001")
    print("selftest: ok")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    steps = {"draw": draw, "texts": texts, "oracle": oracle, "review": review, "drafts": drafts, "packets": packets, "submit": submit,
             "verdict": verdict}
    ap.add_argument("command", choices=("freeze", "pilot", "selftest", *steps))
    ap.add_argument("run", type=Path, nargs="?")
    ap.add_argument("packet", nargs="?")
    ap.add_argument("--build", type=Path, help="build directory of the engine")
    ap.add_argument("--openvcs", type=Path, help="openvcs worktree with the input to test")
    ap.add_argument("--package", type=Path, help="openvcs directory with vendor programs and shells, if it is another one")
    ap.add_argument("--landed", help="branch of openvcs that must contain the input's last commit")
    ap.add_argument("--from", dest="source", type=Path, help="for pilot: a WORK of parity_onefunc.py")
    ap.add_argument("--count", type=int, help="for pilot: only the first functions")
    ap.add_argument("--jobs", type=int, default=2)
    a = ap.parse_args()
    if a.command == "selftest":
        return selftest()
    need = {"freeze": ("run", "build", "openvcs", "landed"), "pilot": ("run", "build", "openvcs", "source"), "submit": ("run", "packet")}
    for name in need.get(a.command, ("run",)):
        if getattr(a, name) is None:
            ap.error(f"{a.command} needs {name}")
    for name in ("run", "build", "openvcs", "package", "source"):
        if getattr(a, name):
            setattr(a, name, getattr(a, name).resolve())
    try:
        if a.command in ("freeze", "pilot"):
            globals()[a.command](a)
        else:
            result = steps[a.command](a, load_run(a))
            sys.exit(0 if result or a.command != "verdict" else 1)
    except (Refused, FileNotFoundError) as e:  # a step before this one was left out
        sys.exit(f"parity_gate2: refused: {e}")


if __name__ == "__main__":
    main()
