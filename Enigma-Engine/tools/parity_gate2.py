#!/usr/bin/env python3
"""Gate v2: may Enigma replace Ghidra in the drafts? The reasons for each step are in gate2/DESIGN.md.

    parity_gate2.py freeze  RUN --build DIR --openvcs DIR --landed REF [--package DIR]
    parity_gate2.py draw    RUN
    parity_gate2.py texts   RUN [--jobs N]
    parity_gate2.py oracle  RUN
    parity_gate2.py review  RUN
    parity_gate2.py drafts  RUN [--jobs N]
    parity_gate2.py packets RUN
    parity_gate2.py submit  RUN PACKET --by WHO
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
LEDGER = Path.home() / "scratch/enigma-integration/gate2-ledger.jsonl"
JOURNAL = "parity-gate2"  # each line of the ledger is also in the system's journal, which its writer cannot change
MODELS = "http://127.0.0.1:11498"
GHIDRA = Path("/opt/ghidra")
SIDES = ("ghidra", "enigma")
QUIET = ("exact", "harmless")  # classes of parity_semantics.py that need no review
# Printed like a call, but no call: operations that Ghidra's printer writes as functions.
OPERATION = re.compile(r"LOCK|UNLOCK|builtin_\w+|S?CARRY\d+|SBORROW\d+|NAN|ABS|SQRT|ROUND|CEIL|FLOOR|POPCOUNT|LZCOUNT")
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


def model_post(path, body=None):
    request = urllib.request.Request(MODELS + path, data=json.dumps(body).encode() if body else None,
                                     headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=900) as r:
        return json.load(r)


def model_identity(alias):
    """The digest behind the alias, and the name under which the model answers."""
    known = {m["name"]: m["digest"] for m in model_post("/api/tags")["models"]}
    if alias not in known:
        raise Refused(f"{MODELS} has no model {alias}, only {', '.join(known)}")
    answer = model_post("/v1/chat/completions", {"model": alias, "messages": [{"role": "user", "content": "Say ok."}],
                                                 "max_tokens": 200, "temperature": 0.0, "stream": False})
    return {"alias": alias, "digest": known[alias], "answers as": answer["model"]}


def production_model():
    endpoints = json.loads((Path.home() / "scratch/openvcs/strata/endpoints.json").read_text())
    return sorted({e["model"] for e in endpoints})


def strata_modules(record):
    """(functions, onefunc, recon) of the frozen openvcs, reading programs and shells of the package and the frozen index."""
    os.environ["STRATA_WORK"] = record["work"]
    where = str(Path(record["package"]) / "tools/strata")
    if where not in sys.path:
        sys.path.insert(0, where)
    functions, onefunc = base.strata(types.SimpleNamespace(strata=Path(where), root=Path(record["package"])))
    if str(functions.WORK) != record["work"]:
        raise Refused("functions.py was loaded with another STRATA_WORK")
    import recon
    return functions, onefunc, recon


def shells(root):
    """The committed state of the shells and everything else below src/, which prompts and links read."""
    changed = git(root, "status", "--porcelain", "--", "src")
    if changed:
        raise Refused(f"{root}/src has changes that are not committed: {changed[:200]}")
    return git(root, "rev-parse", "HEAD:src")


def measure(record):
    """Everything the result depends on, as it is now."""
    functions, _, _ = strata_modules(record)
    import capstone
    import elftools
    package = Path(record["package"])
    return {
        "scorer": {f: file_sha(HERE / f) for f in SCORER},
        "engine binaries": {p.name: file_sha(p) for p in sorted(Path(record["bin"]).iterdir())},
        "strata": {str(p.relative_to(package)): file_sha(p) for p in sorted((package / "tools/strata").rglob("*"))
                   if p.is_file() and "__pycache__" not in p.parts},
        "index": {str(p.relative_to(record["work"])): file_sha(p) for p in sorted(Path(record["work"]).rglob("*.tsv"))},
        "shells": {"tree of src": shells(record["source package"])},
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
            raise Refused(f"changed since the freeze: {part}: {', '.join(names[:9])}")
    if not record.get("pilot") and not any(l["event"] == "freeze" and l["stamp"] == record["stamp"] for l in ledger_lines()[0]):
        raise Refused("this freeze is not in the ledger")
    return record


def journal_hashes():
    """What the journal has of this ledger, oldest first."""
    r = subprocess.run(["journalctl", "-t", JOURNAL, "-o", "cat", "--no-pager"], capture_output=True, text=True)
    return re.findall(r"^gate2 ([0-9a-f]{64})$", r.stdout, re.M)


def ledger_lines():
    """The entries, checked against each other and against the journal: an edited, removed or lost line is refused."""
    lines, texts, before = [], LEDGER.read_text().splitlines() if LEDGER.exists() else [], ""
    for text in texts:
        line = json.loads(text)
        if line["previous"] != sha(before):
            raise Refused(f"{LEDGER} was edited before entry {len(lines) + 1}")
        lines.append(line)
        before = text
    noted = journal_hashes()
    if noted != [sha(t) for t in texts][-len(noted):] if noted else texts:
        raise Refused(f"{LEDGER} has {len(texts)} entries that do not end with the {len(noted)} in the journal (journalctl -t {JOURNAL})")
    return lines, sha(before)


def ledger_add(record, event, **data):
    if record.get("pilot"):
        return
    _, previous = ledger_lines()
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    text = canonical({"previous": previous, "event": event, "stamp": record["stamp"], "candidate": record["candidate"],
                      "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **data})
    with open(LEDGER, "a") as f:
        f.write(text + "\n")
    run(["logger", "-t", JOURNAL, f"gate2 {sha(text)}"])
    for _ in range(50):
        if sha(text) in journal_hashes():
            print(f"ledger: {event} {sha(text)}   <- send this hash to somebody else")
            return
        time.sleep(.1)
    raise Refused(f"the journal did not take the entry {event}")


def once(record, event, field="stamp"):
    """Refuses a step that was done before: a second try would be a choice between two results."""
    if not record.get("pilot") and any(l["event"] == event and l[field] == record[field] for l in ledger_lines()[0]):
        raise Refused(f"`{event}` was done before for this {field}")


def assemble(a):
    """Builds engine and drafter from the sources at hand into RUN; returns the paths for the record."""
    cache = (a.build / "CMakeCache.txt").read_text()
    if f"CMAKE_HOME_DIRECTORY:INTERNAL={HERE.parent}\n" not in cache:
        raise Refused(f"{a.build} builds other sources than {HERE.parent}")
    run(base.capped(["ninja", "-j", "4", "-C", a.build]))
    install, target, package, work = (a.run / n for n in ("install", "bin", "package", "strata-work"))
    run(["cmake", "--install", a.build, "--component", "api", "--prefix", install])
    target.mkdir()
    shutil.copy(a.build / "driver/enigma-decompile-one", target)
    shutil.copy((a.build / "api/libenigma_decompiler.so.0").resolve(), target / "libenigma_decompiler.so.0")
    # A package with tools/strata of the input to test, and programs and shells of the real one. The shells were made
    # from the vendor's vcs1; bin/vcs1 of the package may be patched.
    source = a.package or a.openvcs
    (package / "bin").mkdir(parents=True)
    (package / "tools").mkdir()
    listed = git(a.openvcs / "tools/strata", "ls-files").splitlines()
    for name in listed:
        to = package / "tools/strata" / name
        to.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(a.openvcs / "tools/strata" / name, to)
    for name in ("src", "lib"):
        (package / name).symlink_to(source / name)
    for name, to in (("vcs1", "vcs1.vendor"), ("vcs1.vendor", "vcs1.vendor"), ("vcs1fe", "vcs1fe")):
        (package / "bin" / name).symlink_to(source / "bin" / to)
    run(base.capped(["make", "-C", package / "tools/strata/cpp", "enigma", f"FROM={install}", f"BUILD={a.run / 'drafter-build'}"]))
    run(base.capped(["make", "-j", "4", "-C", package / "tools/strata/cpp", f"BUILD={a.run / 'drafter-build'}"]))
    # The index is made anew while production runs; the gate keeps the one it was frozen with.
    live = Path.home() / "scratch/openvcs/strata"
    (work / "library").mkdir(parents=True)
    for p in [*live.glob("index-*.tsv"), *live.glob("library/*.tsv")]:
        shutil.copy(p, work / p.relative_to(live))
    return {"bin": str(target), "package": str(package), "source package": str(source), "work": str(work)}


def stamp(a, record):
    record["measured"] = m = measure(record)
    # What is on trial. A new RUN, another comment in the design or another date does not make a new candidate.
    record["candidate"] = sha(canonical([m["engine binaries"], {k: v for k, v in m["strata"].items() if not k.endswith("strata-drafter")}]))
    record["stamp"] = sha(canonical(record))
    (a.run / "stamp.json").write_text(json.dumps(record, indent=1))
    print("stamp", record["stamp"], "\ncandidate", record["candidate"])


def freeze(a):
    strata = a.openvcs / "tools/strata"
    for name, where in (("engine", Path(git(HERE, "rev-parse", "--show-toplevel"))), ("tools/strata", strata)):
        changed = git(where, "status", "--porcelain", "--", ".")
        if changed:
            raise Refused(f"{name} has changes that are not committed: {changed[:300]}")
    commit = git(strata, "log", "-1", "--format=%H", "--", ".")
    if subprocess.run(["git", "-C", strata, "merge-base", "--is-ancestor", commit, a.landed]).returncode:
        raise Refused(f"tools/strata is at {commit[:12]}, which has not landed on {a.landed}")
    rules = json.loads((HERE / "gate2/criteria.json").read_text())
    if production_model() != [rules["model"]]:
        raise Refused(f"production asks {production_model()}, criteria.json says {rules['model']}")
    ledger_lines()
    a.run.mkdir(parents=True)
    try:
        record = {"engine commit": git(HERE, "rev-parse", "HEAD"), "input commit": commit, "landed on": a.landed, **assemble(a),
                  "package commit": git(a.package or a.openvcs, "rev-parse", "HEAD"),
                  "model": model_identity(rules["model"]), "criteria": rules}
        stamp(a, record)
        once(record, "draw", "candidate")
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
    prompts = {f["id"]: file_sha(a.run / "prompts/plain" / f"{f['id']}.txt") for f in sample}
    if prompts != drawn["prompts"]:
        raise Refused("the listings of the drawn functions have changed")
    if not record.get("pilot") and not any(l["event"] == "draw" and l["stamp"] == record["stamp"] and l["hash"] == drawn["hash"] and
                                           l["prompts"] == sha(canonical(prompts)) for l in ledger_lines()[0]):
        raise Refused("this draw is not in the ledger")
    return sample


def drafter(record, listing, out, *options):
    """Prompts as production makes them: strata-drafter's own link_one, decompiler call and prompt."""
    out.mkdir(parents=True, exist_ok=True)
    wanted = out / "list"
    wanted.write_text("".join(f"{f['id'].replace('-', ' ')}\n" for f in listing))
    r = subprocess.run(base.capped([Path(record["package"]) / "tools/strata/strata-drafter", "--prompts", wanted, out, *options]),
                       capture_output=True, text=True, errors="replace", env={**os.environ, "STRATA_WORK": record["work"]})
    (out / "log").write_text(f"exit {r.returncode}\n" + r.stdout + r.stderr)
    missing = [f["id"] for f in listing if not (out / f"{f['id']}.txt").exists()]
    if r.returncode or missing:
        raise Refused(f"strata-drafter {' '.join(options)}: exit status {r.returncode}, no prompt for {missing[:5]}; see {out / 'log'}")


def eligible(f, rules):
    low, high = rules["size"]
    return f["state"] == "own" and low <= f["size"] <= high


def draw(a, record):
    once(record, "draw", "candidate")
    if (a.run / "work").exists():
        raise Refused("a run is drawn once")
    rules, drafts_ = record["criteria"]["draw"], record["criteria"]["drafts"]
    seed = record["candidate"]
    earlier = [l for l in ledger_lines()[0] if l["event"] == "draw"]
    seen = [{"id": i} for i in (HERE / "gate2/seen.txt").read_text().split()] + [{"id": i} for l in earlier for i in l["ids"]]
    known = a.run / "excluded"
    known.mkdir()
    (known / "sample.json").write_text(json.dumps(seen))
    parts = []
    for name, count, switches in (("any", rules["per_image"], False), ("switch", rules["switches_per_image"], True)):
        where = a.run / f"draw-{name}"
        where.mkdir()
        base.sample(types.SimpleNamespace(
            work=where, strata=Path(record["package"]) / "tools/strata", root=Path(record["package"]), per_image=count,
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
    fit = collections.Counter(f["id"].split("-")[0] for f in sample if eligible(f, drafts_))
    finish_draw(a, record, sample, seed)
    print("fit for drafts:", dict(fit), "needed", drafts_["pairs_per_image"] + drafts_["planted_per_image"])


def finish_draw(a, record, sample, seed):
    """Prompts without a decompiler's text, for reviewers' and judges' listings; hashes of all that was drawn."""
    drafter(record, sample, a.run / "prompts/plain", "--no-ghidra")
    prompts = {f["id"]: file_sha(a.run / "prompts/plain" / f"{f['id']}.txt") for f in sample}
    digest = draw_hash(a.run, sample)
    content = {"hash": digest, "seed": seed, "functions": len(sample), "prompts": prompts}
    (a.run / "draw.json").write_text(json.dumps(content, indent=1))
    ledger_add(record, "draw", hash=digest, prompts=sha(canonical(prompts)), ids=[f["id"] for f in sample])
    print("draw", digest, len(sample), "functions")


def pilot(a):
    a.run.mkdir(parents=True)
    rules = json.loads((HERE / "gate2/criteria.json").read_text())
    rules["drafts"]["pairs_per_image"] = a.pairs or rules["drafts"]["pairs_per_image"]
    record = {"pilot": True, **assemble(a), "model": model_identity(rules["model"]), "criteria": rules}
    stamp(a, record)
    strata_modules(record)
    work, wanted = a.run / "work", a.run / "wanted"
    work.mkdir()
    wanted.mkdir()
    (wanted / "sample.json").write_text(json.dumps([f for w in a.source for f in json.loads((w / "sample.json").read_text())[:a.count]]))
    base.relink(types.SimpleNamespace(work=work, strata=Path(record["package"]) / "tools/strata", root=Path(record["package"]),
                                      source=wanted))
    sample = json.loads((work / "sample.json").read_text())
    finish_draw(a, record, sample, "pilot")


def texts(a, record):
    once(record, "texts")
    scratch = a.run / "tmp"
    scratch.mkdir(exist_ok=True)
    strata = Path(record["package"]) / "tools/strata"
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


def checked_texts(a, record):
    path = a.run / "texts.json"
    if not path.exists():
        raise Refused("the texts are not made yet")
    hashes = json.loads(path.read_text())
    for name, digest in hashes.items():
        if file_sha(a.run / "work" / name) != digest:
            raise Refused(f"{name} has changed")
    if not record.get("pilot") and not any(l["event"] == "texts" and l["stamp"] == record["stamp"] and l["hash"] == sha(canonical(hashes))
                                           for l in ledger_lines()[0]):
        raise Refused("these texts are not those of the ledger")
    return hashes


# ---------------------------------------------------------------- oracle

def read_calls(path):
    """({address: [(target, arguments) of each call there]}, names of operations). An argument is None or (value, bytes)."""
    calls, operations = collections.defaultdict(list), set()
    for line in path.read_text().splitlines()[1:-1] if path.exists() else ():
        _, address, target, *values = line.split()
        if address == "op":
            operations.add(target)
            continue
        value = lambda v: None if v == "?" else (int(v.split(":")[0], 16), int(v.split(":")[1]))
        calls[int(address, 16)].append((None if target == "-" else int(target, 16), [value(v) for v in values]))
    return calls, operations


def judge_site(site, calls):
    """What one side says about a call of the listing: missing, count, below, above, target, constant (what is wrong)."""
    here = calls.get(site.address)
    if not here:
        return {"missing": True}
    counts = [len(c) for _, c in here]
    wrong = []
    if not site.floats:
        for k, allowed in site.constant.items():
            for _, c in here:
                if k < len(c) and c[k] is not None and not any(
                        (c[k][0] ^ value) & (1 << 8 * min(size, c[k][1])) - 1 == 0 for value, size in allowed):
                    wrong.append((k, c[k][0]))
    return {"missing": False, "count": min(counts), "below": min(counts) < site.proven, "above": max(counts) > site.possible,
            "target": site.target is not None and any(t != site.target for t, _ in here), "constant": wrong}


def text_agrees(text, calls, operations):
    """Whether the calls printed in a text have the argument counts of the list; names only tell operations from calls."""
    printed = collections.Counter()
    for (name, n), k in sem.calls(sem.canonical(text, sem.Names())[2]).items():
        if name not in operations and not OPERATION.fullmatch(name):
            printed[n] += k
    return +printed == collections.Counter(len(c) for group in calls.values() for _, c in group)


WRONG = ("missing", "below", "above", "target", "constant")


def oracle_one(d, f, names):
    sites = args_.sites_of(d, int(f["addr"], 16), f["size"])
    lists = {s: read_calls(d / f"{s}.calls") for s in SIDES}
    text = {s: (d / f"{s}.c").read_text() if (d / f"{s}.c").exists() else "" for s in SIDES}
    out = {"id": f["id"], "sites": len(sites), "findings": [], "class": "none", "blocks": [t.count("Removing unreachable block") for t in text.values()],
           "incomplete": [s for s in SIDES if not text[s].strip() or not (d / f"{s}.calls").exists()]}
    total = collections.Counter()
    for site in sites:
        g, e = (judge_site(site, lists[s][0]) for s in SIDES)
        where = f"{site.address:x}"
        for s, r in (("ghidra", g), ("enigma", e)):
            total[f"{s} present"] += not r["missing"]
            for k in WRONG:
                total[f"{s} {k}"] += bool(r.get(k))
        if not g["missing"] and not e["missing"]:
            total["both present"] += 1
            for s, r in (("ghidra", g), ("enigma", e)):
                total[f"{s} below, both present"] += r["below"]
        if e["missing"] and not g["missing"]:
            out["findings"].append(["missing", where])
        if e.get("below") and g.get("count", UNSEEN) > e["count"]:
            out["findings"].append(["below proven and Ghidra", where])
        for k in ("target", "constant"):
            if e.get(k) and not g.get(k):
                out["findings"].append([k, where])
    out["wrong in Enigma"] = any(total[f"enigma {k}"] for k in WRONG)
    out["total"] = dict(total)
    out["list differs"] = [s for s in SIDES if s not in out["incomplete"] and not text_agrees(text[s], *lists[s])]
    if not out["incomplete"]:
        r = sem.judge(text["ghidra"], text["enigma"], names)
        out |= {"class": r["class"], "similarity": round(r["similarity"], 4)}
    return out


def oracle_rows(a, record):
    sample, _ = checked_sample(a, record), checked_texts(a, record)
    names = sem.Names()
    return [oracle_one(a.run / "work" / f["id"], f, names) for f in sample]


def oracle_criteria(rows, rules):
    total = collections.Counter()
    for r in rows:
        total.update(r["total"])
    finding = collections.Counter(f[0] for r in rows for f in r["findings"])
    incomplete = [f"{r['id']} {'+'.join(r['incomplete'])}" for r in rows if r["incomplete"]]
    differs = [f"{r['id']} {'+'.join(r['list differs'])}" for r in rows if r["list differs"]]
    blocks = sum(r["blocks"][1] > r["blocks"][0] for r in rows)
    share = total["enigma below"] / max(1, total["enigma present"])
    both = [total[f"{s} below, both present"] for s in SIDES]
    return [
        ("text and list of calls from both decompilers", len(incomplete) <= rules["missing_text_or_call_list"], " ".join(incomplete[:5]) or "all"),
        ("each text agrees with its list of calls", len(differs) <= rules["text_list_disagreement"], " ".join(differs[:5]) or "all"),
        ("no call missing that Ghidra has", finding["missing"] <= rules["calls_missing_that_ghidra_has"],
         f"{finding['missing']}; of {sum(r['sites'] for r in rows)} in the listing Enigma has {total['enigma present']}, Ghidra {total['ghidra present']}"),
        ("no wrong callee where Ghidra is right", finding["target"] <= rules["calls_with_wrong_target_where_ghidra_is_right"], f"{finding['target']}"),
        ("no call below the proven arguments and below Ghidra", finding["below proven and Ghidra"] <=
         rules["calls_below_proven_and_below_ghidra"], f"{finding['below proven and Ghidra']}"),
        (f"at most {rules['share_of_calls_below_proven']:.0%} of Enigma's calls below the proven arguments, and not more than Ghidra",
         total["enigma present"] > 0 and share <= rules["share_of_calls_below_proven"] and both[1] <= both[0],
         f"{total['enigma below']} of {total['enigma present']} = {share:.1%}; where both have the call Enigma {both[1]}, Ghidra {both[0]}"),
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
    print("to review:", sum(map(needs_review, rows)), "of", len(rows), dict(collections.Counter(r["class"] for r in rows)))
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
All packets `{slot}-*` are read by one and the same reviewer. Some texts hold an error that was put in to test the reviewers.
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
All packets `{slot}-*` are judged by one and the same judge. Some drafts hold an error that was put in to test the judges.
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


def plain_prompt(run_, f):
    """The part of production's prompt that shows no decompiler: what is known, and the listing."""
    text = (run_ / "prompts/plain" / f"{f['id']}.txt").read_text()
    if "\nTask:\n" not in text:
        raise Refused("the prompt has another form than this script knows")
    return text.rsplit("\nTask:\n", 1)[0] + "\n"


def parts_of(items, size):
    """Packets of about equal length, none longer than size."""
    n = max(1, math.ceil(len(items) / size))
    return [items[k::n] for k in range(n)]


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
    (where / "README.md").write_text(guide.format(packet=name, n=len(items), slot=name.split("-")[0]))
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


def readers(a):
    """{slot: names of those who submitted its packets}; a slot is reviewer or judge number n."""
    out = collections.defaultdict(set)
    for p in (a.run / "locks").glob("*.json"):
        out[p.stem.split("-")[0]].add(json.loads(p.read_text())["by"])
    return out


def submit(a, record):
    where, key = a.run / "packets" / a.packet, json.loads((a.run / "keys" / f"{a.packet}.json").read_text())
    lock = a.run / "locks" / f"{a.packet}.json"
    if lock.exists():
        raise Refused(f"{a.packet} was submitted before; its answers are locked")
    slot = a.packet.split("-")[0]
    for other, names in readers(a).items():
        if other == slot and names != {a.by}:
            raise Refused(f"{slot} is {', '.join(names)}: one person or agent reads all packets of a slot")
        if other != slot and a.by in names:
            raise Refused(f"{a.by} is {other} already")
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
    lock.write_text(json.dumps({"by": a.by, "sha256": sha(content), "answers": entries}, indent=1))
    ledger_add(record, "submit", packet=a.packet, by=a.by, answers=sha(content), locked=file_sha(lock))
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

def needs_review(r):
    """Every difference that is more than spelling, and everything the oracle has against Enigma's text. Two texts with the
    same bytes need none: neither can be wrong alone."""
    return r["class"] != "exact" and bool(r["class"] not in QUIET or r["wrong in Enigma"] or r["findings"] or r["list differs"] or r["incomplete"]
                or r["blocks"][0] != r["blocks"][1])


def plant_condition(text):
    m = next(re.finditer(r"\b(?:if|while)\s*\([^;{}]*?(==|!=)", text), None)
    return m and text[:m.start(1)] + {"==": "!=", "!=": "=="}[m[1]] + text[m.end(1):]


def plant_constant(text):
    m = next(re.finditer(r"(?<=[+,(=] )(?:0x[0-9a-f]+|[1-9]\d*)\b|(?<=[,(])(?:0x[0-9a-f]+|[1-9]\d*)\b", text[text.find("{"):]), None)
    if not m:
        return None
    at, value = m.start() + text.find("{"), int(m[0], 0) + 8
    return text[:at] + (hex(value) if m[0].startswith("0x") else str(value)) + text[at + len(m[0]):]


def plant_argument(text):
    start = text.find("{")
    m = next(re.finditer(r",\s*[^(){};,\"]+(?=\);)", text[start:]), None)
    return m and text[:start + m.start()] + text[start + m.end():]


PLANTS = (plant_condition, plant_constant, plant_argument)


def plant(text, n):
    """The text with one error; the kind goes round with n, and the next kind serves if one finds no place."""
    for k in range(len(PLANTS)):
        changed = PLANTS[(n + k) % len(PLANTS)](text)
        if changed and changed != text:
            return changed
    return None


def by_image(ids):
    out = collections.defaultdict(list)
    for i in ids:
        out[i.split("-")[0]].append(i)
    return out


def planted_items(pool, want, text):
    """[(id, text, text with an error)], `want` for each image, taken from the pool in order."""
    out = []
    for image, ids in sorted(by_image(pool).items()):
        found = []
        for i in ids:
            if len(found) == want:
                break
            original = text(i, len(found))
            changed = original and plant(original, len(found))
            if changed:
                found.append((i, original, changed))
        if len(found) < want:
            raise Refused(f"{image}: only {len(found)} of {want} texts for planted errors")
        out += found
    return out


def review(a, record):
    once(record, "review")
    rules = record["criteria"]["review"]
    rows = {r["id"]: r for r in oracle_rows(a, record)}
    sample = {f["id"]: f for f in sample_of(a)}
    chosen = [i for i in sample if needs_review(rows[i])]
    rest = [i for i in sample if i not in set(chosen) and rows[i]["class"] != "exact"]
    random.Random(record["stamp"] + "controls").shuffle(rest)
    source = lambda i, side: p.read_text() if (p := a.run / "work" / i / f"{side}.c").exists() else ""
    planted = planted_items(rest[::-1], rules["planted_per_image"], lambda i, n: source(i, SIDES[n % 2]))
    controls = [i for i in rest if i not in {p[0] for p in planted}][:rules["controls"]]
    ledger_add(record, "review", functions=chosen, controls=controls)
    items = [(i, listing_of(a.run, sample[i]), {s: source(i, s) or "(no text)\n" for s in SIDES}, "control" if i in controls else "")
             for i in chosen + controls]
    items += [(i, listing_of(a.run, sample[i]), {"original": x, "planted": y}, "planted") for i, x, y in planted]
    random.Random(record["stamp"] + "parts").shuffle(items)
    for reviewer in range(1, rules["reviewers"] + 1):
        for part, group in enumerate(parts_of(items, record["criteria"]["packet_size"]), 1):
            write_packet(a, record, f"review{reviewer}-{part}", REVIEW_GUIDE, group)
    print(len(chosen), "functions,", len(controls), "controls,", len(planted), "planted")


def review_criteria(packets, wanted, rules):
    """`wanted`: the functions that had to be reviewed. An error found by one reviewer counts."""
    wrong, count, controls, found = collections.defaultdict(set), collections.Counter(), set(), collections.Counter()
    for name, entries in packets.items():
        for key, answer in entries:
            at = {key[x]: {e["at"] for e in answer[f"{x}_wrong"]} for x in "AB"}
            if key["note"] == "planted":
                found[name.split("-")[0]] += bool(at["planted"] - at["original"])
                continue
            count[key["id"]] += 1
            controls |= {key["id"]} if key["note"] == "control" else set()
            wrong[key["id"]] |= {side for side, errors in at.items() if errors}
    only = {s: {i for i, w in wrong.items() if w == {s}} for s in SIDES}
    share = len(only["enigma"]) / max(1, len(count))
    missed = only["enigma"] & controls
    slots = [f"review{n}" for n in range(1, rules["reviewers"] + 1)]
    return [
        (f"all that differs reviewed by {rules['reviewers']}, and {rules['controls']} controls",
         wanted <= set(count) and set(count.values()) == {rules["reviewers"]} and len(controls) >= rules["controls"],
         f"{len(count)} functions, {len(controls)} of them controls"),
        (f"each reviewer finds {rules['planted_found_by_each']} planted errors", all(found[x] >= rules["planted_found_by_each"] for x in slots),
         ", ".join(f"{x} {found[x]}" for x in slots)),
        (f"wrong only in Enigma in at most {rules['share_wrong_only_in_enigma']:.0%} of the reviewed functions, and not more than only in Ghidra",
         share <= rules["share_wrong_only_in_enigma"] and len(only["enigma"]) <= len(only["ghidra"]),
         f"only Enigma {len(only['enigma'])} = {share:.1%}, only Ghidra {len(only['ghidra'])}, both {sum(len(w) == 2 for w in wrong.values())}"),
        ("none of these among the controls", len(missed) <= rules["wrong_only_in_enigma_among_controls"], f"{len(missed)} of {len(controls)}"),
    ], sorted(only["enigma"])


# ---------------------------------------------------------------- drafts

def draft_plan(a, record):
    """(functions that get two drafts, further ones for planted errors), fixed by stamp and draw."""
    rules, pairs, spare = record["criteria"]["drafts"], [], []
    sample = [f for f in checked_sample(a, record) if eligible(f, rules)]
    random.Random(record["stamp"] + "drafts").shuffle(sample)
    for ids in by_image(f["id"] for f in sample).values():
        pairs += ids[:rules["pairs_per_image"]]
        spare += ids[rules["pairs_per_image"]:]
    order = {f["id"]: f for f in sample}
    return [order[i] for i in pairs], [order[i] for i in spare]


def squeeze(text):
    return re.sub(r"\s+", " ", text)


def production_prompts(a, record, listed, side):
    """strata-drafter's prompts with the C of one decompiler; each must hold the text the oracle and the reviewers saw."""
    _, _, recon = strata_modules(record)
    out = a.run / "prompts" / side
    todo = [f for f in listed if not (out / f"{f['id']}.txt").exists()]
    if todo:
        drafter(record, todo, out, "--backend", side)
    for f in listed:
        prompt, plain = (p.read_text() for p in (out / f"{f['id']}.txt", a.run / "prompts/plain" / f"{f['id']}.txt"))
        shown = recon.clean_ghidra((a.run / "work" / f["id"] / f"{side}.c").read_text())[:30000]
        if squeeze(shown) not in squeeze(prompt):
            raise Refused(f"{f['id']}: production's prompt has another text of {side} than the gate")
        head, tail = plain.split("Listing (Intel syntax).", 1)
        if not prompt.startswith(head) or not prompt.endswith("Listing (Intel syntax)." + tail):
            raise Refused(f"{f['id']}: the prompt with {side}'s text differs from the plain one in more than this text")


def ask(a, record, f, side):
    """The draft for one prompt, asked once with production's settings; refuses an answer of another model or to another prompt."""
    out, model = a.run / "drafts" / f"{f['id']}.{side}.json", record["model"]
    prompt = (a.run / "prompts" / side / f"{f['id']}.txt").read_text()
    if not out.exists():
        for attempt in range(80):
            try:
                answer = model_post("/v1/chat/completions", {
                    "model": model["alias"], "messages": [{"role": "user", "content": prompt}],
                    "max_tokens": record["criteria"]["drafts"]["max_tokens"], "temperature": 0.0, "stream": False})
                break
            except OSError as e:
                print("retry", f["id"], side, str(e)[:100], flush=True)
                time.sleep(5)
        else:
            raise Refused(f"the model gives no answer for {f['id']} {side}")
        choice = answer["choices"][0]
        out.write_text(json.dumps({"model": answer["model"], "content": choice["message"].get("content") or "",
                                   "finish_reason": choice["finish_reason"], "usage": answer.get("usage"), "prompt": sha(prompt)}))
        print(f["id"], side, choice["finish_reason"], flush=True)
    r = json.loads(out.read_text())
    if r["model"] != model["answers as"]:
        raise Refused(f"{out.name} was written by {r['model']}, not by {model['answers as']}")
    if r["prompt"] != sha(prompt):
        raise Refused(f"{out.name} answers another prompt")
    code, _ = strata_modules(record)[2].split_answer(r["content"])
    text = code or r["content"] or "(no answer)"
    return text + ("" if code else f"\n// The answer has no complete code block; it ended with: {r['finish_reason']}\n"), bool(code)


def drafts(a, record):
    once(record, "drafts")
    checked_texts(a, record)
    if model_identity(record["model"]["alias"]) != record["model"]:
        raise Refused("the model has changed since the freeze")
    (a.run / "drafts").mkdir(exist_ok=True)
    rules, (pairs, spare) = record["criteria"]["drafts"], draft_plan(a, record)
    order = {f["id"]: f for f in spare}
    for side in SIDES:
        production_prompts(a, record, pairs + spare, side)
    strata_modules(record)  # before the threads
    with ThreadPoolExecutor(a.jobs) as pool:
        list(pool.map(lambda job: ask(a, record, *job), [(f, s) for f in pairs for s in SIDES]))

    def whole(i, n):
        text, complete = ask(a, record, order[i], SIDES[n % 2])
        return text if complete else None
    planted = planted_items(list(order), rules["planted_per_image"], whole)
    if model_identity(record["model"]["alias"]) != record["model"]:
        raise Refused("the model has changed while it was writing the drafts")
    done = {"pairs": [f["id"] for f in pairs], "planted": planted,
            "drafts": {p.name: file_sha(p) for p in sorted((a.run / "drafts").iterdir())}}
    (a.run / "drafts.json").write_text(json.dumps(done, indent=1))
    ledger_add(record, "drafts", hash=sha(canonical(done)))
    print(len(pairs), "pairs,", len(planted), "planted")


def packets(a, record):
    once(record, "packets")
    done = json.loads((a.run / "drafts.json").read_text())
    if not record.get("pilot") and not any(l["event"] == "drafts" and l["stamp"] == record["stamp"] and l["hash"] == sha(canonical(done))
                                           for l in ledger_lines()[0]):
        raise Refused("these drafts are not those of the ledger")
    for name, digest in done["drafts"].items():
        if file_sha(a.run / "drafts" / name) != digest:
            raise Refused(f"draft {name} has changed")
    rules = record["criteria"]["drafts"]
    sample = {f["id"]: f for f in checked_sample(a, record)}
    items = [(i, plain_prompt(a.run, sample[i]), {s: ask(a, record, sample[i], s)[0] for s in SIDES}, "") for i in done["pairs"]]
    items += [(i, plain_prompt(a.run, sample[i]), {"original": x, "planted": y}, "planted") for i, x, y in done["planted"]]
    ledger_add(record, "packets")
    for judge in range(1, rules["judges"] + 1):
        random.Random(f"{record['stamp']}judge{judge}").shuffle(items)
        for part, group in enumerate(parts_of(items, record["criteria"]["packet_size"]), 1):
            write_packet(a, record, f"judge{judge}-{part}", JUDGE_GUIDE, group)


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
            faithful = {key[x]: answer[f"{x}_faithful"] for x in "AB"}
            if key["note"] == "planted":
                planted[judge] += side[answer["better"]] == "original" and not faithful["planted"]
                continue
            better[key["id"]].append(side[answer["better"]])
            for s, f in faithful.items():
                votes[key["id"]][s].append(f)
    n = len(votes)
    judges = [f"judge{j}" for j in range(1, rules["judges"] + 1)]
    complete = n == pairs > 0 and all(len(v[s]) == len(judges) for v in votes.values() for s in SIDES)
    faithful = {i: {s: sum(v[s]) * 2 > len(v[s]) for s in SIDES} for i, v in votes.items()}
    b = sum(v["enigma"] and not v["ghidra"] for v in faithful.values())
    c = sum(v["ghidra"] and not v["enigma"] for v in faithful.values())
    limit = lower_limit(b, c, n, rules["z"]) if n else -1
    kappa = {s: fleiss([collections.Counter(v[s]) for v in votes.values()]) if complete else -1 for s in SIDES}
    pooled = fleiss([collections.Counter(v[s]) for v in votes.values() for s in SIDES]) if complete else -1
    share = {s: sum(v[s] for v in faithful.values()) / max(1, n) for s in SIDES}
    least = rules["least_share_faithful_and_unfaithful"]
    majority = collections.Counter(next((x for x, k in collections.Counter(v).items() if k * 2 > len(v)), "no majority") for v in better.values())
    return [
        (f"{pairs} pairs, each judged by {len(judges)}", complete, f"{n} pairs"),
        (f"each judge calls {rules['planted_found_by_each']} drafts with a planted error unfaithful and the original better",
         all(planted[j] >= rules["planted_found_by_each"] for j in judges), ", ".join(f"{j} {planted[j]}" for j in judges)),
        (f"the judges tell drafts apart: at least {least:.0%} faithful and {least:.0%} not, on each side",
         all(least <= share[s] <= 1 - least for s in SIDES), ", ".join(f"{s} {share[s]:.0%} faithful" for s in SIDES)),
        (f"agreement on `faithful`: kappa at least {rules['kappa']}, and {rules['kappa_per_side']} on each side",
         pooled >= rules["kappa"] and min(kappa.values()) >= rules["kappa_per_side"],
         f"{pooled:.2f}; " + ", ".join(f"{s} {k:.2f}" for s, k in kappa.items())),
        (f"Enigma's drafts not less often faithful by {rules['margin']:.0%} or more", limit > -rules["margin"],
         f"only Enigma's {b}, only Ghidra's {c}, both {sum(all(v.values()) for v in faithful.values())} of {n}; lower limit {limit:+.1%}"),
    ], dict(majority)


# ---------------------------------------------------------------- verdict

def slots_apart(run_, rules):
    """Whether every reviewer and judge is one reader, and none has two parts."""
    slots = [f"review{n}" for n in range(1, rules["review"]["reviewers"] + 1)] + [f"judge{n}" for n in range(1, rules["drafts"]["judges"] + 1)]
    names = readers(types.SimpleNamespace(run=run_))
    return all(len(names[s]) == 1 for s in slots) and len(set().union(*names.values())) == len(slots), \
        ", ".join(f"{s} {'+'.join(sorted(names[s])) or 'nobody'}" for s in slots)


def verdict(a, record):
    once(record, "verdict")
    rules = record["criteria"]
    sample = checked_sample(a, record)
    rows_ = oracle_rows(a, record)
    first = oracle_criteria(rows_, rules["oracle"])
    second, wrong = review_criteria(locked(a, record, "review"), {r["id"] for r in rows_ if needs_review(r)}, rules["review"])
    images = 3
    third, majority = draft_criteria(locked(a, record, "judge"), rules["drafts"], rules["drafts"]["pairs_per_image"] * images)
    wanted = images * (rules["draw"]["per_image"] + rules["draw"]["switches_per_image"])
    rows = [("the whole draw", len(sample) == wanted, f"{len(sample)} of {wanted} functions"),
            ("one reader for each reviewer and judge", *slots_apart(a.run, rules))] + first + second + third
    show(rows)
    print("wrong only in Enigma:", *wrong)
    print("better draft by majority, for information:", majority)
    go = all(ok for _, ok, _ in rows)
    if record.get("pilot"):
        print("PILOT: used functions, no verdict")
        return False
    earlier = [l for l in ledger_lines()[0] if l["event"] == "verdict"]
    print("earlier verdicts, each of another candidate:", [("GO" if l["go"] else "NO-GO", l["stamp"][:12]) for l in earlier])
    ledger_add(record, "verdict", go=go, criteria=[[n, bool(ok), d] for n, ok, d in rows])
    print("stamp", record["stamp"], "\ndraw", json.loads((a.run / "draw.json").read_text())["hash"])
    print("GO" if go else "NO-GO")
    return go


# ---------------------------------------------------------------- self test

def refusal(action):
    try:
        action()
    except Refused as e:
        return str(e)
    return None


def selftest():
    import tempfile
    global LEDGER, JOURNAL
    failed = lambda rows: [k for k, (_, ok, _) in enumerate(rows) if not ok]
    c = collections.Counter
    rules = json.loads((HERE / "gate2/criteria.json").read_text())

    # one call against the listing
    site = types.SimpleNamespace(address=16, target=99, proven=3, possible=4, floats=False, constant={2: {(0xffffffff, 4), (5, 4)}})
    good = [None, (1, 8), (0xffffffffffffffff, 8)]
    judged_site = lambda *calls: judge_site(site, {16: list(calls)})
    assert judged_site((99, good)) == {"missing": False, "count": 3, "below": False, "above": False, "target": False, "constant": []}
    assert judge_site(site, {}) == {"missing": True}
    assert judged_site((99, good), (99, good[:2]))["below"] and judged_site((99, good + [None, None]))["above"]
    assert judged_site((98, good))["target"] and judged_site((None, good))["target"]
    assert not judged_site((99, [None, None, (5, 8)]))["constant"] and judged_site((99, [None, None, (6, 8)]))["constant"] == [(2, 6)]
    calls = {1: [(9, [None])], 2: [(None, [None, None])]}
    text = "void f(void)\n{\n  g(x);\n  h(x,1);\n  swi(3);\n  return;\n}\n"
    assert text_agrees(text, calls, {"swi"}) and not text_agrees(text, calls, set()) and not text_agrees(text.replace("g(x)", "g()"), calls, {"swi"})
    assert text_agrees(text.replace("swi(3)", "builtin_strncpy(a,b,3)"), calls, set())

    # the oracle's criteria: each alone must fail
    clean = {"id": "x", "sites": 100, "class": "exact", "incomplete": [], "findings": [], "wrong in Enigma": False, "blocks": [0, 0],
             "list differs": [], "total": {"enigma present": 100, "ghidra present": 100}}
    oracle_ = lambda **change: failed(oracle_criteria([{**clean, **change}], rules["oracle"]))
    total = lambda **k: {**clean["total"], **{x.replace("_", " ").replace("  ", ", "): n for x, n in k.items()}}
    assert oracle_() == []
    assert oracle_(incomplete=["ghidra"]) == [0] and oracle_(**{"list differs": ["enigma"]}) == [1]
    assert [oracle_(findings=[[k, "1"]]) for k in ("missing", "target", "below proven and Ghidra", "constant")] == [[2], [3], [4], [7]]
    assert oracle_(total=total(enigma_below=7)) == [] and oracle_(total=total(enigma_below=8)) == [5]
    assert oracle_(total={**total(enigma_below=5), "enigma present": 50}) == [5]  # calls that are not there do not dilute the share
    assert oracle_(total=total(enigma_below__both_present=1)) == [5] and oracle_(total=total(enigma_above=1)) == [6]
    assert oracle_(blocks=[0, 1]) == [8]

    # what gets reviewed: every single change of an operator, constant, cast, offset or argument in a text
    base_text = "void f(long *a1)\n\n{\n  if (a1[2] == 5) {\n    g(*(int *)((long)a1 + 0x10),3);\n  }\n  return;\n}\n"
    names = sem.Names()
    review_of = lambda t: needs_review({**clean, "class": sem.judge(base_text, t, names)["class"]})
    assert not review_of(base_text) and not review_of(base_text.replace("g(*", "g (*"))
    for old, new in (("==", "!="), ("==", "<"), ("5", "6"), ("(int *)", "(long *)"), ("0x10", "0x18"), ("a1[2]", "a1[3]"), (",3)", ")"), ("+", "-")):
        assert review_of(base_text.replace(old, new)), (old, new)
    assert needs_review({**clean, "class": "harmless", "wrong in Enigma": True}) and not needs_review({**clean, "wrong in Enigma": True}) and needs_review({**clean, "class": "none", "incomplete": ["ghidra"]})

    # planted errors
    assert plant_condition("x = a == b; if (y && a == b) { }") == "x = a == b; if (y && a != b) { }" and not plant_condition("x = a == b;")
    assert plant_constant("f(1) { g(a, 0x10); }") == "f(1) { g(a, 0x18); }" and plant_argument("f() { g(a, b, c); }") == "f() { g(a, b); }"
    assert {plant(base_text, n) for n in range(3)} & {base_text, None} == set() and len({plant(base_text, n) for n in range(3)}) == 3
    assert plant("nothing", 0) is None
    assert "only 0 of 1" in refusal(lambda: planted_items(["a-1"], 1, lambda i, n: "nothing"))

    # review
    def reviewed(first, second=((), ()), note="", found=9, also=(), controls=60):
        entry = lambda i, wrong, note: ({"id": i, "A": "enigma", "B": "ghidra", "note": note},
                                        {f"{x}_wrong": [{"at": at} for at in w] for x, w in zip("AB", wrong)})
        plants = [({"id": f"p{k}", "A": "original", "B": "planted", "note": "planted"},
                   {"A_wrong": [{"at": "1"}], "B_wrong": [{"at": "1"}] + ([{"at": "2"}] if k < found else [])}) for k in range(9)]
        rest = [entry(f"c{k}", ((), ()), "control") for k in range(controls)]
        return failed(review_criteria({"review1-1": [entry("f", first, note), *rest, *plants], "review2-1": [entry("f", second, note), *rest, *plants]},
                                      {"f", *also}, {**rules["review"], "share_wrong_only_in_enigma": .02})[0])
    none = ((), ())
    assert reviewed(none) == [] and reviewed(none, also=["g"]) == [0] and reviewed(none, controls=59) == [0]
    assert reviewed(none, found=6) == [1] and reviewed((["1"], ())) == [2] == reviewed(none, (["1"], ())) and reviewed(((), ["1"])) == []
    assert reviewed((["1"], ()), note="control") == [2, 3] and reviewed((["1"], ["1"])) == []

    # drafts
    n = rules["drafts"]["pairs_per_image"] * 3

    def judged(enigma, ghidra, dissent=lambda j, i, s: False, found=12, judges=3, pairs=n, call=False):
        packs = {}
        for j in range(1, judges + 1):
            entries = [({"id": f"p{i}", "A": "enigma", "B": "ghidra", "note": ""},
                        {"better": "same", "A_faithful": enigma(i) ^ dissent(j, i, "enigma"), "B_faithful": ghidra(i) ^ dissent(j, i, "ghidra")})
                       for i in range(pairs)]
            entries += [({"id": f"c{i}", "A": "original", "B": "planted", "note": "planted"},
                         {"better": "A" if i < found else "same", "A_faithful": True, "B_faithful": call or i >= found}) for i in range(12)]
            packs[f"judge{j}-1"] = entries
        return failed(draft_criteria(packs, rules["drafts"], n)[0])
    even = lambda i: i % 2 == 0
    assert judged(even, even) == [] and judged(even, even, pairs=n - 1) == [0, 3] and judged(even, even, judges=2) == [0, 1, 3]
    assert judged(even, even, found=9) == [1] == judged(even, even, call=True)  # better, but called faithful: not found
    assert judged(lambda i: True, lambda i: True) == [2] == judged(lambda i: False, lambda i: False)
    assert judged(even, even, lambda j, i, s: j == 1 and i % 3 == 0) == [3]
    assert judged(even, even, lambda j, i, s: s == "enigma" and i % 4 < 2 and j == i % 3 + 1) == [3]  # one side only
    assert judged(lambda i: even(i) and i > 30, even) == [4] and judged(lambda i: even(i) and i > 14, even) == []
    assert fleiss([c({True: 3}), c({False: 3})]) == 1 and abs(fleiss([c({1: 2, 0: 1}), c({1: 1, 0: 2})]) + 1 / 3) < 1e-9
    assert lower_limit(37, 37, 300, 1.645) > -.07 > lower_limit(27, 47, 300, 1.645)

    # ledger, locks, slots
    scratch = Path.home() / "scratch"
    with tempfile.TemporaryDirectory(dir=scratch if scratch.is_dir() else None) as t:
        t = Path(t)
        LEDGER, JOURNAL = t / "ledger", f"parity-gate2-selftest-{secrets.token_hex(8)}"
        record = {"stamp": "s", "candidate": "k"}
        ledger_add(record, "freeze")
        ledger_add(record, "draw")
        for field in ("stamp", "candidate"):
            assert "done before" in refusal(lambda: once(record, "draw", field)) and not refusal(lambda: once({field: "other"}, "draw", field))
        a = types.SimpleNamespace(run=t / "run", packet="judge1-1", by="ann")
        for name in ("judge1-1", "judge1-2", "judge2-1"):
            write_packet(a, record, name, JUDGE_GUIDE, [("f", "10: ret\n", {"ghidra": "x", "enigma": "y"}, "")])

        def submitted(packet, by, content):
            a.packet, a.by = packet, by
            (a.run / "packets" / packet / "answers.json").write_text(content)
            return refusal(lambda: submit(a, record))
        full = {"id": "001", "better": "A", "A_faithful": True, "B_faithful": False, "A_errors": [], "B_errors": ["10"]}
        whole = json.dumps([full])
        assert submitted("judge1-1", "ann", "[{]") and "missing" in submitted("judge1-1", "ann", "[]")
        assert "no error" in submitted("judge1-1", "ann", json.dumps([{**full, "B_errors": []}]))
        assert submitted("judge1-1", "ann", whole) is None and "locked" in submitted("judge1-1", "ann", whole)
        assert "judge1 is ann" in submitted("judge1-2", "bob", whole) and "ann is judge1" in submitted("judge2-1", "ann", whole)
        assert submitted("judge1-2", "ann", whole) is None and submitted("judge2-1", "bob", whole) is None
        two = {"review": {"reviewers": 0}, "drafts": {"judges": 2}}
        assert slots_apart(a.run, two)[0] and not slots_apart(a.run, {**two, "drafts": {"judges": 3}})[0]
        assert len(locked(a, record, "judge")) == 3
        lock = a.run / "locks/judge1-1.json"
        lock.write_text(lock.read_text().replace('"A"', '"B"'))
        assert "not those of the ledger" in refusal(lambda: locked(a, record, "judge"))
        lines = LEDGER.read_text().splitlines()
        for changed in ([lines[0].replace("freeze", "Freeze"), *lines[1:]], [*lines[:-1], lines[-1].replace("bob", "eve")], lines[:-1], []):
            LEDGER.write_text("".join(l + "\n" for l in changed))
            assert refusal(ledger_lines), "an edited, shortened or removed ledger was accepted"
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
    ap.add_argument("--by", help="for submit: who read the packet, always under the same name")
    ap.add_argument("--build", type=Path, help="build directory of the engine")
    ap.add_argument("--openvcs", type=Path, help="openvcs worktree with the input to test")
    ap.add_argument("--package", type=Path, help="openvcs directory with vendor programs and shells, if it is another one")
    ap.add_argument("--landed", help="branch of openvcs that must contain the input's last commit")
    ap.add_argument("--from", dest="source", type=Path, action="append", help="for pilot: a WORK of parity_onefunc.py")
    ap.add_argument("--count", type=int, help="for pilot: only the first functions of each WORK")
    ap.add_argument("--pairs", type=int, help="for pilot: pairs of drafts per image")
    ap.add_argument("--jobs", type=int, default=2)
    a = ap.parse_args()
    if a.command == "selftest":
        return selftest()
    need = {"freeze": ("run", "build", "openvcs", "landed"), "pilot": ("run", "build", "openvcs", "source"), "submit": ("run", "packet", "by")}
    for name in need.get(a.command, ("run",)):
        if getattr(a, name) is None:
            ap.error(f"{a.command} needs {name}")
    for name in ("run", "build", "openvcs", "package"):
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
