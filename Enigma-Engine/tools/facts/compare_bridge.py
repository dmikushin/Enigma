#!/usr/bin/env python3
"""Exact comparison of what the decompiler is told about a program: by Ghidra's client, and by Enigma's AnalysisBridge.

    compare_bridge.py DIR [--out MISMATCHES.jsonl] [--examples N] [--class CLASS] [--comments]

A function at the PLT entry of an import has classes of its own, `PLT entry: ...`: for Ghidra it is a thunk with the prototype of the
import, and a caller passes no arguments if it has none. They are found in ID.elf: sections .plt*, and undefined symbols with a value.

DIR has ID.ghidra.xml (DumpBridge.java) and ID.enigma.xml (enigma_model_dump --bridge) for each function ID. Both are the
decompiler's own <save_state>. Ghidra's holds only what its decompiler asked for; Enigma's bridge has to know everything in
advance. So the facts are compared at each place Ghidra answered about, and what Enigma says elsewhere is listed as
`not asked`, with what kind it is; a flow override counts as asked about if Ghidra's decompiler read the instruction.

Not compared, because it is not what the decompiler was told: ids; the size of a function, which Ghidra gives as 1; warnings,
which the decompiler writes itself; the return value of a function where neither side locks it, which the decompiler finds out. The encoder leaves out the size of a variable that is as large as its type, so sizes are compared where both
sides state one. `readonly` of a code label is a property of its address and is compared as `bytes: read-only`.

Comments are left out, as the drafter removes them from its prompt; --comments compares them.

Accepted deviation, listed as `accepted` and not counted: DecompileOne.java rewrites the signature of the decompiled function. It
locks `(void)` where nothing is known, and drops `this`. That loses arguments, so Enigma keeps the parameters open, or known.

Two flow overrides are accepted one by one, in ACCEPTED: there Ghidra's text shows less of the code.

Local variables of the decompiled function are those Ghidra's Stack analyzer sends along.

A mismatch is {input, class, at, ghidra, enigma}. Nothing else is normalized: names, types, storage and flags are compared
as they are.
"""
import argparse
import collections
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

VOLATILE, READONLY = 0x4000, 0x2000


# (input, class, address): reason. Single cases somebody decided on; others of their kind still count.
COLD = "accepted: Enigma decompiles the .cold part, Ghidra calls it as a function"
ACCEPTED = {
    ("vcs1fe-393dba0", "flow override: only Enigma", 0x393dba0): "accepted: Enigma prints the call, Ghidra an empty thunk",
    ("vcsnew-4192fc0", "flow override: only Ghidra", 0x419314a): COLD,
    ("vcsnew-4192fc0", "function: only Ghidra, Enigma has a label", 0x675f233): COLD,
}


def plt_entries(path):
    """[(start, end)] of the PLT, and the values of undefined function symbols."""
    if not path.exists():
        return []
    from elftools.elf.elffile import ELFFile
    with open(path, "rb") as f:
        elf = ELFFile(f)
        out = [(s["sh_addr"], s["sh_addr"] + s["sh_size"]) for s in elf.iter_sections() if s.name.startswith(".plt")]
        for name in (".dynsym", ".symtab"):
            table = elf.get_section_by_name(name)
            for s in table.iter_symbols() if table else ():
                if s["st_shndx"] == "SHN_UNDEF" and s["st_value"] and s["st_info"]["type"] == "STT_FUNC":
                    out.append((s["st_value"], s["st_value"] + 1))
    return out


def number(text):
    return int(text, 16) if text.startswith("0x") else int(text)


def state_of(path):
    text = path.read_text()
    # StringManager::encode() of Ghidra 12.1.2 never closes <string>.
    text = re.sub(r"</bytes>\s*(?=<string>|</stringmanage>)", "</bytes></string>", text) if "<save_state" in text[:20] else text
    root = ET.fromstring(text)
    return root if root.tag == "save_state" else root.find("save_state"), root


def spell(t):
    """One line for a type: pointers and arrays by what they hold, the others by name."""
    if t is None:
        return "-"
    kind, name = t.get("metatype"), t.get("name", "")
    if t.tag == "void":
        return "void"
    if t.tag == "typeref" or name:
        return name
    inner = next((c for c in t if c.tag in ("type", "typeref", "void", "def")), None)
    if kind == "ptr":
        return spell(inner) + " *"
    if kind == "array":
        return f"{spell(inner)}[{number(t.get('arraysize', '0'))}]"
    return f"<{kind} {t.get('size')}>"


def type_child(element):
    return next((c for c in element if c.tag in ("type", "typeref", "void", "def")), None)


def place(addr):
    if addr is None or not addr.attrib:
        return "-"
    if addr.get("space") == "join":
        return "join " + " ".join(v for k, v in sorted(addr.attrib.items()) if k.startswith("piece"))
    return f"{addr.get('space')}:{number(addr.get('offset')):x}"


def flag(element, name):
    return element.get(name) == "true"


def facts(state, entry, comments=False):
    """{(kind, address): {field: value}} and the scopes {id: path}."""
    db = state.find("db")
    scopes = {}
    direct = [s for s in db if s.tag == "scope"]
    for s in direct:
        scopes[s.get("id")] = (s.get("name"), s.find("parent").get("id") if s.find("parent") is not None else None)

    def path(i):
        name, parent = scopes.get(i, ("?", None))
        above = path(parent) if parent is not None and parent != i else ""
        return above + ("::" if above and name else "") + name
    out, used = {}, set()
    for s in direct:
        used.add((path(s.get("parent")) if s.get("parent") else path(s.find("parent").get("id")) if s.find("parent") is not None else "", s.get("name")))
        for m in s.find("symbollist") if s.find("symbollist") is not None else ():
            where = path(s.get("id"))
            if m.tag == "collision":  # Ghidra's answer that a name is used in this scope
                used.add((where, m.get("name")))
                continue
            k, addr = m[0], m.find("addr")
            if k.tag == "function":
                at = number(k.find("addr").get("offset"))
                p, params = k.find("prototype"), []
                local = k.find("localdb/scope/symbollist")
                for v in local if local is not None else ():
                    if v[0].get("cat") == "0":
                        params.append((number(v[0].get("index", "0")), f"{spell(type_child(v[0]))} {v[0].get('name')}@{place(v.find('addr'))}",
                                       flag(v[0], "typelock"), flag(v[0], "namelock")))
                    elif at == entry and v[0].tag == "symbol" and v.find("addr") is not None and v.find("addr").get("space") == "stack":
                        offset = number(v.find("addr").get("offset"))
                        size = v.find("addr").get("size")
                        out["local", offset - (1 << 64) if offset >> 63 else offset] = {
                            "name": v[0].get("name"), "type": spell(type_child(v[0])), "size": number(size) if size else None,
                            "typelock": flag(v[0], "typelock"), "namelock": flag(v[0], "namelock")}
                inner = p.find("internallist") if p is not None else None
                for n, v in enumerate(inner if inner is not None else ()):
                    if v.tag == "param":
                        params.append((n, f"{spell(type_child(v))} {v.get('name')}@{place(v.find('addr'))}", flag(v, "typelock"), flag(v, "namelock")))
                params.sort()
                result = p.find("returnsym") if p is not None else None
                out["function", at] = {
                    "name": k.get("name"), "scope": where,
                    "model": p.get("model") if p is not None else None, "modellock": p is not None and flag(p, "modellock"),
                    "extrapop": p.get("extrapop") if p is not None else None,
                    "params": [x[1] for x in params], "params locked": all(x[2] for x in params) and (bool(params) or (p is not None and flag(p, "voidlock"))),
                    "names locked": all(x[3] for x in params),
                    "return": spell(type_child(result)) if result is not None else "-",
                    "return storage": place(result.find("addr")) if result is not None else "-",
                    "return locked": result is not None and flag(result, "typelock"),
                    **{x: p is not None and flag(p, x) for x in ("dotdotdot", "noreturn", "inline", "custom", "constructor", "destructor")}}
                for o in k.findall("override/flow"):
                    out["flow override", number(o.find("addr").get("offset"))] = {"type": o.get("type")}
            elif addr is not None and addr.get("space") == "ram":
                kind = "label" if k.tag == "labelsym" and k.get("typelock") != "true" else "symbol"
                out[kind, number(addr.get("offset"))] = {
                    "name": k.get("name"), "scope": where, "type": spell(type_child(k)), "size": number(addr.get("size")) if addr.get("size") else None,
                    "typelock": flag(k, "typelock"), "namelock": flag(k, "namelock"), "volatile": flag(k, "volatile")}
                if kind == "symbol":
                    out[kind, number(addr.get("offset"))]["readonly"] = flag(k, "readonly")
    for o in state.findall("flowoverridelist/flow"):
        out["flow override", number(o.findall("addr")[1].get("offset"))] = {"type": o.get("type")}
    for c in state.findall("commentdb/comment") if comments else ():
        if c.get("type").startswith("warning"):
            continue
        text = c.find("text")
        out["comment", number(c.findall("addr")[1].get("offset"))] = {"type": c.get("type"), "text": text.text if text is not None else ""}
    changes = sorted((number(x.get("offset")), number(x.get("val"))) for x in db.findall("property_changepoint") if x.get("space") == "ram")
    names = used | {(v["scope"], v["name"]) for (k, _), v in out.items() if "scope" in v}
    asked = {(path(s.get("id")), m.get("name")) for s in direct for m in s.findall("symbollist/collision")}
    return out, changes, names, asked


def types_of(state):
    """{name: size, kind, fields} of the named types, without the core types of the decompiler."""
    out = {}
    for t in state.findall("typegrp/type"):
        if t.get("name") and not flag(t, "core") and t.get("metatype") != "unknown":  # undefined1..8 are core types for one side only
            out[t.get("name")] = {"metatype": t.get("metatype"), "size": number(t.get("size", "0")), "incomplete": flag(t, "incomplete"),
                                  "fields": [f"{number(f.get('offset', '0'))} {spell(type_child(f))} {f.get('name')}" for f in t.findall("field")]}
    return out


def rewritten(x, y):
    """Whether two prototypes of the decompiled function differ only by what DecompileOne.java did to Ghidra's."""
    if x["params"] == [] and x["params locked"] and not y["params locked"]:
        return "accepted: unknown parameters locked as (void)"
    kept = [p.split(" ")[-1].split("@")[0] for p in y["params"]]
    if kept[:1] == ["this"] and y["model"] == "__thiscall" and x["model"] != "__thiscall" and len(x["params"]) == len(kept) - 1:
        return "accepted: `this` dropped"
    return None


def compare(name, left, right, comments=False):
    (gs, groot), (es, _) = state_of(left), state_of(right)
    entry = int(name.rsplit("-", 1)[1], 16)
    (g, _, _, asked), (e, changes, names, _) = facts(gs, entry, comments), facts(es, entry, comments)

    def readonly(at):
        value = 0
        for start, bits in changes:
            if start > at:
                break
            value = bits
        return bool(value & READONLY)
    for key in sorted(g):
        kind, at = key
        x, y = g[key], e.get(key)
        if y is None:
            others = [k for k, a in e if a == at]
            yield f"{kind}: only Ghidra" + (f", Enigma has a {others[0]}" if others else ""), at, x, None
            continue
        reason = rewritten(x, y) if kind == "function" and at == entry else None
        if reason:
            yield reason, at, x["params"], y["params"]
        for field in x:
            if reason and field in ("params", "params locked", "names locked", "model", "modellock"):
                continue
            if field == "size" and None in (x[field], y[field]):
                continue
            if field in ("return", "return storage") and not x["return locked"] and not y["return locked"]:
                continue
            if x[field] != y[field]:
                yield f"{kind}: {field}", at, x[field], y[field]
    # What Ghidra's decompiler has read, code among it, in lines of 16 bytes
    read = [(number(c.get("offset")), len("".join((c.text or "").split())) // 2)
            for c in groot.findall("binaryimage/bytechunk") if c.get("space") == "ram"]
    for key in sorted(set(e) - set(g)):
        if key[0] == "flow override" and not any(start <= key[1] < start + size for start, size in read):
            yield "not asked: flow override", key[1], None, e[key]["type"]
            continue
        if key[0] in ("flow override", "comment", "local"):
            yield f"{key[0]}: only Enigma", key[1], None, e[key]
        else:
            yield f"not asked: {key[0]}", key[1], None, e[key]["name"]
    for scope, name in sorted(asked - names):
        yield "name in use: only Ghidra", f"{scope}::{name}", True, False
    for chunk in groot.findall("binaryimage/bytechunk"):
        if chunk.get("space") == "ram":
            at = number(chunk.get("offset"))
            if at % 16:  # DecompileDebug looks at the block of the address rounded down to 16, which may be another one or none
                continue
            if flag(chunk, "readonly") != readonly(at):
                yield "bytes: read-only", at, flag(chunk, "readonly"), readonly(at)
    x, y = types_of(gs), types_of(es)
    for t in sorted(x):
        if t not in y:
            yield "type: only Ghidra", t, x[t], None
        else:
            for field in x[t]:
                if x[t][field] != y[t][field]:
                    yield f"type: {field}", t, x[t][field], y[t][field]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dir", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--examples", type=int, default=2)
    ap.add_argument("--comments", action="store_true")
    ap.add_argument("--class", dest="only", help="print every mismatch of this class")
    a = ap.parse_args()
    found, inputs = collections.defaultdict(list), []
    for left in sorted(a.dir.glob("*.ghidra.xml")):
        name = left.name.removesuffix(".ghidra.xml")
        inputs.append(name)
        plt = plt_entries(a.dir / f"{name}.elf")
        for cls, at, x, y in compare(name, left, a.dir / f"{name}.enigma.xml", a.comments):
            cls = ACCEPTED.get((name, cls, at), cls)
            if cls.startswith("function: ") and any(start <= at < end for start, end in plt):
                cls = "PLT entry: " + cls[10:]
            found[cls].append({"input": name, "class": cls, "at": f"{at:x}" if isinstance(at, int) else at, "ghidra": x, "enigma": y})
    if a.out:
        a.out.write_text("".join(json.dumps(m) + "\n" for c in sorted(found) for m in found[c]))
    print(len(inputs), "functions decompiled; equal:", sum(not any(m["input"] == i and not c.startswith(("not asked", "accepted")) for c in found for m in found[c]) for i in inputs))
    for cls, items in sorted(found.items(), key=lambda i: (i[0].startswith(("not asked", "accepted")), -len(i[1]))):
        print(f"{len(items):6} in {len({m['input'] for m in items}):3}  {cls}")
        for m in items if cls == a.only else items[:a.examples]:
            print(f"            {m['input']} {m['at']}: {str(m['ghidra'])[:110]} | {str(m['enigma'])[:110]}")


if __name__ == "__main__":
    main()
