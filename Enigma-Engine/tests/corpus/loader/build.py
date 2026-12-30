#!/usr/bin/env python3
"""Link fixture.S into fixed.elf and pie.elf, and dump both with Ghidra. The results are tracked.

    build.py [--ghidra /opt/ghidra]
"""
import argparse, os, struct, subprocess, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = HERE.parents[2] / "tools" / "ghidra_scripts"

def run(*args, **kw):
    subprocess.run([str(a) for a in args], check=True, **kw)

def patch(path, writable_header):
    """Remove the section headers of .hole_*, and give the segment of the ELF header the flags rw-."""
    b = bytearray(path.read_bytes())
    phoff, shoff = struct.unpack_from("<QQ", b, 32)
    phnum, _, shnum, shstrndx = struct.unpack_from("<4H", b, 56)
    names = struct.unpack_from("<Q", b, shoff + 64 * shstrndx + 24)[0]
    for i in range(shnum):
        at = shoff + 64 * i
        name = names + struct.unpack_from("<I", b, at)[0]
        if b[name:].startswith(b".hole_"): b[at:at + 64] = bytes(64)
    for i in range(phnum):
        at = phoff + 56 * i
        kind, flags, offset = struct.unpack_from("<IIQ", b, at)
        if writable_header and kind == 1 and offset == 0: struct.pack_into("<I", b, at + 4, 6)
    path.write_bytes(b)

def ghidra(home, elf, out, *options):
    with tempfile.TemporaryDirectory() as d:
        run(home / "support/analyzeHeadless", d, "p", "-import", elf, "-noanalysis", "-deleteProject", "-loader", "ElfLoader",
            *options, "-scriptPath", SCRIPTS, "-postScript", "LoaderDump.java", Path(d) / "out", stdout=subprocess.DEVNULL)
        # The labels on data that is not loaded are of no interest here.
        rows = [l for l in open(Path(d) / "out/dump.tsv") if not (l.startswith(("block", "psym")) and l.split("\t")[1] not in ("ram", "EXTERNAL"))]
        out.write_text("".join(rows))

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--ghidra", type=Path, default=Path("/opt/ghidra"))
    p.add_argument("--no-dump", action="store_true", help="only link")
    a = p.parse_args()
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        run("gcc", "-shared", "-nostdlib", "-Wl,-soname,libprovider.so", "-o", d / "libprovider.so", HERE / "provider.S")
        for name, flags in (("fixed", ["-no-pie", "-DFIXED"]), ("pie", ["-pie", "-DCOPY"])):
            elf = HERE / f"{name}.elf"
            run("gcc", *flags, "-nostdlib", "-Wl,--no-gc-sections,-z,lazy,-z,relro,--hash-style=gnu,--build-id=none,-init,old_init",
                "-Wl,--dynamic-linker=/lib64/ld-linux-x86-64.so.2,--export-dynamic", "-o", elf, HERE / "fixture.S", d / "libprovider.so")
            patch(elf, name == "fixed")
        # Without a dump: for the text of its function caller(), see driver/CMakeLists.txt.
        (d / "atoi.c").write_text("int atoi(const char *text) { return *text; }\n")
        run("gcc", "-shared", "-nostdlib", "-fno-builtin", "-Wl,-soname,libatoi.so", "-o", d / "libatoi.so", d / "atoi.c")
        run("gcc", "-O1", "-no-pie", "-fno-pic", "-fcf-protection=none", "-fno-builtin", "-nostdlib", "-Wl,-z,lazy,--hash-style=gnu,--build-id=none",
            "-Wl,--dynamic-linker=/lib64/ld-linux-x86-64.so.2,-Ttext=0x401100", "-o", HERE / "thunk.elf", HERE / "thunk.c", d / "libatoi.so")
    if a.no_dump: return
    corpus = HERE.parent
    for elf in (HERE / "fixed.elf", HERE / "pie.elf", corpus / "x64_dyn.elf", corpus / "arm_dyn.elf", corpus / "aarch64_pie_dyn.elf"):
        ghidra(a.ghidra, elf, HERE / f"{elf.stem}.ghidra.tsv")
        if elf.stem != "fixed":
            ghidra(a.ghidra, elf, HERE / f"{elf.stem}.at0.ghidra.tsv", "-loader-imagebase", "0")

if __name__ == "__main__":
    main()
