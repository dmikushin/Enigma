// Dump what Ghidra's ELF loader produced, before any analysis, as tab-separated records.
// Arguments: output directory.
import ghidra.app.script.GhidraScript;
import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.bin.format.elf.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.reloc.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.nio.file.AccessMode;
import java.security.MessageDigest;
import java.util.*;

public class LoaderDump extends GhidraScript {
	private PrintWriter out;

	private static String esc(String s) {
		if (s == null) return "";
		StringBuilder b = new StringBuilder();
		for (byte c : s.getBytes(java.nio.charset.StandardCharsets.UTF_8)) {
			int v = c & 0xff;
			if (v < 0x21 || v > 0x7e || v == '\\') b.append(String.format("\\x%02x", v));
			else b.append((char) v);
		}
		return b.toString();
	}

	private void rec(Object... f) {
		StringBuilder b = new StringBuilder();
		for (int i = 0; i < f.length; i++) {
			if (i > 0) b.append('\t');
			b.append(f[i] instanceof Long l ? "0x" + Long.toHexString(l) : String.valueOf(f[i]));
		}
		out.println(b);
	}

	@Override
	public void run() throws Exception {
		File dir = new File(getScriptArgs()[0]);
		dir.mkdirs();
		try (PrintWriter w = new PrintWriter(new BufferedWriter(new OutputStreamWriter(
				new FileOutputStream(new File(dir, "dump.tsv")), "UTF-8")))) {
			out = w;
			dump(dir);
		}
	}

	private void dump(File dir) throws Exception {
		Memory mem = currentProgram.getMemory();
		AddressSpace ram = currentProgram.getAddressFactory().getDefaultAddressSpace();
		SymbolTable st = currentProgram.getSymbolTable();
		rec("image_base", currentProgram.getImageBase().getOffset());
		rec("language", currentProgram.getLanguageID() + ":" + currentProgram.getCompilerSpec().getCompilerSpecID());
		int n = 0;
		for (MemoryBlock b : mem.getBlocks()) {
			AddressSpace s = b.getStart().getAddressSpace();
			long init = 0;
			String sha = "-";
			String file = "-";
			if (b.isInitialized()) {
				MessageDigest md = MessageDigest.getInstance("SHA-256");
				file = "block" + n + ".bin";
				try (OutputStream o = new BufferedOutputStream(new FileOutputStream(new File(dir, file)))) {
					byte[] buf = new byte[1 << 20];
					for (long at = 0; at < b.getSize();) {
						int got = b.getBytes(b.getStart().add(at), buf, 0, (int) Math.min(buf.length, b.getSize() - at));
						if (got <= 0) throw new IOException("short read in " + b.getName());
						md.update(buf, 0, got);
						o.write(buf, 0, got);
						at += got;
					}
				}
				init = b.getSize();
				sha = HexFormat.of().formatHex(md.digest());
			}
			rec("block", s.isLoadedMemorySpace() && !s.isOverlaySpace() ? "ram" : s.getName(), b.getStart().getOffset(),
				b.getSize(), esc(b.getName()), (b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") + (b.isExecute() ? "x" : "-"),
				init, sha, b.getSize() - init, b.isArtificial() ? "artificial" : "-", file);
			n++;
		}
		for (Symbol s : st.getAllSymbols(false)) {
			Address a = s.getAddress();
			SymbolType t = s.getSymbolType();
			if (t != SymbolType.FUNCTION && t != SymbolType.LABEL) continue;
			String space = a.isExternalAddress() ? "EXTERNAL"
				: a.getAddressSpace() == ram ? "ram" : a.getAddressSpace().getName();
			String thunk = "-";
			if (t == SymbolType.FUNCTION) {
				Function f = (Function) s.getObject();
				if (f != null && f.isThunk()) thunk = esc(f.getThunkedFunction(true).getName());
			}
			rec("psym", space, a.getOffset(), esc(s.getName()), t.toString().toUpperCase(), s.getSource().toString(),
				s.isPrimary() ? "primary" : "-", s.isExternalEntryPoint() ? "entry" : "-", thunk);
		}
		int ptr = currentProgram.getDefaultPointerSize();
		Iterator<Relocation> it = currentProgram.getRelocationTable().getRelocations();
		while (it.hasNext()) {
			Relocation r = it.next();
			String word = "-";
			try {
				word = "0x" + Long.toHexString(ptr == 8 ? mem.getLong(r.getAddress()) : mem.getInt(r.getAddress()) & 0xffffffffL);
			}
			catch (MemoryAccessException e) {
				word = "unreadable";
			}
			long[] v = r.getValues();
			rec("preloc", r.getAddress().getOffset(), r.getType(), v != null && v.length > 0 ? v[0] : 0L,
				esc(r.getSymbolName()), r.getStatus().toString(), r.getLength(), word);
		}

		try (FileByteProvider provider = new FileByteProvider(new File(currentProgram.getExecutablePath()), null, AccessMode.READ)) {
			ElfHeader elf = new ElfHeader(provider, m -> println("ELF: " + m));
			elf.parse();
			rec("elf_image_base", elf.getImageBase());
			rec("elf_entry", elf.e_entry());
			ElfProgramHeader[] ph = elf.getProgramHeaders();
			for (int i = 0; i < ph.length; i++)
				rec("phdr", i, ph[i].getType(), ph[i].getFlags(), ph[i].getOffset(), ph[i].getVirtualAddress(), ph[i].getFileSize(), ph[i].getMemorySize());
			ElfSectionHeader[] sh = elf.getSections();
			for (int i = 0; i < sh.length; i++) {
				StringBuilder seg = new StringBuilder();
				if (sh[i].isAlloc())
					for (int k = 0; k < ph.length; k++) {
						long d = sh[i].getAddress() - ph[k].getVirtualAddress();
						if (ph[k].getType() == ElfProgramHeaderConstants.PT_LOAD && d >= 0 && d < ph[k].getMemorySize())
							seg.append(seg.length() > 0 ? "," : "").append(k);
					}
				rec("section", i, esc(sh[i].getNameAsString()), sh[i].getType(), sh[i].isAlloc() ? "alloc" : "-",
					(sh[i].isWritable() ? "w" : "-") + (sh[i].isExecutable() ? "x" : "-"), sh[i].getAddress(), sh[i].getOffset(),
					sh[i].getSize(), seg.length() > 0 ? seg : "-");
			}
			int t = 0;
			for (ElfSymbolTable table : elf.getSymbolTables()) {
				for (ElfSymbol s : table.getSymbols())
					rec("esym", t, s.getSymbolTableIndex(), esc(s.getNameAsString()), s.getValue(), s.getSize(), (int) s.getType(),
						(int) s.getBind(), Short.toUnsignedInt(s.getSectionHeaderIndex()), s.isExternal() ? "external" : "-");
				t++;
			}
			for (ElfRelocationTable table : elf.getRelocationTables())
				for (ElfRelocation r : table.getRelocations())
					rec("ereloc", r.getOffset(), r.getType(), (long) r.getSymbolIndex(), r.hasAddend() ? r.getAddend() : "implicit");
		}
		rec("end");
	}
}
