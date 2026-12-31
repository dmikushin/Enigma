// Reads the model of a program into the JSONL records that enigma_model_dump.cpp writes as well.
// SCHEMA.md describes them. Used by ModelPre.java and ModelDump.java; changes nothing.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class ModelRecords extends GhidraScript {
    static final String[] GROUPS = {"body", "sig", "flags", "refs", "switches", "strings"};

    @Override
    public void run() { println("ModelRecords is a library of ModelPre and ModelDump"); }

    static String q(String s) {
        if (s == null) return "null";
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 32 || c > 126) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.append('"').toString();
    }

    static String at(Address a) {
        if (a == null || a == Address.NO_ADDRESS) return "none";
        if (a.isMemoryAddress() && a.getAddressSpace().getType() == AddressSpace.TYPE_RAM
                && !a.getAddressSpace().isOverlaySpace() && a.isLoadedMemoryAddress()) return Long.toHexString(a.getOffset());
        if (a.isStackAddress()) return "stack:" + a.getOffset();
        return a.getAddressSpace().getName().toLowerCase() + ":" + Long.toHexString(a.getOffset());
    }

    static String hash(byte[] raw) {
        int n = raw.length;
        while (n > 0 && raw[n - 1] == 0) n--;
        long h = 0xcbf29ce484222325L;
        for (int i = 0; i < n; i++) { h ^= raw[i] & 255; h *= 0x100000001b3L; }
        return String.format("%016x", h);
    }

    static String list(Collection<String> items) {
        StringJoiner j = new StringJoiner(",", "[", "]");
        for (String s : items) j.add(q(s));
        return j.toString();
    }

    static String stringFields(Data d) {
        byte[] raw;
        try { raw = d.getBytes(); } catch (MemoryAccessException e) { raw = new byte[0]; }
        return "\"at\":" + q(at(d.getAddress())) + ",\"len\":" + d.getLength() + ",\"hash\":" + q(hash(raw))
            + ",\"dt\":" + q(d.getDataType().getName());
    }

    static String library(Function f) {
        Function t = f.isThunk() ? f.getThunkedFunction(true) : f;
        if (t == null || !t.isExternal()) return "";
        ExternalLocation l = t.getExternalLocation();
        return l == null ? "" : l.getLibraryName();
    }

    static String namespaceOf(Function f) {
        Deque<String> parts = new ArrayDeque<>();
        Namespace ns = f.getParentNamespace();
        while (ns != null && !ns.isGlobal()) {
            parts.addFirst(ns.getName());
            ns = ns.getParentNamespace();
        }
        return String.join("::", parts);
    }

    /** One string of records per group of GROUPS. */
    static String[] function(Program p, Function f) {
        String[] g = new String[GROUPS.length];
        String e = at(f.getEntryPoint());
        AddressSetView body = f.getBody();
        g[0] = "\"min\":" + q(at(body.getMinAddress())) + ",\"max\":" + q(at(body.getMaxAddress())) + ",\"size\":"
            + body.getNumAddresses() + ",\"ranges\":" + body.getNumAddressRanges();
        List<String> types = new ArrayList<>(), storage = new ArrayList<>();
        for (Parameter a : f.getParameters()) {
            types.add(a.getDataType().getDisplayName());
            storage.add(a.getVariableStorage().toString());
        }
        g[1] = "\"name\":" + q(f.getName()) + ",\"namespace\":" + q(namespaceOf(f)) + ",\"nparams\":" + types.size() + ",\"params\":" + list(types) + ",\"storage\":" + list(storage)
            + ",\"ret\":" + q(f.getReturnType().getDisplayName()) + ",\"cc\":" + q(f.getCallingConventionName())
            + ",\"varargs\":" + f.hasVarArgs() + ",\"src\":" + q(f.getSignatureSource().toString());
        Function thunked = f.isThunk() ? f.getThunkedFunction(false) : null;
        g[2] = "\"noreturn\":" + f.hasNoReturn() + ",\"thunk\":" + f.isThunk() + ",\"thunked\":"
            + q(thunked == null ? "" : thunked.isExternal() ? "external " + thunked.getName() : at(thunked.getEntryPoint()))
            + ",\"inline\":" + f.isInline() + ",\"custom\":" + f.hasCustomVariableStorage()
            + ",\"external\":" + f.isExternal() + ",\"library\":" + q(library(f)) + ",\"fixup\":" + q(f.getCallFixup() == null ? "" : f.getCallFixup());
        if (f.isExternal()) { g[3] = g[4] = g[5] = ""; return g; }
        Listing listing = p.getListing();
        ReferenceManager rm = p.getReferenceManager();
        SymbolTable st = p.getSymbolTable();
        TreeSet<String> refs = new TreeSet<>(), strings = new TreeSet<>(), switches = new TreeSet<>();
        AddressIterator from = rm.getReferenceSourceIterator(body, true);
        while (from.hasNext()) {
            Address a = from.next();
            TreeSet<String> targets = new TreeSet<>();
            for (Reference r : rm.getReferencesFrom(a)) {
                if (r.getReferenceType() == RefType.COMPUTED_JUMP) targets.add(at(r.getToAddress()));
                if (!r.getReferenceType().isData()) continue;
                refs.add("{\"k\":\"ref\",\"fn\":" + q(e) + ",\"from\":" + q(at(a)) + ",\"to\":" + q(at(r.getToAddress()))
                    + ",\"kind\":" + q(r.getReferenceType().getName()) + ",\"op\":" + r.getOperandIndex() + "}");
                Data d = r.getToAddress().isMemoryAddress() ? listing.getDefinedDataContaining(r.getToAddress()) : null;
                if (d != null && d.hasStringValue())
                    strings.add("{\"k\":\"str\",\"fn\":" + q(e) + ",\"from\":" + q(at(a)) + "," + stringFields(d) + "}");
            }
            Namespace ns = targets.isEmpty() ? null : st.getNamespace("switchD_" + a, null);
            if (targets.size() < 2 && ns == null) continue;
            int cases = 0;
            String dflt = null;
            TreeSet<String> bases = new TreeSet<>();
            if (ns != null)
                for (Symbol s : st.getSymbols(ns)) {
                    if (s.getName().startsWith("caseD_")) cases++;
                    if (s.getName().startsWith("switchdataD_")) bases.add(at(s.getAddress()));
                    if (s.getName().equals("default")) dflt = at(s.getAddress());
                }
            switches.add("{\"k\":\"sw\",\"fn\":" + q(e) + ",\"at\":" + q(at(a)) + ",\"base\":" + (ns == null ? "null" : list(bases))
                + ",\"cases\":" + (ns == null ? "null" : "" + cases) + ",\"default\":" + q(dflt) + ",\"targets\":" + list(targets) + "}");
        }
        g[3] = String.join("\n", refs);
        g[4] = String.join("\n", switches);
        g[5] = String.join("\n", strings);
        return g;
    }

    static Iterable<Function> functions(Program p) {
        List<Function> all = new ArrayList<>();
        for (Function f : p.getFunctionManager().getFunctions(true)) all.add(f);
        for (Function f : p.getFunctionManager().getExternalFunctions()) all.add(f);
        return all;
    }

    static String key(Function f) { return f.isExternal() ? "external " + f.getName() : at(f.getEntryPoint()); }

    /** key -> group texts, for comparing two moments. */
    static Map<String, String[]> snapshot(Program p) {
        Map<String, String[]> m = new TreeMap<>();
        for (Function f : functions(p)) m.put(key(f), function(p, f));
        return m;
    }

    /** What changed from `a` to `b`, attributed to `who`; returns the number of functions. */
    static int changes(Map<String, String[]> a, Map<String, String[]> b, String who, int seq, Writer out) throws IOException {
        TreeSet<String> keys = new TreeSet<>(a.keySet());
        keys.addAll(b.keySet());
        int n = 0;
        for (String k : keys) {
            String[] x = a.get(k), y = b.get(k);
            List<String> groups = new ArrayList<>();
            if (x == null) groups.add("+created");
            if (y == null) groups.add("-removed");
            for (int i = 0; i < GROUPS.length; i++)
                if (!(x == null ? "" : x[i]).equals(y == null ? "" : y[i])) groups.add(GROUPS[i]);
            if (groups.isEmpty()) continue;
            n++;
            out.write("{\"k\":\"chg\",\"an\":" + q(who) + ",\"seq\":" + seq + ",\"fn\":" + q(k) + ",\"groups\":" + list(groups) + "}\n");
        }
        return n;
    }

    static void dump(Program p, Writer out) throws IOException {
        out.write("{\"k\":\"meta\",\"side\":\"ghidra\",\"program\":" + q(p.getName()) + ",\"base\":" + q(at(p.getImageBase()))
            + ",\"language\":" + q(p.getLanguageID() + ":" + p.getCompilerSpec().getCompilerSpecID()) + ",\"instructions\":"
            + p.getListing().getNumInstructions() + "}\n");
        for (MemoryBlock b : p.getMemory().getBlocks())
            out.write("{\"k\":\"blk\",\"name\":" + q(b.getName()) + ",\"start\":" + q(at(b.getStart())) + ",\"end\":" + q(at(b.getEnd()))
                + ",\"perm\":" + q((b.isRead() ? "r" : "-") + (b.isWrite() ? "w" : "-") + (b.isExecute() ? "x" : "-"))
                + ",\"init\":" + b.isInitialized() + "}\n");
        for (Function f : functions(p)) {
            String[] g = function(p, f);
            out.write("{\"k\":\"fn\",\"entry\":" + q(key(f)) + "," + g[0] + "," + g[1] + "," + g[2] + "}\n");
            for (int i = 3; i < 6; i++) if (!g[i].isEmpty()) out.write(g[i] + "\n");
        }
        for (Data d : p.getListing().getDefinedData(true))
            if (d.hasStringValue()) out.write("{\"k\":\"sdata\"," + stringFields(d) + "}\n");
    }
}
