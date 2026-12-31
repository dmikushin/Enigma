// postScript: OUT -- functions and types of Ghidra's generic_clib_64.gdt
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import ghidra.program.model.data.Enum;
import generic.jar.ResourceFile;
import java.nio.file.*; import java.util.*;
public class ExportClibTypes extends GhidraScript {
    Map<String, String> types = new TreeMap<>();
    String type(DataType t) {
        if (t instanceof Pointer p) return p.getDataType() == null ? "void *" : type(p.getDataType()) + " *";
        if (t instanceof Array a) return type(a.getDataType()) + " [" + a.getNumElements() + "]";
        String n = t.getName();
        if (t instanceof BuiltInDataType || t instanceof VoidDataType) {
            types.putIfAbsent(n, "B\t" + n + "\t" + t.getLength() + "\t" + t.getCategoryPath());
            return n;
        }
        if (types.containsKey(n)) return n;
        if (t instanceof TypeDef d) { types.put(n, "?"); String b = type(d.getDataType()); types.put(n, "T\t" + n + "\t" + t.getLength() + "\t" + b + "\t" + t.getCategoryPath()); }
        else if (t instanceof Enum e) types.put(n, "E\t" + n + "\t" + t.getLength() + "\t" + t.getCategoryPath());
        else if (t instanceof FunctionDefinition f) types.put(n, "F\t" + n + "\t1\t" + t.getCategoryPath());
        else if (t instanceof Union) types.put(n, "U\t" + n + "\t" + (t.isZeroLength() ? 0 : t.getLength()) + "\t" + t.getCategoryPath());
        else if (t instanceof Structure s) {
            types.put(n, "?"); StringBuilder b = new StringBuilder("S\t" + n + "\t" + (t.isZeroLength() ? 0 : t.getLength()) + "\t");
            for (DataTypeComponent c : s.getDefinedComponents()) if (!c.isBitFieldComponent() && c.getLength() > 0)
                b.append(c.getOffset() + ":" + (c.getFieldName() == null ? c.getDefaultFieldName() : c.getFieldName()) + ":" + type(c.getDataType()) + ";");
            types.put(n, b.toString() + "\t" + t.getCategoryPath());
        } else types.put(n, "X\t" + n + "\t" + t.getLength() + "\t" + t.getClass().getSimpleName() + "\t" + t.getCategoryPath());
        return n;
    }
    public void run() throws Exception {
        List<String> out = new ArrayList<>();
        Set<String> seenFunctions = new HashSet<>();
        FileDataTypeManager m = FileDataTypeManager.openFileArchive(new ResourceFile("/opt/ghidra/Ghidra/Features/Base/data/typeinfo/generic/generic_clib_64.gdt"), false);
        Iterator<FunctionDefinition> it = m.getAllFunctionDefinitions();
        while (it.hasNext()) {
            FunctionDefinition f = it.next();
            StringBuilder b = new StringBuilder("P\t" + f.getName() + "\t" + (f.hasVarArgs() ? "v" : "-") + (f.hasNoReturn() ? "n" : "-") + "\t" + type(f.getReturnType()));
            for (ParameterDefinition p : f.getArguments()) b.append("\t" + type(p.getDataType()) + "\t" + p.getName());
            if (seenFunctions.add(f.getName())) out.add(b.toString());
        }
        out.addAll(types.values());
        Files.write(Path.of(getScriptArgs()[0]), out);
    }
}
