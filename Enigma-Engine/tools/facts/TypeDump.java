// postScript: TypeDump.java OUT -- the program's data types, one JSON line per type, the same
// form as enigma_model_dump --types. Sorted by path and name.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;

public class TypeDump extends GhidraScript {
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

    public void run() throws Exception {
        List<DataType> types = new ArrayList<>();
        Iterator<DataType> it = currentProgram.getDataTypeManager().getAllDataTypes();
        while (it.hasNext()) types.add(it.next());
        types.sort(Comparator.comparing((DataType d) -> d.getDataTypePath().getPath()).thenComparing(DataType::getName));
        try (Writer out = Files.newBufferedWriter(Path.of(getScriptArgs()[0]))) {
            for (DataType d : types)
                out.write("{\"k\":\"typ\",\"path\":" + q(d.getDataTypePath().getPath()) + ",\"name\":" + q(d.getName())
                    + ",\"length\":" + d.getLength() + "}\n");
        }
    }
}
