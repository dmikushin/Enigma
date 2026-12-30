// postScript: ModelDump.java OUT. Writes the model as JSONL, see SCHEMA.md.
import ghidra.app.script.GhidraScript;
import java.io.Writer;
import java.nio.file.*;

public class ModelDump extends GhidraScript {
    @Override
    public void run() throws Exception {
        try (Writer out = Files.newBufferedWriter(Path.of(getScriptArgs()[0]))) { ModelRecords.dump(currentProgram, out); }
    }
}
