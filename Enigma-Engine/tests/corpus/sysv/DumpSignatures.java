// postScript: write Ghidra's decompiled signature of every function to the file named by the argument.
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import java.io.PrintWriter;

public class DumpSignatures extends GhidraScript {
    @Override
    public void run() throws Exception {
        DecompInterface d = new DecompInterface();
        d.setOptions(new DecompileOptions());
        d.openProgram(currentProgram);
        try (PrintWriter w = new PrintWriter(getScriptArgs()[0])) {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (f.getName().equals("_start")) continue;  // an entry point, not a System V function
                DecompileResults r = d.decompileFunction(f, 60, monitor);
                if (!r.decompileCompleted()) throw new IllegalStateException(f + ": " + r.getErrorMessage());
                w.println(r.getDecompiledFunction().getSignature());
            }
        }
    }
}
