// postScript: everything Ghidra's client answers the decompiler while it works on one function, as
// the decompiler's own <xml_savefile>. The program is prepared by DecompileOne.java first.
// usage: DumpBridge.java DIR
// For the program ID.elf the function's address is what follows the last '-' of ID; the callees
// that take `this` are in DIR/ID.members. Writes DIR/ID.ghidra.c and DIR/ID.ghidra.xml. One
// analyzeHeadless can import many files: `-import DIR/*.elf`.
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import java.io.File;

public class DumpBridge extends GhidraScript {
    @Override
    public void run() throws Exception {
        String id = currentProgram.getName().replaceFirst("\\.elf$", ""), at = id.substring(id.lastIndexOf('-') + 1);
        String base = getScriptArgs()[0] + "/" + id;
        runScript("DecompileOne.java", new String[] {at, base + ".ghidra.c", base + ".members"});
        DecompInterface d = new DecompInterface();
        d.setOptions(new DecompileOptions());
        d.openProgram(currentProgram);
        d.enableDebug(new File(base + ".ghidra.xml"));
        DecompileResults r = d.decompileFunction(getFunctionAt(toAddr(Long.parseUnsignedLong(at, 16))), 120, monitor);
        d.dispose();
        if (!r.decompileCompleted()) throw new IllegalStateException("decompiler: " + r.getErrorMessage());
    }
}
