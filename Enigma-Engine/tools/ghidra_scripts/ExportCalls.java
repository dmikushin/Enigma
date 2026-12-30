// postScript after DecompileOne.java, which leaves its signatures in the program: address,
// target and arguments of every call Ghidra's decompiler sees in one function, for tools/parity_gate2.py.
// usage: ExportCalls.java ADDRESS(hex) TEXT OUT
// '-' is an indirect target; a constant is its value (hexadecimal) and size, anything else '?'. TEXT is the C that
// DecompileOne.java wrote: the script fails if this decompilation gives another one.
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.*;
import java.nio.file.*;
import java.util.*;

public class ExportCalls extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Function f = getFunctionAt(toAddr(Long.parseUnsignedLong(args[0], 16)));
        DecompInterface d = new DecompInterface();
        d.setOptions(new DecompileOptions());
        d.openProgram(currentProgram);
        DecompileResults r = d.decompileFunction(f, 120, monitor);
        if (!r.decompileCompleted()) throw new IllegalStateException("decompiler: " + r.getErrorMessage());
        if (!Files.readString(Path.of(args[1])).equals(r.getDecompiledFunction().getC()))
            throw new IllegalStateException("another text than in " + args[1]);
        StringBuilder out = new StringBuilder("[calls] function " + args[0] + "\n");
        Iterator<PcodeOpAST> ops = r.getHighFunction().getPcodeOps();
        while (ops.hasNext()) {
            PcodeOpAST op = ops.next();
            if (op.getOpcode() == PcodeOp.CALLOTHER) {  // printed like a call
                String name = currentProgram.getLanguage().getUserDefinedOpName((int) op.getInput(0).getOffset());
                if (name != null) out.append("[calls] op " + name + "\n");
            }
            if (op.getOpcode() != PcodeOp.CALL && op.getOpcode() != PcodeOp.CALLIND) continue;
            out.append("[calls] " + Long.toHexString(op.getSeqnum().getTarget().getOffset()));
            out.append(op.getOpcode() == PcodeOp.CALL ? " " + Long.toHexString(op.getInput(0).getOffset()) : " -");
            for (int k = 1; k < op.getNumInputs(); k++) {
                Varnode vn = op.getInput(k);
                while (vn.getDef() != null && (vn.getDef().getOpcode() == PcodeOp.COPY || vn.getDef().getOpcode() == PcodeOp.CAST))
                    vn = vn.getDef().getInput(0);
                out.append(vn.isConstant() ? " " + Long.toHexString(vn.getOffset()) + ":" + vn.getSize() : " ?");
            }
            out.append("\n");
        }
        Files.writeString(Path.of(args[2]), out + "[calls] end\n");
    }
}
