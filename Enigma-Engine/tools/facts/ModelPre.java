// preScript: ModelPre.java TRACE|- [only|without FILE]
// TRACE receives which functions each analyzer changed: every analyzer is wrapped, and the model is
// compared before and after its call. FILE lists analyzers, one name per line: `only` leaves those
// enabled that are enabled by default and listed, `force` enables the listed ones and no others,
// `without` disables the listed ones.
import ghidra.app.plugin.core.analysis.*;
import ghidra.app.script.GhidraScript;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import java.io.*;
import java.lang.reflect.Field;
import java.nio.file.*;
import java.util.*;

public class ModelPre extends GhidraScript {
    static class Trace {
        final Program program;
        final Writer out;
        final Deque<String> active = new ArrayDeque<>();
        Map<String, String[]> last;
        int seq = 0;
        long seen = -1;
        Trace(Program p, Writer o) { program = p; out = o; }
        synchronized void mark(String fallback) {
            long number = program.getModificationNumber();
            if (number == seen) { seq++; return; }  // nothing in the program changed since the last snapshot
            seen = number;
            try {
                Map<String, String[]> now = ModelRecords.snapshot(program);
                ModelRecords.changes(last == null ? new TreeMap<>() : last, now, active.isEmpty() ? fallback : active.peek(), seq++, out);
                last = now;
                out.flush();
            } catch (IOException e) { throw new UncheckedIOException(e); }
        }
        void enter(String name) { mark("<queued command>"); active.push(name); }
        void leave() { mark(""); active.pop(); }
    }

    static class Wrap implements Analyzer {
        final Analyzer a;
        final Trace t;
        Wrap(Analyzer a, Trace t) { this.a = a; this.t = t; }
        public String getName() { return a.getName(); }
        public String getDescription() { return a.getDescription(); }
        public AnalyzerType getAnalysisType() { return a.getAnalysisType(); }
        public boolean getDefaultEnablement(Program p) { return a.getDefaultEnablement(p); }
        public boolean supportsOneTimeAnalysis() { return a.supportsOneTimeAnalysis(); }
        public AnalysisPriority getPriority() { return a.getPriority(); }
        public boolean canAnalyze(Program p) { return a.canAnalyze(p); }
        public boolean added(Program p, AddressSetView s, TaskMonitor m, MessageLog l) throws CancelledException {
            t.enter(a.getName());
            try { return a.added(p, s, m, l); } finally { t.leave(); }
        }
        public boolean removed(Program p, AddressSetView s, TaskMonitor m, MessageLog l) throws CancelledException {
            t.enter(a.getName());
            try { return a.removed(p, s, m, l); } finally { t.leave(); }
        }
        public void registerOptions(Options o, Program p) { a.registerOptions(o, p); }
        public void optionsChanged(Options o, Program p) { a.optionsChanged(o, p); }
        public void analysisEnded(Program p) { t.enter(a.getName()); try { a.analysisEnded(p); } finally { t.leave(); } }
        public boolean isPrototype() { return a.isPrototype(); }
        public AnalysisOptionsUpdater getOptionsUpdater() { return a.getOptionsUpdater(); }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        AutoAnalysisManager mgr = AutoAnalysisManager.getAnalysisManager(currentProgram);
        Trace trace = args[0].equals("-") ? null : new Trace(currentProgram, Files.newBufferedWriter(Path.of(args[0])));
        Set<String> listed = args.length > 2 ? new HashSet<>(Files.readAllLines(Path.of(args[2]))) : Set.of();
        Options options = currentProgram.getOptions(Program.ANALYSIS_PROPERTIES);
        Field lists = AutoAnalysisManager.class.getDeclaredField("taskArray");
        lists.setAccessible(true);
        Field inner = AnalysisScheduler.class.getDeclaredField("analyzer");
        inner.setAccessible(true);
        StringBuilder report = new StringBuilder();
        Set<String> known = new HashSet<>();
        for (Object list : (Object[]) lists.get(mgr))
            for (Iterator<AnalysisScheduler> it = ((AnalysisTaskList) list).iterator(); it.hasNext();) {
                AnalysisScheduler s = it.next();
                String name = s.getName();
                known.add(name);
                boolean on = options.getBoolean(name, false), wanted = on;
                if (args.length > 1)
                    wanted = switch (args[1]) {
                        case "only" -> on && listed.contains(name);
                        case "force" -> listed.contains(name);
                        case "without" -> on && !listed.contains(name);
                        default -> throw new IllegalArgumentException(args[1]);
                    };
                if (wanted != on) options.setBoolean(name, wanted);
                Analyzer a = (Analyzer) inner.get(s);
                report.append("{\"k\":\"an\",\"name\":" + ModelRecords.q(name) + ",\"default\":" + on + ",\"enabled\":" + wanted
                    + ",\"type\":" + ModelRecords.q(a.getAnalysisType().toString()) + ",\"priority\":" + a.getPriority().priority() + "}\n");
                if (trace != null) inner.set(s, new Wrap(a, trace));
            }
        for (String name : listed)
            if (!known.contains(name)) println("ModelPre: this program has no analyzer '" + name + "'");
        if (trace != null) {
            trace.out.write(report.toString());
            trace.mark("<loader>");
        }
    }
}
