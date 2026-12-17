// Read-only DDD URL provenance closure audit V22
// Ghidra 12.x - no program mutations, no emulation, no network or device I/O.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;
import java.io.File;
import java.io.PrintWriter;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

public class Export_DDD_URL_PROVENANCE_CLOSURE_AUDIT_V22 extends ghidra.app.script.GhidraScript {
    private PrintWriter out;
    private DecompInterface decomp;
    private final Map<String, Function> relevant = new LinkedHashMap<>();
    private final Set<String> seenRefs = new LinkedHashSet<>();

    private static final String[] TARGETS = {
        "003c60d0", "003c6700", "003c65a0", "003c68c0",
        "003c6ae0", "003c6e90", "003c8bd0", "003c9e80",
        "003bea10", "003bf810"
    };
    private static final String SINGLETON = "020a4d60";
    private static final int MAX_FUNCTIONS = 300;
    private static final int MAX_INSNS_PER_FUNCTION = 1200;

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File report = new File(desktop, "DDD_URL_PROVENANCE_CLOSURE_AUDIT_V22.txt");
        out = new PrintWriter(report, "UTF-8");
        try {
            header(report);
            decomp = new DecompInterface();
            decomp.setOptions(new DecompileOptions());
            decomp.openProgram(currentProgram);

            collectDirectCallers();
            collectSingletonXrefs();
            collectFunctionsWithUrlRelevantCalls();

            line("\n=== RELEVANT FUNCTION INVENTORY ===");
            line("Unique functions collected: " + relevant.size());
            for (Function f : relevant.values()) {
                if (monitor.isCancelled()) break;
                dumpFunction(f);
            }

            line("\n=== AUDIT CONCLUSION RULES ===");
            line("CONFIRMED: exact dataflow/alias identity is demonstrated by instruction and call arguments.");
            line("PLAUSIBLE: offset/value pattern is consistent but object identity or callee semantics are incomplete.");
            line("UNRESOLVED: indirect call/store/alias target cannot be resolved statically in this pass.");
            line("UNRELATED: matching offset/value belongs to a different object or service.");
            line("A missing hit in this bounded, reference-driven audit is NOT proof that no other writer exists.");
            line("No runtime state, network behavior, pairing, authentication, DRM, IOCTL, or firmware execution was tested.");
            line("\n=== END V22 ===");
        } finally {
            if (decomp != null) decomp.dispose();
            if (out != null) { out.flush(); out.close(); }
        }
        println("V22 concluída. Relatório: " + report.getAbsolutePath());
    }

    private void header(File report) {
        line("DDD URL PROVENANCE CLOSURE AUDIT V22");
        line("Program: " + currentProgram.getName());
        line("Executable format: " + currentProgram.getExecutableFormat());
        line("Language: " + currentProgram.getLanguageID());
        line("Image base: " + currentProgram.getImageBase());
        line("Report: " + report.getAbsolutePath());
        line("Scope: factory/config origin, singleton creation/getter/cleanup, URL field consumers, direct callers and singleton xrefs.");
        line("Method: read-only references, disassembly and decompilation of bounded relevant function set.");
        line("No program changes are performed.");
    }

    private void line(String s) { out.println(s); }

    private Address addr(String hex) {
        try { return toAddr(Long.parseUnsignedLong(hex, 16)); }
        catch (Exception e) { return null; }
    }

    private void add(Function f, String reason) {
        if (f == null) return;
        String key = f.getEntryPoint().toString();
        if (!relevant.containsKey(key) && relevant.size() < MAX_FUNCTIONS) {
            relevant.put(key, f);
            line("[COLLECT] " + key + " " + f.getName() + " reason=" + reason);
        }
    }

    private void collectDirectCallers() {
        line("\n=== DIRECT XREFS TO CORE FUNCTIONS ===");
        for (String target : TARGETS) {
            Address a = addr(target);
            if (a == null) continue;
            Function tf = getFunctionAt(a);
            line("\nTARGET " + a + " function=" + (tf == null ? "<no function>" : tf.getName()));
            if (tf != null) add(tf, "CORE_TARGET");
            Reference[] refs = getReferencesTo(a);
            line("XREF_COUNT=" + refs.length);
            for (Reference r : refs) {
                Function caller = getFunctionContaining(r.getFromAddress());
                line("  XREF from=" + r.getFromAddress() + " type=" + r.getReferenceType() +
                     " caller=" + (caller == null ? "<no function>" : caller.getName()));
                add(caller, "CALLER_OF_" + target);
            }
        }
    }

    private void collectSingletonXrefs() {
        Address a = addr(SINGLETON);
        line("\n=== SINGLETON GLOBAL XREFS " + a + " ===");
        if (a == null) return;
        Reference[] refs = getReferencesTo(a);
        line("XREF_COUNT=" + refs.length);
        for (Reference r : refs) {
            Function f = getFunctionContaining(r.getFromAddress());
            line("  GLOBAL_XREF from=" + r.getFromAddress() + " type=" + r.getReferenceType() +
                 " function=" + (f == null ? "<no function>" : f.getName()));
            add(f, "XREF_SINGLETON_GLOBAL");
        }
    }

    private void collectFunctionsWithUrlRelevantCalls() {
        line("\n=== FUNCTIONS REFERENCING STRING/CLIENT CORE ===");
        String[] targets = {"003c9e80", "003c8bd0", "003c6700", "003c65a0", "003c6ae0"};
        for (String target : targets) {
            Address a = addr(target);
            if (a == null) continue;
            for (Reference r : getReferencesTo(a)) {
                Function f = getFunctionContaining(r.getFromAddress());
                if (f != null) add(f, "URL_CORE_XREF_" + target);
            }
        }
    }

    private void dumpFunction(Function f) {
        line("\n\n################################################################");
        line("FUNCTION " + f.getName() + " ENTRY=" + f.getEntryPoint() +
             " BODY=" + f.getBody().getNumAddresses());
        line("################################################################");
        try {
            DecompileResults dr = decomp.decompileFunction(f, 45, monitor);
            if (dr != null && dr.decompileCompleted() && dr.getDecompiledFunction() != null) {
                line("--- DECOMPILATION ---");
                line(dr.getDecompiledFunction().getC());
            } else {
                line("--- DECOMPILATION UNAVAILABLE ---");
                line(dr == null ? "null result" : dr.getErrorMessage());
            }
        } catch (Exception e) {
            line("DECOMPILATION_ERROR " + e.toString());
        }

        line("--- DISASSEMBLY / OPERAND REVIEW ---");
        Listing listing = currentProgram.getListing();
        int count = 0;
        for (Instruction ins : listing.getInstructions(f.getBody(), true)) {
            if (monitor.isCancelled()) break;
            if (count++ >= MAX_INSNS_PER_FUNCTION) {
                line("[TRUNCATED] instruction cap " + MAX_INSNS_PER_FUNCTION);
                break;
            }
            String s = ins.toString();
            boolean interesting = s.toLowerCase().contains("0x18") ||
                                  s.toLowerCase().contains("020a4d60") ||
                                  s.toLowerCase().contains("003c9e80") ||
                                  s.toLowerCase().contains("003c8bd0") ||
                                  s.toLowerCase().contains("call") ||
                                  s.toLowerCase().contains("mov") ||
                                  s.toLowerCase().contains("lea");
            if (!interesting) continue;
            line(ins.getAddress() + "  " + s);
            for (int op = 0; op < ins.getNumOperands(); op++) {
                Object[] objs = ins.getOpObjects(op);
                if (objs == null) continue;
                for (Object obj : objs) {
                    String v = String.valueOf(obj);
                    if (v.contains("020a4d60") || v.equalsIgnoreCase("0x18") ||
                        v.contains("003c9e80") || v.contains("003c8bd0")) {
                        line("    OPERAND[" + op + "]=" + v);
                    }
                }
            }
        }
        line("--- END FUNCTION ---");
    }
}