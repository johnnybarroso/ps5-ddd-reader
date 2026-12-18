// Read-only DDD registration response dataflow audit V32
// Ghidra 12.x. Static analysis only. No device I/O, IOCTL execution, pairing,
// unpairing, network activity, token extraction, patching, or firmware operations.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.RefType;
import java.io.File;
import java.io.PrintWriter;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.LinkedHashSet;

public class Export_DDD_REGISTRATION_RESPONSE_DATAFLOW_AUDIT_V32 extends ghidra.app.script.GhidraScript {
    private PrintWriter out;
    private DecompInterface decomp;
    private final Map<String, Function> functions = new LinkedHashMap<>();
    private final Set<String> dumped = new LinkedHashSet<>();
    private static final int MAX_FUNCTIONS = 45;
    private static final int MAX_INSNS_PER_FUNCTION = 2400;
    private static final int CALLSITE_RADIUS = 0x90;
    private static final String[] TARGETS = {
        "003c7afc", // response-validation call instruction address from V31
        "00a8e1c0", // response IOCTL wrapper
        "003c8bd0", // HTTP ServerRequest
        "003c6e90", // Pairing coordinator
        "003bea10"  // pairing sync caller
    };

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File report = new File(desktop, "DDD_REGISTRATION_RESPONSE_DATAFLOW_AUDIT_V32.txt");
        out = new PrintWriter(report, "UTF-8");
        try {
            header(report);
            decomp = new DecompInterface();
            decomp.setOptions(new DecompileOptions());
            decomp.openProgram(currentProgram);

            line("\n=== TARGET RESOLUTION: FUNCTION CONTAINMENT AND XREFS ===");
            for (String target : TARGETS) resolveTarget(target);

            line("\n=== CALLSITE 0x003C7AFC: INSTRUCTION WINDOW AND ARGUMENT SETUP ===");
            dumpCallsiteWindow("003c7afc", CALLSITE_RADIUS);

            line("\n=== CALLSITE 0x003C799C: HTTP REQUEST CALLSITE AND ARGUMENT SETUP ===");
            dumpCallsiteWindow("003c799c", CALLSITE_RADIUS);

            line("\n=== TARGETED FUNCTION DECOMPILATION AND DISASSEMBLY ===");
            for (Function f : functions.values()) {
                if (monitor.isCancelled()) break;
                dumpFunction(f);
            }

            line("\n=== CALL / DATA REFERENCE CROSS-CHECK ===");
            crossCheckFunctionCalls();

            line("\n=== V32 FINDINGS CHECKLIST ===");
            line("A. Identify the actual containing function for call instruction 0x003c7afc.");
            line("B. Record the machine-level argument setup immediately before the call to FUN_00a8e1c0.");
            line("C. Compare the pointer argument with the response-buffer argument and response-read destination in FUN_003c8bd0.");
            line("D. Determine whether an intervening copy, offset, structure member, or transformation is visible in the caller.");
            line("E. Record the HTTP read result variable, destination pointer, requested capacity, and actual returned byte count.");
            line("F. Record the 0xC0284403 wrapper return path and the value propagated to its caller.");
            line("G. Trace any visible caller branch, status refresh, and paired-state check; distinguish status query from persistent-state proof.");
            line("H. Explicitly mark unresolved dataflow if compiler register/stack propagation prevents a defensible conclusion.");
            line("\n=== LIMITATIONS ===");
            line("Static SceShellCore analysis cannot reveal opaque /dev/ddd driver internals or prove cryptographic acceptance, server-side acceptance, or persistent storage.");
            line("A 2xx HTTP status is not equivalent to successful driver validation or a paired state.");
            line("No runtime values, actual response bytes, private tokens, or cryptographic material are collected.");
            line("\n=== SAFETY / SCOPE ===");
            line("Read-only static analysis of the currently loaded program.");
            line("No IOCTL is executed. IOCTL 0xC0284404 (delete/unpair) is not analyzed or invoked.");
            line("No token extraction, authentication bypass, signature forgery, state modification, network operation, or firmware operation.");
            line("\n=== END V32 ===");
        } finally {
            if (decomp != null) decomp.dispose();
            if (out != null) { out.flush(); out.close(); }
        }
        println("V32 concluída. Relatório: " + report.getAbsolutePath());
    }

    private void header(File report) {
        line("DDD REGISTRATION RESPONSE DATAFLOW AUDIT V32");
        line("Program: " + currentProgram.getName());
        line("Format: " + currentProgram.getExecutableFormat());
        line("Language: " + currentProgram.getLanguageID());
        line("Image base: " + currentProgram.getImageBase());
        line("Report: " + report.getAbsolutePath());
        line("Scope: exact caller of response-validation callsite 003c7afc; HTTP response destination/length; IOCTL 0xC0284403 argument and return propagation.");
        line("Method: bounded static decompilation, instruction windows, direct references, call-site argument setup.");
        line("No program or device state is modified.");
    }

    private void line(String s) { out.println(s); }

    private Address addr(String hex) {
        try { return toAddr(Long.parseUnsignedLong(hex, 16)); }
        catch (Exception e) { return null; }
    }

    private void add(Function f, String reason) {
        if (f == null) return;
        String key = f.getEntryPoint().toString();
        if (!functions.containsKey(key) && functions.size() < MAX_FUNCTIONS) {
            functions.put(key, f);
            line("[COLLECT] " + key + " " + f.getName() + " reason=" + reason);
        }
    }

    private void resolveTarget(String hex) {
        Address a = addr(hex);
        line("\nTARGET 0x" + hex + " resolved=" + a);
        if (a == null) return;
        Function exact = getFunctionAt(a);
        Function containing = getFunctionContaining(a);
        line("FUNCTION_AT=" + (exact == null ? "<none>" : exact.getName() + "@" + exact.getEntryPoint()));
        line("FUNCTION_CONTAINING=" + (containing == null ? "<none>" : containing.getName() + "@" + containing.getEntryPoint()));
        add(exact, "EXACT_TARGET_" + hex);
        add(containing, "CONTAINING_TARGET_" + hex);
        Reference[] refs = getReferencesTo(a);
        line("XREF_COUNT=" + refs.length);
        for (Reference r : refs) {
            Function caller = getFunctionContaining(r.getFromAddress());
            line("  XREF from=" + r.getFromAddress() + " type=" + r.getReferenceType() +
                 " caller=" + (caller == null ? "<none>" : caller.getName() + "@" + caller.getEntryPoint()));
            add(caller, "XREF_CALLER_" + hex);
        }
        if (containing != null) {
            ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(containing.getEntryPoint());
            while (it.hasNext()) {
                Reference r = it.next();
                Function caller = getFunctionContaining(r.getFromAddress());
                line("  CONTAINING_FUNCTION_XREF from=" + r.getFromAddress() +
                     " caller=" + (caller == null ? "<none>" : caller.getName()));
                add(caller, "CALLER_OF_CONTAINING_" + hex);
            }
        }
    }

    private void dumpCallsiteWindow(String hex, int radius) {
        Address a = addr(hex);
        if (a == null) { line("INVALID_ADDRESS " + hex); return; }
        Listing listing = currentProgram.getListing();
        Address start = a.subtract(radius);
        Address end = a.add(radius);
        AddressSet set = new AddressSet(start, end);
        line("ANCHOR=" + a + " RANGE=" + start + ".." + end);
        Instruction exact = listing.getInstructionAt(a);
        line("INSTRUCTION_AT_ANCHOR=" + (exact == null ? "<none>" : exact.toString()));
        Function containing = getFunctionContaining(a);
        line("CONTAINING_FUNCTION=" + (containing == null ? "<none>" : containing.getName() + "@" + containing.getEntryPoint()));
        int n = 0;
        for (Instruction ins : listing.getInstructions(set, true)) {
            if (monitor.isCancelled()) break;
            line(ins.getAddress() + "  " + ins.toString());
            if (ins.getFlowType().isCall()) {
                line("    [CALL] flow=" + ins.getFlowType());
                for (Reference ref : ins.getReferencesFrom()) {
                    line("      REF_TO=" + ref.getToAddress() + " type=" + ref.getReferenceType());
                    Function callee = getFunctionAt(ref.getToAddress());
                    if (callee == null) callee = getFunctionContaining(ref.getToAddress());
                    if (callee != null) add(callee, "CALLEE_FROM_WINDOW_" + hex);
                }
            }
            if (++n > 700) { line("[WINDOW TRUNCATED] 700 instructions"); break; }
        }
    }

    private void dumpFunction(Function f) {
        String key = f.getEntryPoint().toString();
        if (!dumped.add(key)) return;
        line("\n\n============================================================");
        line("FUNCTION " + f.getName() + " ENTRY=" + f.getEntryPoint() + " BODY=" + f.getBody());
        try {
            DecompileResults dr = decomp.decompileFunction(f, 90, monitor);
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

        line("--- DISASSEMBLY ---");
        int count = 0;
        for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
            if (monitor.isCancelled()) break;
            if (count++ >= MAX_INSNS_PER_FUNCTION) {
                line("[TRUNCATED] instruction cap " + MAX_INSNS_PER_FUNCTION);
                break;
            }
            line(ins.getAddress() + "  " + ins.toString());
            if (ins.getFlowType().isCall()) {
                for (Reference ref : ins.getReferencesFrom()) {
                    line("    CALL_REF -> " + ref.getToAddress() + " [" + ref.getReferenceType() + "]");
                }
            }
        }
        line("--- ENTRY XREFS ---");
        ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        while (refs.hasNext()) {
            Reference r = refs.next();
            Function caller = getFunctionContaining(r.getFromAddress());
            line("  from=" + r.getFromAddress() + " type=" + r.getReferenceType() +
                 " caller=" + (caller == null ? "<none>" : caller.getName() + "@" + caller.getEntryPoint()));
        }
    }

    private void crossCheckFunctionCalls() {
        for (Function f : functions.values()) {
            if (monitor.isCancelled()) break;
            line("\nFUNCTION_CALL_MAP " + f.getName() + " ENTRY=" + f.getEntryPoint());
            int n = 0;
            for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                if (ins.getFlowType().isCall()) {
                    for (Reference ref : ins.getReferencesFrom()) {
                        Function callee = getFunctionAt(ref.getToAddress());
                        if (callee == null) callee = getFunctionContaining(ref.getToAddress());
                        line("  " + ins.getAddress() + " -> " + ref.getToAddress() +
                             " callee=" + (callee == null ? "<unresolved>" : callee.getName()));
                        if (++n >= 250) { line("  [CALL MAP TRUNCATED]"); break; }
                    }
                }
                if (n >= 250) break;
            }
        }
    }
}
