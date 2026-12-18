// Read-only DDD registration-response dataflow audit V31
// Ghidra 12.x. Static analysis only: no emulation, patching, network, device I/O,
// IOCTL invocation, pairing, unpairing, or firmware operations.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import java.io.File;
import java.io.PrintWriter;
import java.util.LinkedHashMap;
import java.util.Map;

public class Export_DDD_REGISTRATION_RESPONSE_DATAFLOW_AUDIT_V31 extends ghidra.app.script.GhidraScript {
    private PrintWriter out;
    private DecompInterface decomp;
    private final Map<String, Function> functions = new LinkedHashMap<>();

    private static final String[] TARGETS = {
        "00a8e1c0", // response IOCTL wrapper, 0xC0284403
        "003c6e90", // pairing coordinator
        "003c8bd0", // HTTP ServerRequest
        "003c7afc"  // response-validation call site reported by prior audit
    };
    private static final int MAX_FUNCTIONS = 80;
    private static final int MAX_INSNS = 1800;

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File report = new File(desktop, "DDD_REGISTRATION_RESPONSE_DATAFLOW_AUDIT_V31.txt");
        out = new PrintWriter(report, "UTF-8");
        try {
            header(report);
            decomp = new DecompInterface();
            decomp.setOptions(new DecompileOptions());
            decomp.openProgram(currentProgram);

            line("\n=== TARGETS AND DIRECT XREFS ===");
            for (String target : TARGETS) collectTarget(target);

            line("\n=== FUNCTION DUMPS ===");
            for (Function f : functions.values()) {
                if (monitor.isCancelled()) break;
                dumpFunction(f);
            }

            line("\n=== RESPONSE-DATAFLOW REVIEW CHECKLIST ===");
            line("1. Identify the HTTP response buffer pointer and actual received byte count.");
            line("2. Trace the exact response pointer and length passed at call site 003c7afc.");
            line("3. Confirm whether FUN_00a8e1c0 receives the same pointer or a copied/transformed buffer.");
            line("4. Record IOCTL 0xC0284403 descriptor fields: input pointer, declared length, output fields.");
            line("5. Trace the IOCTL return value and any returned status/length to the pairing caller.");
            line("6. Identify the branch taken on IOCTL success/failure and any subsequent status refresh.");
            line("7. Distinguish HTTP 2xx acceptance from driver validation and persistent paired state.");
            line("8. Do not infer cryptographic validity, server acceptance, or persistent storage from call shape alone.");
            line("\n=== SAFETY / SCOPE ===");
            line("Read-only static analysis of the currently loaded program.");
            line("Do not execute IOCTLs. Do not inspect or invoke delete/unpair IOCTL 0xC0284404.");
            line("No token extraction, authentication bypass, signature forgery, state modification, or firmware operation.");
            line("\n=== END V31 ===");
        } finally {
            if (decomp != null) decomp.dispose();
            if (out != null) { out.flush(); out.close(); }
        }
        println("V31 concluída. Relatório: " + report.getAbsolutePath());
    }

    private void header(File report) {
        line("DDD REGISTRATION RESPONSE DATAFLOW AUDIT V31");
        line("Program: " + currentProgram.getName());
        line("Format: " + currentProgram.getExecutableFormat());
        line("Language: " + currentProgram.getLanguageID());
        line("Image base: " + currentProgram.getImageBase());
        line("Report: " + report.getAbsolutePath());
        line("Scope: HTTP response buffer -> response-validation call site -> SBL IOCTL 0xC0284403 -> caller result handling.");
        line("Method: bounded static decompilation, disassembly, direct xrefs and call-site review.");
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

    private void collectTarget(String hex) {
        Address a = addr(hex);
        line("\nTARGET 0x" + hex + " resolved=" + a);
        if (a == null) return;
        Function f = getFunctionAt(a);
        if (f == null) f = getFunctionContaining(a);
        if (f != null) add(f, "TARGET_" + hex);
        Reference[] refs = getReferencesTo(a);
        line("XREF_COUNT=" + refs.length);
        for (Reference r : refs) {
            Function caller = getFunctionContaining(r.getFromAddress());
            line("  XREF from=" + r.getFromAddress() + " type=" + r.getReferenceType() +
                 " caller=" + (caller == null ? "<none>" : caller.getName()));
            add(caller, "CALLER_OF_" + hex);
        }
    }

    private void dumpFunction(Function f) {
        line("\n\n============================================================");
        line("FUNCTION " + f.getName() + " ENTRY=" + f.getEntryPoint() + " BODY=" + f.getBody());
        try {
            DecompileResults dr = decomp.decompileFunction(f, 60, monitor);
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
        Listing listing = currentProgram.getListing();
        int count = 0;
        for (Instruction ins : listing.getInstructions(f.getBody(), true)) {
            if (monitor.isCancelled()) break;
            if (count++ >= MAX_INSNS) {
                line("[TRUNCATED] instruction cap " + MAX_INSNS);
                break;
            }
            line(ins.getAddress() + "  " + ins.toString());
        }
        line("--- ENTRY XREFS ---");
        Reference[] refs = getReferencesTo(f.getEntryPoint());
        for (Reference r : refs) {
            Function caller = getFunctionContaining(r.getFromAddress());
            line("  from=" + r.getFromAddress() + " type=" + r.getReferenceType() +
                 " caller=" + (caller == null ? "<none>" : caller.getName()));
        }
    }
}
