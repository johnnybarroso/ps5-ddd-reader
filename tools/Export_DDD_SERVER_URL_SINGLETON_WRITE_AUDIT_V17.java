// Export_DDD_SERVER_URL_SINGLETON_WRITE_AUDIT_V17.java
// Ghidra 12.x script — static/read-only audit only.
// Exports decompilation, disassembly, XREFs and bounded call-site contexts.
// Does NOT execute target code, perform network I/O, write target memory,
// invoke IOCTLs, or modify firmware/pairing state.

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.lang.Register;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

public class Export_DDD_SERVER_URL_SINGLETON_WRITE_AUDIT_V17 extends GhidraScript {
    private PrintWriter out;
    private DecompInterface decomp;
    private final String[] TARGETS = {
        "FUN_003c65a0", "FUN_003c6700", "FUN_003c68c0",
        "FUN_003c6ae0", "FUN_003c6e90", "FUN_003c9e80",
        "FUN_003bea10", "FUN_003bf810"
    };
    private final long SINGLETON = 0x020a4d60L;
    private final long URL_CALL = 0x003c799cL;
    private final long URL_FIELD_OFFSET = 0x18L;

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        String stamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss"));
        File report = new File(desktop, "DDD_SERVER_URL_SINGLETON_WRITE_AUDIT_V17_" + stamp + ".txt");
        out = new PrintWriter(new OutputStreamWriter(new FileOutputStream(report), StandardCharsets.UTF_8));
        decomp = new DecompInterface();
        decomp.toggleCCode(true);
        decomp.toggleSyntaxTree(true);
        decomp.setSimplificationStyle("decompile");
        if (!decomp.openProgram(currentProgram)) throw new Exception("Decompiler could not open current program.");

        try {
            header("DDD SERVER_URL / SINGLETON WRITE AUDIT V17");
            line("Program: " + currentProgram.getName());
            line("Executable: " + currentProgram.getExecutablePath());
            line("Generated: " + stamp);
            line("Scope: static analysis only; no target execution, network, IOCTL, firmware or memory writes.");
            line("Questions: singleton getter return; URL field provenance; bounded writes/callers in relevant lifecycle.");
            line("");

            for (String name : TARGETS) {
                monitor.checkCancelled();
                Function f = findFunction(name);
                section("FUNCTION " + name);
                if (f == null) { line("NOT FOUND by exact name."); continue; }
                dumpFunction(f);
            }

            section("SINGLETON GLOBAL XREFS: DAT_020a4d60");
            Address singleton = toAddr(SINGLETON);
            line("Address: " + singleton);
            ReferenceIterator globals = currentProgram.getReferenceManager().getReferencesTo(singleton);
            int n = 0;
            while (globals.hasNext()) {
                monitor.checkCancelled();
                Reference r = globals.next();
                line("XREF " + (++n) + " from " + r.getFromAddress() + " type=" + r.getReferenceType()
                    + " operand=" + r.getOperandIndex());
                dumpContext(r.getFromAddress(), 8, 8);
            }
            if (n == 0) line("No direct references found.");

            section("URL HTTP CALLSITE CONTEXT: 0x003c799c");
            dumpContext(toAddr(URL_CALL), 18, 18);
            line("Expected pattern to verify manually: RSI = RBX + 0x18; RDI = RBX; CALL FUN_003c8bd0.");

            section("DIRECT XREFS TO RELEVANT FUNCTIONS");
            for (String name : TARGETS) {
                monitor.checkCancelled();
                Function f = findFunction(name);
                if (f == null) continue;
                line("-- " + name + " @ " + f.getEntryPoint());
                ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
                int count = 0;
                while (it.hasNext()) {
                    Reference r = it.next();
                    line("  caller ref " + (++count) + ": " + r.getFromAddress() + " " + r.getReferenceType());
                    dumpContext(r.getFromAddress(), 6, 6);
                }
                if (count == 0) line("  no direct XREFs");
            }

            section("BOUNDED FIELD-WRITE CANDIDATE SCAN");
            line("This is a heuristic scan of instructions inside the listed functions and their direct callers.");
            line("It is NOT a complete alias/dataflow proof. Candidates include memory writes with displacement 0x18,");
            line("or accesses to singleton/global followed by pointer-relative stores.");
            Set<Function> scan = new LinkedHashSet<>();
            for (String name : TARGETS) {
                Function f = findFunction(name);
                if (f != null) {
                    scan.add(f);
                    addDirectCallers(f, scan);
                }
            }
            int total = 0;
            for (Function f : scan) {
                monitor.checkCancelled();
                line("-- SCAN " + f.getName() + " @ " + f.getEntryPoint());
                Listing listing = currentProgram.getListing();
                InstructionIterator ii = listing.getInstructions(f.getBody(), true);
                while (ii.hasNext()) {
                    monitor.checkCancelled();
                    Instruction ins = ii.next();
                    String s = ins.toString().toLowerCase(Locale.ROOT);
                    boolean disp18 = s.contains("+0x18") || s.contains("0x18(") || s.contains("[") && s.contains("18");
                    boolean memWrite = ins.getFlowType().isTerminal() == false &&
                        (s.startsWith("mov ") || s.startsWith("lea ") || s.startsWith("stos") ||
                         s.startsWith("xchg ") || s.startsWith("cmpxchg") || s.startsWith("movaps") ||
                         s.startsWith("movups") || s.startsWith("movdqu") || s.startsWith("movq "));
                    boolean globalMention = s.contains("20a4d60");
                    if ((disp18 && memWrite) || globalMention) {
                        line("CANDIDATE " + ins.getAddress() + ": " + ins);
                        dumpContext(ins.getAddress(), 3, 3);
                        total++;
                    }
                }
            }
            line("Candidate count: " + total);
            line("Interpretation warning: disassembly text matching is not proof of a write to the live client object's SERVER_URL.");
            line("A definitive negative requires complete pointer/alias analysis, including indirect calls and external code.");

            section("SUMMARY CHECKLIST FOR MANUAL REVIEW");
            line("1. Does FUN_003c65a0 load DAT_020a4d60 and return that exact pointer?");
            line("2. Does FUN_003c6700 copy config only when DAT_020a4d60 == 0?");
            line("3. Does FUN_003c68c0 or any caller write client+0x18 or the std::string internals?");
            line("4. Does FUN_003c6ae0 only destroy/clear the field, or also mutate it?");
            line("5. Are there additional callers/indirect writers not included in this bounded scan?");
            line("6. Distinguish direct evidence, compiler/decompiler interpretation and unresolved hypotheses.");
            line("");
            line("END OF V17 REPORT");
        } finally {
            if (decomp != null) decomp.dispose();
            if (out != null) { out.flush(); out.close(); }
        }
        println("V17 report written: " + report.getAbsolutePath());
    }

    private Function findFunction(String name) {
        for (Function f : currentProgram.getFunctionManager().getFunctions(true))
            if (f.getName().equals(name)) return f;
        return null;
    }

    private void dumpFunction(Function f) throws Exception {
        line("Entry: " + f.getEntryPoint());
        line("Body: " + f.getBody());
        line("Signature: " + f.getSignature());
        line("Calling convention: " + f.getCallingConventionName());
        line("-- DECOMPILATION --");
        DecompileResults dr = decomp.decompileFunction(f, 60, monitor);
        if (dr != null && dr.decompileCompleted() && dr.getDecompiledFunction() != null)
            line(dr.getDecompiledFunction().getC());
        else line("DECOMPILER ERROR: " + (dr == null ? "null result" : dr.getErrorMessage()));
        line("-- DISASSEMBLY --");
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction ins = it.next();
            line(ins.getAddress() + "  " + ins);
        }
        line("-- REFERENCES TO FUNCTION --");
        ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        int c = 0;
        while (refs.hasNext()) {
            Reference r = refs.next();
            line("XREF " + (++c) + " " + r.getFromAddress() + " " + r.getReferenceType());
        }
        line("");
    }

    private void addDirectCallers(Function target, Set<Function> set) {
        ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(target.getEntryPoint());
        while (refs.hasNext()) {
            Reference r = refs.next();
            Function caller = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress());
            if (caller != null) set.add(caller);
        }
    }

    private void dumpContext(Address at, int before, int after) {
        Listing listing = currentProgram.getListing();
        Instruction center = listing.getInstructionAt(at);
        if (center == null) center = listing.getInstructionContaining(at);
        if (center == null) { line("No instruction at " + at); return; }
        Instruction cur = center;
        for (int i = 0; i < before; i++) {
            Instruction p = listing.getInstructionBefore(cur.getAddress());
            if (p == null) break;
            cur = p;
        }
        for (int i = 0; i < before + after + 1 && cur != null; i++) {
            line("  " + cur.getAddress() + "  " + cur);
            cur = listing.getInstructionAfter(cur.getAddress());
        }
    }

    private void header(String s) { line("============================================================"); line(s); line("============================================================"); }
    private void section(String s) { line(""); line("################ " + s + " ################"); }
    private void line(String s) { out.println(s == null ? "null" : s); }
}
