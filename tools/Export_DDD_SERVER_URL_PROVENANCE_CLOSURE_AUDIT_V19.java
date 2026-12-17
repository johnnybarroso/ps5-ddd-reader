// Export_DDD_SERVER_URL_PROVENANCE_CLOSURE_AUDIT_V19.java
// Ghidra 12.x - static/read-only audit. No target execution, network, IOCTL or writes.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.data.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

public class Export_DDD_SERVER_URL_PROVENANCE_CLOSURE_AUDIT_V19 extends GhidraScript {
    private PrintWriter out;
    private DecompInterface decomp;
    private Set<String> dumped = new LinkedHashSet<>();
    private Set<Function> targets = new LinkedHashSet<>();
    private Set<Function> callers = new LinkedHashSet<>();

    @Override public void run() throws Exception {
        String stamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss"));
        String home = System.getProperty("user.home");
        File desktop = new File(home, "Desktop");
        File dir = desktop.isDirectory() ? desktop : new File(home);
        File report = new File(dir, "DDD_SERVER_URL_PROVENANCE_CLOSURE_AUDIT_V19_" + stamp + ".txt");
        out = new PrintWriter(new OutputStreamWriter(new FileOutputStream(report), StandardCharsets.UTF_8));
        decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        try {
            header("DDD SERVER_URL PROVENANCE CLOSURE AUDIT V19");
            line("Program: " + currentProgram.getName());
            line("Language: " + currentProgram.getLanguageID());
            line("Image base: " + currentProgram.getImageBase());
            line("Date: " + stamp);
            line("MODE: STATIC / READ-ONLY");
            line("No target execution, network, IOCTL, firmware modification, memory write, pairing/unpairing action, authentication action, or endpoint substitution.");
            line("Goal: resolve V18 gaps by address-based inspection of 0x00607F50, 0x008460A0 and 0x003C79A0 region; inspect SERVER_URL/NET_FILE_PATH construction and candidate URL writers.");
            line("Limitations: no full alias/points-to analysis, symbolic execution, or proof of absence of all writers.");

            section("1. ADDRESS-BASED FUNCTION RESOLUTION");
            inspectAddress("0x00607F50", 1800);
            inspectAddress("0x008460A0", 1800);
            inspectAddress("0x003C79A0", 1800);
            inspectAddress("0x003C79BD", 120);

            section("2. EXACT STRING AND CONFIGURATION DATA");
            String[] needles = {"SERVER_URL","NET_FILE_PATH","m_config.SERVER_URL","ServerRequest",
                "ps5.np.playstation.net/api/devices/v1/drive/pair",
                ".playstation.net/api/devices/v1/drive/pair"};
            int matches = 0;
            Listing listing = currentProgram.getListing();
            for (Data d : listing.getDefinedData(true)) {
                monitor.checkCancelled();
                Object value = d.getValue();
                if (value == null) continue;
                String s = String.valueOf(value);
                for (String needle : needles) if (s.contains(needle)) {
                    matches++;
                    line("DATA MATCH [" + needle + "] @ " + d.getAddress() +
                        " datatype=" + d.getDataType().getName() + " value=" + printable(s));
                    dumpRefs(d.getAddress(), 500);
                    break;
                }
            }
            line("Total matching defined-data items: " + matches);

            section("3. XREFS TO CONFIG / DDD CORE SYMBOLS");
            String[] symbols = {"FUN_003c60d0","FUN_003c65a0","FUN_003c6700","FUN_003c68c0",
                "FUN_003c6ae0","FUN_003c6e90","FUN_003c8bd0","FUN_003c9e80",
                "FUN_003bea10","FUN_003bf810"};
            for (String name : symbols) {
                Function f = findFunction(name);
                if (f != null) {
                    line("SYMBOL " + name + " @ " + f.getEntryPoint());
                    dumpRefs(f.getEntryPoint(), 500);
                } else line("SYMBOL NOT FOUND BY NAME: " + name);
            }

            section("4. CALLERS OF ADDRESS-RESOLVED AND CORE FUNCTIONS");
            for (Function f : new ArrayList<>(targets)) collectCallers(f);
            for (String name : symbols) {
                Function f = findFunction(name);
                if (f != null) collectCallers(f);
            }
            for (Function f : callers) dumpFunction(f, true, 1400);

            section("5. CANDIDATE URL-FIELD WRITES IN RESOLVED FUNCTIONS AND CALLERS");
            line("Candidate client URL object is client+0x18 based on prior V14-V18 static callsite analysis.");
            line("This scan reports instructions mentioning displacement 0x18, string copy/move helpers, or singleton global; each candidate requires object-layout and dataflow validation.");
            Set<Function> scan = new LinkedHashSet<>(targets);
            scan.addAll(callers);
            for (Function f : scan) scanCandidateInstructions(f);

            section("6. REGION / FUNCTION BOUNDARY CHECKS");
            line("The 0x003C79A0 and 0x003C79BD locations are inspected independently. A reference inside an undefined-function region is not automatically assigned to the nearest named function.");
            dumpInstructionWindow(toAddr("003C79A0"), 24, 48);
            dumpInstructionWindow(toAddr("003C79BD"), 12, 24);
            line("Defined function containing 0x003C79A0: " + functionNameAt(toAddr("003C79A0")));
            line("Defined function containing 0x003C79BD: " + functionNameAt(toAddr("003C79BD")));

            section("7. INTERPRETATION CHECKLIST");
            line("A. Distinguish the HID config object from the DDD client config; matching field names or log strings do not prove shared layout or data ownership.");
            line("B. For each SERVER_URL/NET_FILE_PATH reference, record the containing function, data xrefs, caller chain and actual destination object before calling it a writer.");
            line("C. Distinguish a write to client+0x18 (std::string object) from writes to the string's internal representation, stack locals, or another object's offset 0x18.");
            line("D. The HTTP request callsite and the URL's runtime contents are separate questions.");
            line("E. No candidate found in this bounded scan is not proof that no writer exists elsewhere; indirect calls, callbacks, vtables and library code may remain unresolved.");
            line("F. Endpoint literals without XREFs remain unconnected to the DDD request path unless additional static evidence establishes that relationship.");
            line("END OF REPORT");
        } finally {
            if (decomp != null) decomp.dispose();
            out.flush(); out.close();
        }
        println("V19 report written: " + report.getAbsolutePath());
    }

    private Function findFunction(String name) {
        for (Function f : currentProgram.getFunctionManager().getFunctions(true))
            if (f.getName().equals(name)) return f;
        return null;
    }
    private String functionNameAt(Address a) {
        Function f = getFunctionContaining(a);
        return f == null ? "<no function>" : f.getName() + " @ " + f.getEntryPoint();
    }
    private void inspectAddress(String hex, int cap) throws Exception {
        Address a = toAddr(hex);
        line(""); line("ADDRESS " + a + " containing=" + functionNameAt(a));
        Function f = getFunctionContaining(a);
        if (f != null) {
            targets.add(f);
            dumpFunction(f, true, cap);
        } else {
            line("No function boundary at address; raw instruction window follows.");
            dumpInstructionWindow(a, 30, 60);
            Instruction ins = currentProgram.getListing().getInstructionAt(a);
            if (ins == null) ins = currentProgram.getListing().getInstructionContaining(a);
            if (ins != null) {
                Function next = getFunctionContaining(ins.getAddress());
                if (next != null) targets.add(next);
            }
        }
        dumpRefs(a, 500);
    }
    private void dumpFunction(Function f, boolean withDecomp, int cap) throws Exception {
        String key = f.getEntryPoint().toString();
        if (!dumped.add(key)) return;
        line(""); line("FUNCTION " + f.getName() + " @ " + f.getEntryPoint() + " body=" + f.getBody());
        line("Signature: " + f.getSignature());
        if (withDecomp) {
            DecompileResults r = decomp.decompileFunction(f, 90, monitor);
            if (r != null && r.decompileCompleted() && r.getDecompiledFunction() != null) {
                line("-- DECOMPILATION --"); line(r.getDecompiledFunction().getC());
            } else line("DECOMPILATION FAILED: " + (r == null ? "null" : r.getErrorMessage()));
        }
        line("-- DISASSEMBLY --");
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        int n = 0;
        while (it.hasNext() && n < cap) {
            monitor.checkCancelled();
            Instruction ins = it.next(); line(ins.getAddress() + "  " + ins); n++;
        }
        if (it.hasNext()) line("[instruction output capped at " + cap + "]");
    }
    private void collectCallers(Function f) throws Exception {
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        while (it.hasNext()) {
            monitor.checkCancelled();
            Reference r = it.next();
            Function caller = getFunctionContaining(r.getFromAddress());
            if (caller != null && caller != f) callers.add(caller);
        }
    }
    private void dumpRefs(Address a, int cap) throws Exception {
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(a);
        int n = 0;
        while (it.hasNext() && n < cap) {
            monitor.checkCancelled();
            Reference r = it.next();
            Function f = getFunctionContaining(r.getFromAddress());
            line("XREF to " + a + " from=" + r.getFromAddress() + " type=" + r.getReferenceType() +
                " function=" + (f == null ? "<no function>" : f.getName() + "@" + f.getEntryPoint()));
            dumpInstructionWindow(r.getFromAddress(), 8, 12);
            n++;
        }
        if (n == 0) line("[no XREFs]");
        if (n >= cap) line("[XREF cap reached]");
    }
    private void dumpInstructionWindow(Address at, int before, int after) throws Exception {
        Listing l = currentProgram.getListing();
        Instruction c = l.getInstructionAt(at);
        if (c == null) c = l.getInstructionContaining(at);
        if (c == null) { line("[no instruction at " + at + "]"); return; }
        Instruction start = c;
        for (int i=0; i<before; i++) {
            Instruction p = l.getInstructionBefore(start.getAddress());
            if (p == null) break; start = p;
        }
        Instruction cur = start;
        for (int i=0; cur != null && i<before+after+1; i++) {
            line("  " + cur.getAddress() + "  " + cur);
            cur = l.getInstructionAfter(cur.getAddress());
        }
    }
    private void scanCandidateInstructions(Function f) throws Exception {
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        int n = 0;
        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction ins = it.next();
            String s = ins.toString().toLowerCase();
            if (s.contains("0x18") || s.contains("20a4d60") || s.contains("20a4d68") ||
                s.contains("strcpy") || s.contains("basic_string") || s.contains("memcpy")) {
                line("CANDIDATE " + f.getName() + " " + ins.getAddress() + "  " + ins);
                dumpInstructionWindow(ins.getAddress(), 3, 5);
                if (++n >= 350) { line("[candidate cap per function: 350]"); break; }
            }
        }
    }
    private String printable(String s) {
        return s.replace("\n","\\n").replace("\r","\\r").replace("\t","\\t");
    }
    private void header(String s) { line("============================================================"); line(s); line("============================================================"); }
    private void section(String s) { line(""); header(s); }
    private void line(String s) { out.println(s); }
}