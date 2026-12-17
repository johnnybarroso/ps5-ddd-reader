// Export_DDD_CONFIG_PROVENANCE_CLOSURE_AUDIT_V18.java
// Ghidra 12.x - static/read-only audit. No target execution, network, IOCTL or writes.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.data.*;
import ghidra.util.task.TaskMonitor;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

public class Export_DDD_CONFIG_PROVENANCE_CLOSURE_AUDIT_V18 extends GhidraScript {
    private PrintWriter out;
    private DecompInterface decomp;
    private Set<String> dumped = new LinkedHashSet<>();
    private Set<String> targets = new LinkedHashSet<>();

    @Override
    public void run() throws Exception {
        String stamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd_HHmmss"));
        String home = System.getProperty("user.home");
        File desktop = new File(home, "Desktop");
        File dir = desktop.isDirectory() ? desktop : new File(home);
        File report = new File(dir, "DDD_CONFIG_PROVENANCE_CLOSURE_AUDIT_V18_" + stamp + ".txt");
        out = new PrintWriter(new OutputStreamWriter(new FileOutputStream(report), StandardCharsets.UTF_8));
        decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        try {
            header("DDD CONFIG PROVENANCE CLOSURE AUDIT V18");
            line("Program: " + currentProgram.getName());
            line("Language: " + currentProgram.getLanguageID());
            line("Image base: " + currentProgram.getImageBase());
            line("Date: " + stamp);
            line("MODE: STATIC / READ-ONLY");
            line("No target code execution, network, IOCTL, firmware modification, memory write, pairing action, or authentication action.");
            line("Scope: configuration source, SERVER_URL/NET_FILE_PATH references, singleton lifecycle, URL field writers, direct/indirect call edges.");
            line("Limitations: this is not whole-program alias analysis, symbolic execution, complete points-to analysis, or proof of absence of writers.");

            String[] names = {
                "FUN_003c60d0","FUN_003c65a0","FUN_003c6700","FUN_003c68c0",
                "FUN_003c6ae0","FUN_003c6e90","FUN_003c79a0","FUN_003c8bd0",
                "FUN_003c9e80","FUN_003bea10","FUN_003bf810","FUN_00607F50",
                "FUN_008460A0"
            };
            for (String n : names) {
                Function f = findFunction(n);
                if (f != null) targets.add(f.getEntryPoint().toString());
            }

            section("1. CORE FUNCTION BODIES");
            for (String n : names) {
                Function f = findFunction(n);
                if (f != null) dumpFunction(f, true);
                else line("NOT FOUND BY NAME: " + n);
            }

            section("2. GLOBAL SINGLETON REFERENCES");
            dumpDataXrefs("DAT_020a4d60", "020a4d60");
            dumpDataXrefs("DAT_020a4d68", "020a4d68");

            section("3. STRING / CONFIG LABEL SEARCH");
            String[] needles = {"SERVER_URL","NET_FILE_PATH","m_config.SERVER_URL","ServerRequest",
                "ps5.np.playstation.net/api/devices/v1/drive/pair",
                ".playstation.net/api/devices/v1/drive/pair"};
            List<Data> matched = new ArrayList<>();
            Listing listing = currentProgram.getListing();
            for (Data d : listing.getDefinedData(true)) {
                monitor.checkCancelled();
                Object v = d.getValue();
                String s = v == null ? null : String.valueOf(v);
                if (s == null) continue;
                for (String needle : needles) {
                    if (s.contains(needle)) {
                        matched.add(d);
                        line("MATCH [" + needle + "] @ " + d.getAddress() + " type=" +
                            d.getDataType().getName() + " value=" + printable(s));
                        dumpRefsTo(d.getAddress(), "STRING XREF");
                        break;
                    }
                }
            }
            line("Matched defined-data items: " + matched.size());

            section("4. XREF CLOSURE FOR CONFIG AND CLIENT HELPERS");
            String[] xrefNames = {"FUN_003c9e80","FUN_003c60d0","FUN_003c6700",
                "FUN_003c68c0","FUN_003c6e90","FUN_003bea10","FUN_003bf810",
                "FUN_00607F50","FUN_008460A0"};
            for (String n : xrefNames) {
                Function f = findFunction(n);
                if (f == null) continue;
                line("-- XREFS TO " + n + " @ " + f.getEntryPoint());
                dumpRefsTo(f.getEntryPoint(), "FUNCTION XREF");
            }

            section("5. DIRECT CALLERS OF DISCOVERED CONFIG FUNCTIONS");
            Set<Function> callers = new LinkedHashSet<>();
            for (String a : new ArrayList<>(targets)) {
                Address addr = toAddr(a);
                for (Reference r : getReferencesTo(addr)) {
                    Function cf = getFunctionContaining(r.getFromAddress());
                    if (cf != null) callers.add(cf);
                }
            }
            for (Function f : callers) {
                line("CALLER " + f.getName() + " @ " + f.getEntryPoint() +
                    " [" + f.getBody().getNumAddresses() + " addresses]");
                dumpFunction(f, false);
            }

            section("6. CANDIDATE WRITES TO CLIENT URL FIELD (BOUNDED SCAN)");
            line("Candidate object field: client+0x18 (std::string object) as established by prior V14-V17 callsite analysis.");
            line("Scanner lists instructions in core targets and direct callers that reference displacement 0x18 or singleton global.");
            Set<Function> scan = new LinkedHashSet<>();
            for (String a : targets) {
                Function f = getFunctionAt(toAddr(a));
                if (f != null) scan.add(f);
            }
            scan.addAll(callers);
            for (Function f : scan) scanCandidateInstructions(f);

            section("7. CONFIG STRUCTURE ARGUMENT / CALLSITE CONTEXTS");
            for (String n : new String[]{"FUN_003bea10","FUN_003bf810","FUN_003c6700","FUN_003c9e80"}) {
                Function f = findFunction(n);
                if (f != null) dumpCallContexts(f, 12);
            }

            section("8. STATIC CONCLUSIONS AND LIMITATIONS");
            line("A. This report records static references and code paths only; it does not establish runtime values.");
            line("B. A string initializer, copy, or field offset must be interpreted with the relevant object layout; displacement 0x18 alone is not sufficient to identify a write to the URL string.");
            line("C. Direct XREFs and bounded caller scans do not cover all indirect calls, aliases, callbacks, vtables, dynamically resolved functions, or external-library behavior.");
            line("D. A missing candidate in this report is not proof that no writer exists elsewhere in the program.");
            line("E. HID configuration references are reported separately; shared ownership/layout with DDD must be proven, not assumed.");
            line("F. Do not use these results to infer that a pairing operation can be made to work by changing endpoints or bypassing controls.");
            line("END OF REPORT");
        } finally {
            if (decomp != null) decomp.dispose();
            out.flush();
            out.close();
        }
        println("V18 report written: " + report.getAbsolutePath());
    }

    private Function findFunction(String name) {
        for (Function f : currentProgram.getFunctionManager().getFunctions(true))
            if (f.getName().equals(name)) return f;
        return null;
    }

    private void dumpFunction(Function f, boolean withDecomp) throws Exception {
        String key = f.getEntryPoint().toString();
        if (!dumped.add(key + (withDecomp ? ":D" : ":A"))) return;
        line("");
        line("FUNCTION " + f.getName() + " @ " + f.getEntryPoint() +
            " body=" + f.getBody());
        line("Signature: " + f.getSignature());
        if (withDecomp) {
            DecompileResults res = decomp.decompileFunction(f, 60, monitor);
            if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                line("-- DECOMPILATION --");
                line(res.getDecompiledFunction().getC());
            } else line("DECOMPILATION FAILED: " + (res == null ? "null" : res.getErrorMessage()));
        }
        line("-- DISASSEMBLY --");
        Listing l = currentProgram.getListing();
        InstructionIterator it = l.getInstructions(f.getBody(), true);
        int count = 0;
        while (it.hasNext() && count < 1800) {
            monitor.checkCancelled();
            Instruction ins = it.next();
            line(ins.getAddress() + "  " + ins);
            count++;
        }
        if (it.hasNext()) line("[instruction output capped at 1800]");
    }

    private void dumpDataXrefs(String label, String hex) throws Exception {
        Address a = toAddr(hex);
        line(label + " @ " + a);
        dumpRefsTo(a, "GLOBAL XREF");
    }

    private void dumpRefsTo(Address a, String kind) throws Exception {
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(a);
        int count = 0;
        while (it.hasNext() && count < 500) {
            monitor.checkCancelled();
            Reference r = it.next();
            Function f = getFunctionContaining(r.getFromAddress());
            line(kind + " from=" + r.getFromAddress() + " type=" + r.getReferenceType() +
                " function=" + (f == null ? "<no function>" : f.getName() + "@" + f.getEntryPoint()));
            dumpInstructionWindow(r.getFromAddress(), 5, 8);
            count++;
        }
        if (count == 0) line("  [no references]");
        if (count >= 500) line("  [xref output capped at 500]");
    }

    private void dumpInstructionWindow(Address at, int before, int after) throws Exception {
        Listing l = currentProgram.getListing();
        Instruction center = l.getInstructionAt(at);
        if (center == null) center = l.getInstructionContaining(at);
        if (center == null) return;
        Instruction start = center;
        for (int i=0; i<before; i++) {
            Instruction p = l.getInstructionBefore(start.getAddress());
            if (p == null) break;
            start = p;
        }
        Instruction cur = start;
        int total = before + after + 1;
        for (int i=0; cur != null && i<total; i++) {
            line("    " + cur.getAddress() + "  " + cur);
            cur = l.getInstructionAfter(cur.getAddress());
        }
    }

    private void scanCandidateInstructions(Function f) throws Exception {
        Listing l = currentProgram.getListing();
        InstructionIterator it = l.getInstructions(f.getBody(), true);
        int n = 0;
        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction ins = it.next();
            String s = ins.toString().toLowerCase();
            if (s.contains("0x18") || s.contains("20a4d60") || s.contains("20a4d68") ||
                s.contains("0x28") || s.contains("0x30")) {
                line(f.getName() + " " + ins.getAddress() + "  " + ins);
                dumpInstructionWindow(ins.getAddress(), 2, 3);
                if (++n >= 250) { line("[candidate cap per function: 250]"); break; }
            }
        }
    }

    private void dumpCallContexts(Function f, int limit) throws Exception {
        line("-- CALL CONTEXTS FOR " + f.getName() + " --");
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        int n = 0;
        while (it.hasNext() && n < limit) {
            monitor.checkCancelled();
            Reference r = it.next();
            Function caller = getFunctionContaining(r.getFromAddress());
            line("CALLSITE " + r.getFromAddress() + " caller=" +
                (caller == null ? "<no function>" : caller.getName() + "@" + caller.getEntryPoint()));
            dumpInstructionWindow(r.getFromAddress(), 12, 5);
            n++;
        }
        if (n == 0) line("[no callsites found]");
        if (n >= limit) line("[callsite cap reached]");
    }

    private String printable(String s) {
        return s.replace("\n","\\n").replace("\r","\\r").replace("\t","\\t");
    }
    private void header(String s) { line("============================================================"); line(s); line("============================================================"); }
    private void section(String s) { line(""); line("============================================================"); line(s); line("============================================================"); }
    private void line(String s) { out.println(s); }
}