// Ghidra 12.x Script - static/read-only audit of DDD client URL field provenance.
// V21 narrows the analysis to the singleton object, std::string at client+0x18,
// pointer derivation, STORE/CALLIND sites, and the complete known call chain.
// It does not execute the target, perform network I/O, invoke IOCTLs, or modify program memory.

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import ghidra.util.task.TaskMonitor;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.*;

public class Export_DDD_URL_OBJECT_FIELD_ALIAS_AUDIT_V21 extends GhidraScript {
    private PrintWriter out;
    private DecompInterface decomp;
    private final LinkedHashSet<Function> targets = new LinkedHashSet<Function>();
    private final LinkedHashSet<Function> callers = new LinkedHashSet<Function>();
    private final String[] targetAddrs = {
        "003c60d0","003c6700","003c65a0","003c68c0","003c6ae0",
        "003c6e90","003c8bd0","003c9e80","003bea10","003bf810",
        "003c9730","003c97e0"
    };
    private final String[] dataAddrs = {"020a4d60","020a4d68","01d252f0","01d7b570"};
    private final String[] callSites = {"003c685f","003bec1d","003c799c","003c7981","003c7993"};

    public void run() throws Exception {
        String stamp = new SimpleDateFormat("yyyyMMdd_HHmmss").format(new Date());
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        File file = new File(desktop, "DDD_URL_OBJECT_FIELD_ALIAS_AUDIT_V21_" + stamp + ".txt");
        out = new PrintWriter(new OutputStreamWriter(new FileOutputStream(file), StandardCharsets.UTF_8));
        decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        header(stamp);
        resolveTargets();
        exportCallChain();
        exportDataXrefs();
        collectAndExportCallers();
        exportPcodeForTargets();
        exportGlobalStores();
        exportCallsiteDisassembly();
        limitations();
        out.flush(); out.close();
        decomp.dispose();
        println("V21 concluída. Relatório: " + file.getAbsolutePath());
    }

    private void header(String stamp) {
        out.println("DDD URL OBJECT/FIELD ALIAS AUDIT V21");
        out.println("Timestamp: " + stamp);
        out.println("Program: " + currentProgram.getName());
        out.println("Image base: " + currentProgram.getImageBase());
        out.println("Mode: STATIC / READ-ONLY");
        out.println("Purpose: determine whether any instruction can be tied to writes into the DDD singleton's std::string URL object at client+0x18.");
        out.println("No target execution, network, IOCTL, firmware patch, memory write, authentication, pairing, DRM, or endpoint substitution.");
        out.println();
    }

    private Address addr(String s) { return toAddr(s); }

    private void resolveTargets() {
        out.println("=== 1. TARGET FUNCTION RESOLUTION ===");
        for (String s : targetAddrs) {
            Function f = getFunctionAt(addr(s));
            if (f == null) f = getFunctionContaining(addr(s));
            if (f != null) {
                targets.add(f);
                out.println("RESOLVED " + s + " -> " + f.getName() + " [" + f.getEntryPoint() + "]");
            } else out.println("UNRESOLVED " + s);
        }
        out.println();
    }

    private void exportCallChain() {
        out.println("=== 2. KNOWN CALL CHAIN / FUNCTION BODIES ===");
        String[] chain = {"003bea10","003bf810","003c6700","003c65a0","003c9e80","003c68c0","003c6e90","003c8bd0","003c6ae0"};
        for (String s : chain) {
            Function f = getFunctionAt(addr(s));
            if (f == null) f = getFunctionContaining(addr(s));
            if (f == null) { out.println("\n--- " + s + " : NO FUNCTION ---"); continue; }
            out.println("\n--- FUNCTION " + f.getName() + " @ " + f.getEntryPoint() + " ---");
            DecompileResults r = decomp.decompileFunction(f, 60, monitor);
            if (r != null && r.decompileCompleted() && r.getDecompiledFunction() != null)
                out.println(r.getDecompiledFunction().getC());
            else out.println("DECOMPILATION_UNAVAILABLE: " + (r == null ? "null" : r.getErrorMessage()));
            out.println("DISASSEMBLY:");
            InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                out.println(ins.getAddress() + "  " + ins);
            }
        }
        out.println();
    }

    private void exportDataXrefs() {
        out.println("=== 3. XREFS TO SINGLETON / LOCK / ENDPOINT DATA ===");
        for (String s : dataAddrs) {
            Address a = addr(s);
            out.println("\nDATA " + a);
            ReferenceIterator ri = getReferencesTo(a);
            int n = 0;
            while (ri.hasNext()) {
                Reference r = ri.next();
                Function f = getFunctionContaining(r.getFromAddress());
                out.println("  " + r.getFromAddress() + " type=" + r.getReferenceType() +
                    " fromFunction=" + (f == null ? "<no function>" : f.getName()));
                n++;
            }
            out.println("  COUNT=" + n);
        }
        out.println();
    }

    private void collectAndExportCallers() {
        out.println("=== 4. DIRECT CALLERS OF TARGET FUNCTIONS ===");
        for (Function f : new ArrayList<Function>(targets)) {
            out.println("\nTARGET " + f.getName() + " @ " + f.getEntryPoint());
            FunctionIterator it = getFunctionManager().getFunctions(true);
            while (it.hasNext()) {
                Function caller = it.next();
                InstructionIterator ii = getListing().getInstructions(caller.getBody(), true);
                while (ii.hasNext()) {
                    Instruction ins = ii.next();
                    for (PcodeOp op : ins.getPcode()) {
                        if (op.getOpcode() == PcodeOp.CALL && op.getNumInputs() > 0) {
                            Address dest = op.getInput(0).getAddress();
                            if (dest != null && dest.equals(f.getEntryPoint())) {
                                callers.add(caller);
                                out.println("  CALL " + ins.getAddress() + " in " + caller.getName());
                            }
                        }
                    }
                }
            }
        }
        out.println("\nUNIQUE CALLER FUNCTIONS:");
        for (Function f : callers) out.println("  " + f.getName() + " @ " + f.getEntryPoint());
        out.println();
    }

    private void exportPcodeForTargets() {
        out.println("=== 5. P-CODE: STORE / CALL / CALLIND / PTR-ARITHMETIC ===");
        LinkedHashSet<Function> all = new LinkedHashSet<Function>(targets);
        all.addAll(callers);
        for (Function f : all) {
            out.println("\n--- " + f.getName() + " @ " + f.getEntryPoint() + " ---");
            InstructionIterator it = getListing().getInstructions(f.getBody(), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                PcodeOp[] ops = ins.getPcode();
                boolean emitted = false;
                for (PcodeOp op : ops) {
                    int opc = op.getOpcode();
                    if (opc == PcodeOp.STORE || opc == PcodeOp.CALL || opc == PcodeOp.CALLIND ||
                        opc == PcodeOp.PTRADD || opc == PcodeOp.PTRSUB || opc == PcodeOp.INT_ADD ||
                        opc == PcodeOp.INT_SUB || opc == PcodeOp.COPY || opc == PcodeOp.MULTIEQUAL) {
                        if (!emitted) { out.println("  " + ins.getAddress() + "  " + ins); emitted = true; }
                        out.println("    " + op.toString());
                    }
                }
            }
        }
        out.println();
    }

    private void exportGlobalStores() {
        out.println("=== 6. PROGRAM-WIDE INSTRUCTIONS REFERENCING SINGLETON OR CANDIDATE OFFSETS ===");
        out.println("This is a lexical/disassembly candidate scan, not points-to proof.");
        int count = 0;
        InstructionIterator it = getListing().getInstructions(true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            String text = ins.toString().toLowerCase();
            boolean singleton = text.contains("20a4d60") || text.contains("20a4d68");
            boolean field = text.contains("+0x18") || text.contains("0x18") || text.contains("+18h");
            boolean write = ins.getFlowType().isJump() || text.startsWith("mov") || text.startsWith("lea") ||
                            text.startsWith("call") || text.startsWith("lock");
            if ((singleton || (field && write)) && count < 25000) {
                Function f = getFunctionContaining(ins.getAddress());
                out.println(ins.getAddress() + " [" + (f == null ? "<no function>" : f.getName()) + "] " + ins);
                count++;
            }
        }
        out.println("CANDIDATE_COUNT=" + count + " (capped at 25000)");
        out.println();
    }

    private void exportCallsiteDisassembly() {
        out.println("=== 7. EXACT CALLSITE / URL FIELD CONTEXT ===");
        for (String s : callSites) {
            Address a = addr(s);
            out.println("\nSITE " + a);
            Instruction before = getListing().getInstructionAt(a);
            if (before == null) before = getListing().getInstructionContaining(a);
            if (before == null) { out.println("  no instruction"); continue; }
            Instruction cur = before;
            for (int i=0; i<12 && cur != null; i++) {
                out.println("  " + cur.getAddress() + " " + cur);
                cur = cur.getNext();
            }
            Function f = getFunctionContaining(a);
            out.println("  containingFunction=" + (f == null ? "<no function>" : f.getName()));
        }
        out.println();
    }

    private void limitations() {
        out.println("=== 8. CLASSIFICATION RULES / LIMITATIONS ===");
        out.println("CONFIRMED: an instruction's effective destination is demonstrably derived from the exact singleton pointer and offset +0x18, with object identity preserved.");
        out.println("PLAUSIBLE: pointer arithmetic or STORE appears relevant but alias/object identity is not proven.");
        out.println("UNRESOLVED: indirect call target, pointer source, or destination cannot be resolved statically.");
        out.println("UNRELATED: same offset in a different object/service, stack temporary, HID, or Ps4SisrCtl without a proven DDD alias.");
        out.println("The std::string object begins at client+0x18. Its internal short-string bytes/metadata and heap buffer are distinct destinations; a write to a temporary or buffer is not automatically a write to the string object.");
        out.println("A CALLIND is not a writer finding until its target and argument provenance are resolved.");
        out.println("P-code STORE is not a writer finding until its address input is resolved to the singleton object plus the exact field offset.");
        out.println("The program-wide candidate scan is bounded and syntactic; it cannot prove absence of all writers.");
        out.println("This script does not perform full SSA points-to analysis, symbolic execution, runtime tracing, or dynamic validation.");
        out.println("No changes are made to the Ghidra program or target.");
    }
}
