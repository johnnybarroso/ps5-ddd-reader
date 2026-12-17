// Export_DDD_INDIRECT_WRITER_ALIAS_AUDIT_V20.java
// Ghidra 12.x - static, read-only audit. No target execution, network, IOCTL,
// firmware writes, memory writes, pairing or authentication operations.
import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.util.*;
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.lang.*;

public class Export_DDD_INDIRECT_WRITER_ALIAS_AUDIT_V20 extends GhidraScript {
    private PrintWriter out;
    private DecompInterface decomp;
    private final Set<Function> targets = new LinkedHashSet<>();
    private final Set<Function> callers = new LinkedHashSet<>();
    private final Map<String, Set<String>> refs = new LinkedHashMap<>();
    private static final String[] TARGET_NAMES = {
        "FUN_003c60d0","FUN_003c6700","FUN_003c65a0","FUN_003c68c0",
        "FUN_003c6ae0","FUN_003c6e90","FUN_003c8bd0","FUN_003c9e80",
        "FUN_003bea10","FUN_003bf810","FUN_00607f50","FUN_008460a0",
        "FUN_00844310","FUN_008489d0"
    };
    private static final long[] TARGET_ADDRS = {
        0x003c60d0L,0x003c6700L,0x003c65a0L,0x003c68c0L,
        0x003c6ae0L,0x003c6e90L,0x003c8bd0L,0x003c9e80L,
        0x003bea10L,0x003bf810L,0x00607f50L,0x008460a0L,
        0x00844310L,0x008489d0L
    };
    private static final long[] DATA_ADDRS = {
        0x020a4d60L,0x020a4d68L,0x01d252f0L,0x01d7b570L,
        0x01d4bb3aL,0x01d7cf4dL,0x01dd22caL,0x01dff078L
    };

    private String stamp() { return new SimpleDateFormat("yyyyMMdd_HHmmss").format(new Date()); }
    private Address addr(long v) { return toAddr(v); }
    private Function fnAt(long v) { return getFunctionAt(addr(v)); }
    private void line(String s) { out.println(s); }
    private String safe(String s) { return s == null ? "" : s; }

    private void addTarget(Function f) {
        if (f != null) targets.add(f);
    }

    private void collectReferences() {
        for (long v : TARGET_ADDRS) {
            Function f = fnAt(v);
            if (f != null) addTarget(f);
        }
        for (String n : TARGET_NAMES) {
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext()) {
                Function f = it.next();
                if (n.equals(f.getName())) addTarget(f);
            }
        }
        for (long v : TARGET_ADDRS) {
            Address a = addr(v);
            ReferenceIterator ri = currentProgram.getReferenceManager().getReferencesTo(a);
            while (ri.hasNext()) {
                Reference r = ri.next();
                Function caller = getFunctionContaining(r.getFromAddress());
                if (caller != null) callers.add(caller);
            }
        }
        Address singleton = addr(0x020a4d60L);
        ReferenceIterator ri = currentProgram.getReferenceManager().getReferencesTo(singleton);
        while (ri.hasNext()) {
            Reference r = ri.next();
            Function caller = getFunctionContaining(r.getFromAddress());
            if (caller != null) callers.add(caller);
        }
        // Include functions that directly call any already identified target.
        Set<Address> entries = new HashSet<>();
        for (Function f : targets) entries.add(f.getEntryPoint());
        for (Function f : callers) entries.add(f.getEntryPoint());
        FunctionIterator all = currentProgram.getFunctionManager().getFunctions(true);
        while (all.hasNext()) {
            Function f = all.next();
            InstructionIterator ii = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (ii.hasNext()) {
                Instruction ins = ii.next();
                if (ins.getFlowType().isCall()) {
                    Address[] flows = ins.getFlows();
                    if (flows != null) for (Address a : flows) if (entries.contains(a)) callers.add(f);
                }
            }
        }
    }

    private void dumpFunction(Function f) {
        line("\n============================================================");
        line("FUNCTION " + f.getName() + " @ " + f.getEntryPoint() + " BODY " + f.getBody());
        line("SIGNATURE " + f.getSignature());
        DecompileResults dr = decomp.decompileFunction(f, 60, monitor);
        if (dr != null && dr.decompileCompleted() && dr.getDecompiledFunction() != null) {
            line("-- DECOMPILATION --");
            line(dr.getDecompiledFunction().getC());
            HighFunction hf = dr.getHighFunction();
            if (hf != null) {
                line("-- HIGH P-CODE OPS OF INTEREST --");
                Iterator<PcodeOpAST> ops = hf.getPcodeOps();
                int count = 0;
                while (ops.hasNext() && count < 2500) {
                    PcodeOpAST op = ops.next();
                    int opc = op.getOpcode();
                    if (opc == PcodeOp.STORE || opc == PcodeOp.CALL || opc == PcodeOp.CALLIND ||
                        opc == PcodeOp.COPY || opc == PcodeOp.PTRADD || opc == PcodeOp.PTRSUB ||
                        opc == PcodeOp.INT_ADD || opc == PcodeOp.MULTIEQUAL) {
                        line(op.toString());
                        count++;
                    }
                }
                if (count >= 2500) line("[P-CODE OUTPUT CAPPED AT 2500 OPS]");
            }
        } else line("[DECOMPILATION FAILED] " + (dr == null ? "null result" : safe(dr.getErrorMessage())));
        line("-- DISASSEMBLY --");
        InstructionIterator ii = currentProgram.getListing().getInstructions(f.getBody(), true);
        int count = 0;
        while (ii.hasNext() && count < 1800) {
            Instruction ins = ii.next();
            line(ins.getAddress() + " " + ins);
            count++;
        }
        if (count >= 1800) line("[DISASSEMBLY CAPPED AT 1800 INSTRUCTIONS]");
    }

    private void dumpRefs() {
        line("\n============================================================");
        line("1. XREF INVENTORY");
        for (long v : TARGET_ADDRS) {
            Address a = addr(v);
            line("\nTARGET " + a + " function=" + safe(getFunctionAt(a) == null ? null : getFunctionAt(a).getName()));
            ReferenceIterator ri = currentProgram.getReferenceManager().getReferencesTo(a);
            int n = 0;
            while (ri.hasNext() && n < 500) {
                Reference r = ri.next();
                Function cf = getFunctionContaining(r.getFromAddress());
                line("  FROM " + r.getFromAddress() + " TYPE=" + r.getReferenceType() +
                    " CALLER=" + (cf == null ? "<no function>" : cf.getName() + "@" + cf.getEntryPoint()));
                n++;
            }
            if (n == 0) line("  [NO XREFS]");
            if (n >= 500) line("  [XREFS CAPPED]");
        }
        for (long v : DATA_ADDRS) {
            Address a = addr(v);
            line("\nDATA " + a);
            ReferenceIterator ri = currentProgram.getReferenceManager().getReferencesTo(a);
            int n = 0;
            while (ri.hasNext() && n < 500) {
                Reference r = ri.next();
                Function cf = getFunctionContaining(r.getFromAddress());
                line("  FROM " + r.getFromAddress() + " TYPE=" + r.getReferenceType() +
                    " FUNCTION=" + (cf == null ? "<no function>" : cf.getName() + "@" + cf.getEntryPoint()));
                n++;
            }
            if (n == 0) line("  [NO XREFS]");
        }
    }

    private void dumpStringAndMemoryCandidates() {
        line("\n============================================================");
        line("2. STRING / CONFIGURATION REFERENCE INVENTORY");
        String[] terms = {"SERVER_URL","NET_FILE_PATH","m_config.SERVER_URL",
            "ServerRequest","/api/devices/v1/drive/pair","playstation.net"};
        Listing listing = currentProgram.getListing();
        DataIterator di = listing.getDefinedData(true);
        while (di.hasNext()) {
            Data d = di.next();
            Object value = d.getValue();
            String text = value == null ? "" : value.toString();
            String repr = d.toString();
            for (String term : terms) {
                if (repr.contains(term) || text.contains(term)) {
                    line("STRING/DATA " + d.getAddress() + " " + repr);
                    ReferenceIterator ri = currentProgram.getReferenceManager().getReferencesTo(d.getAddress());
                    while (ri.hasNext()) {
                        Reference r = ri.next();
                        Function cf = getFunctionContaining(r.getFromAddress());
                        line("  XREF " + r.getFromAddress() + " " + (cf == null ? "<no function>" : cf.getName()));
                    }
                    break;
                }
            }
        }
    }

    private void dumpCandidateStores(Function f) {
        // P-code STORE destination is a runtime pointer expression. This is a
        // candidate inventory only; it is not full points-to/alias resolution.
        DecompileResults dr = decomp.decompileFunction(f, 60, monitor);
        if (dr == null || !dr.decompileCompleted() || dr.getHighFunction() == null) return;
        Iterator<PcodeOpAST> ops = dr.getHighFunction().getPcodeOps();
        while (ops.hasNext()) {
            PcodeOpAST op = ops.next();
            if (op.getOpcode() == PcodeOp.STORE || op.getOpcode() == PcodeOp.CALLIND ||
                op.getOpcode() == PcodeOp.CALL) {
                line("P-CODE-CANDIDATE " + f.getName() + " " + op.toString());
            }
        }
    }

    @Override
    public void run() throws Exception {
        String desktop = System.getProperty("user.home") + File.separator + "Desktop";
        File output = new File(desktop, "DDD_INDIRECT_WRITER_ALIAS_AUDIT_V20_" + stamp() + ".txt");
        out = new PrintWriter(Files.newBufferedWriter(output.toPath(), StandardCharsets.UTF_8));
        decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        line("DDD INDIRECT WRITER / ALIAS AUDIT V20");
        line("Program: " + currentProgram.getName());
        line("Image base: " + currentProgram.getImageBase());
        line("Generated: " + new Date());
        line("MODE: STATIC READ-ONLY. No execution, network, IOCTL, firmware, memory, pairing or auth changes.");
        line("SCOPE: known DDD functions, HID and Ps4SisrCtl comparison routines, direct callers, singleton and endpoint XREFs.");
        line("LIMITATION: Ghidra decompiler P-code is not a complete points-to/alias analysis; indirect dispatch and external library semantics may remain unresolved.");
        collectReferences();
        dumpRefs();
        dumpStringAndMemoryCandidates();
        line("\n============================================================");
        line("3. RESOLVED TARGET FUNCTIONS");
        for (Function f : targets) dumpFunction(f);
        line("\n============================================================");
        line("4. DIRECT CALLERS / REFERENCE-HOLDING FUNCTIONS");
        for (Function f : callers) dumpFunction(f);
        line("\n============================================================");
        line("5. P-CODE STORE / INDIRECT-CALL CANDIDATES");
        Set<Function> scan = new LinkedHashSet<>(targets);
        scan.addAll(callers);
        for (Function f : scan) dumpCandidateStores(f);
        line("\n============================================================");
        line("6. INTERPRETATION RULES");
        line("A. A STORE is not automatically a write to client+0x18: resolve its destination pointer and object identity.");
        line("B. A CALLIND is not proof of a writer; identify its resolved target and argument provenance.");
        line("C. A copy into a std::string object is distinct from writes to its stack source or internal heap buffer.");
        line("D. HID and Ps4SisrCtl structures must remain separate unless layout, caller chain and object identity prove sharing.");
        line("E. No candidate in this bounded set is proof of global absence of writers.");
        line("F. Runtime URL contents and the statically identified HTTP argument are separate questions.");
        line("END OF REPORT");
        out.flush();
        out.close();
        decomp.dispose();
        println("V20 concluída: " + output.getAbsolutePath());
    }
}
