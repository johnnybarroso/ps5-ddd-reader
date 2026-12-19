// Export_DDD_CAM_OPEN_V1.java
// Ghidra 12.x read-only export for the ShellCore CAM device-open path.
// No IOCTLs are executed. No program bytes, symbols, or bookmarks are modified.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.LinkedHashSet;
import java.util.Set;

public class Export_DDD_CAM_OPEN_V1 extends GhidraScript {
    private static final String[] TARGETS = {
        "0159bb10", // CAM-aware device-open helper called after CAMGETPASSTHRU
        "0159b530", // /dev/xpt0 CAMGETPASSTHRU lookup and path resolution
        "0159b2c0", // CAM device path parser
        "0159b240", // CCB allocation/initialization
        "0159b220", // CAMIOCOMMAND dispatch
        "00a8e770"  // ShellCore CAM CCB builder/submission helper
    };
    private static final int MAX_INSNS = 2500;

    private void p(PrintWriter out, String s) { out.println(s == null ? "<null>" : s); }

    private Function fn(String s) {
        Address a = toAddr(s);
        Function f = currentProgram.getFunctionManager().getFunctionAt(a);
        return f != null ? f : currentProgram.getFunctionManager().getFunctionContaining(a);
    }

    private void dumpFunction(PrintWriter out, DecompInterface d, Function f) throws Exception {
        p(out, "============================================================");
        p(out, "FUNCTION " + f.getName() + " @ " + f.getEntryPoint());
        p(out, "BODY " + f.getBody());
        p(out, "SIGNATURE " + f.getSignature());
        p(out, "VARIABLES / STORAGE:");
        for (Variable v : f.getAllVariables()) {
            p(out, "  " + v.getName() + " | " +
                (v.getDataType() == null ? "<no type>" : v.getDataType().getName()) +
                " | size=" + v.getLength() + " | " +
                (v.getVariableStorage() == null ? "<no storage>" : v.getVariableStorage()));
        }
        DecompileResults dr = d.decompileFunction(f, 180, monitor);
        if (dr != null && dr.decompileCompleted()) {
            p(out, "DECOMPILATION:");
            p(out, dr.getDecompiledFunction().getC());
        } else {
            p(out, "DECOMPILATION FAILED: " + (dr == null ? "null result" : dr.getErrorMessage()));
        }
        p(out, "INSTRUCTIONS:");
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        int n = 0;
        while (it.hasNext() && n++ < MAX_INSNS) {
            Instruction ins = it.next();
            p(out, "  " + ins.getAddress() + "  " + ins);
        }
        p(out, "CALL / DATA REFERENCES TO FUNCTION ENTRY:");
        ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        int count = 0;
        while (refs.hasNext() && count++ < 500) {
            Reference r = refs.next();
            p(out, "  FROM " + r.getFromAddress() + " TYPE=" + r.getReferenceType());
        }
        if (count == 0) p(out, "  <none>");
        p(out, "DIRECT CALL TARGETS:");
        Set<String> calls = new LinkedHashSet<>();
        it = currentProgram.getListing().getInstructions(f.getBody(), true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            if (ins.getFlowType().isCall()) {
                for (Address target : ins.getFlows()) {
                    Function callee = currentProgram.getFunctionManager().getFunctionAt(target);
                    calls.add(target + (callee == null ? " <no function>" : " " + callee.getName()));
                }
            }
        }
        for (String call : calls) p(out, "  " + call);
        if (calls.isEmpty()) p(out, "  <no direct call targets resolved>");
    }

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File output = new File(desktop, "DDD_CAM_OPEN_V1.txt");
        DecompInterface d = new DecompInterface();
        d.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(output.toPath(), StandardCharsets.UTF_8))) {
            p(out, "PS5 DDD CAM OPEN PATH AUDIT V1");
            p(out, "Program: " + currentProgram.getName());
            p(out, "Language: " + currentProgram.getLanguageID());
            p(out, "READ-ONLY. No IOCTLs executed. No program bytes changed.");
            p(out, "Primary target: FUN_0159bb10, called by FUN_0159b530 after CAMGETPASSTHRU.");
            for (String address : TARGETS) {
                monitor.checkCancelled();
                Function f = fn(address);
                if (f == null) {
                    p(out, "TARGET " + address + ": NO FUNCTION");
                    continue;
                }
                dumpFunction(out, d, f);
            }
            p(out, "============================================================");
            p(out, "END OF REPORT");
        } finally {
            d.dispose();
        }
        println("DDD CAM open-path audit exported: " + output.getAbsolutePath());
    }
}
