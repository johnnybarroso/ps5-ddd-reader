// Ghidra 12.x native Java script. READ-ONLY static audit.
// No IOCTLs are executed and no program bytes are modified.
// Focus: compare the independent DDD nonce/status callers and resolve the
// status-wrapper caller at 0x003C709A.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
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

public class Export_DDD_CALLERS_V4 extends GhidraScript {
    private static final String[] FUNCTIONS = {
        "00a8dd30", // registration nonce + certificate request construction
        "00a8e460", // status wrapper
        "003bad80", // cached status getter
        "003c6e90", // higher-level pairing/status flow
        "003bea10"  // DDD pairing client sync
    };

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File output = new File(desktop, "DDD_CALLERS_V4.txt");
        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(
                output.toPath(), StandardCharsets.UTF_8))) {
            out.println("PS5 DDD CALLER / STACK ABI AUDIT V4");
            out.println("Program: " + currentProgram.getName());
            out.println("Language: " + currentProgram.getLanguageID());
            out.println("READ-ONLY. No IOCTLs executed. No program bytes changed.");
            out.println("Purpose: compare 0xC0284401 callers and inspect callsite 0x003C709A.");
            out.println();
            for (String s : FUNCTIONS) {
                monitor.checkCancelled();
                Function f = currentProgram.getFunctionManager().getFunctionAt(toAddr(s));
                out.println("============================================================");
                out.println("FUNCTION TARGET 0x" + s);
                if (f == null) {
                    out.println("NO FUNCTION ENTRY AT THIS ADDRESS");
                    Function containing = currentProgram.getFunctionManager()
                            .getFunctionContaining(toAddr(s));
                    if (containing != null) {
                        out.println("CONTAINING FUNCTION: " + containing.getName()
                                + " @ " + containing.getEntryPoint());
                        dumpFunction(out, decompiler, containing);
                    }
                } else {
                    dumpFunction(out, decompiler, f);
                }
            }
            out.println("============================================================");
            out.println("RAW CALLSITE WINDOW AROUND 0x003C709A");
            dumpWindow(out, toAddr("003c709a"), 48, 64);
            out.println("============================================================");
            out.println("REFERENCES TO FUN_00A8E460");
            dumpReferences(out, toAddr("00a8e460"));
            out.println("============================================================");
            out.println("REFERENCES TO FUN_00A8DD30");
            dumpReferences(out, toAddr("00a8dd30"));
            out.println("============================================================");
            out.println("END OF REPORT");
        }
        decompiler.dispose();
        println("DDD_CALLERS_V4 report written to: " + output.getAbsolutePath());
    }

    private void dumpFunction(PrintWriter out, DecompInterface decompiler, Function f)
            throws Exception {
        out.println("Name: " + f.getName());
        out.println("Entry: " + f.getEntryPoint());
        out.println("Body: " + f.getBody());
        out.println("Signature: " + f.getSignature());
        out.println("VARIABLE STORAGE (Ghidra stack offsets are relative to entry stack pointer):");
        Variable[] vars = f.getAllVariables();
        if (vars != null) {
            for (Variable v : vars) {
                out.println("  " + v.getName() + " | " + v.getDataType()
                    + " | length=" + v.getLength()
                    + " | storage=" + v.getVariableStorage());
            }
        }
        out.println("REFERENCES TO ENTRY:");
        ReferenceIterator refs = currentProgram.getReferenceManager()
                .getReferencesTo(f.getEntryPoint());
        int n = 0;
        while (refs.hasNext() && n < 150) {
            Reference r = refs.next();
            Function caller = currentProgram.getFunctionManager()
                    .getFunctionContaining(r.getFromAddress());
            out.println("  " + r.getFromAddress() + " | "
                + (caller == null ? "<no function>" : caller.getName())
                + " | " + r.getReferenceType());
            n++;
        }
        out.println("DECOMPILATION:");
        DecompileResults dr = decompiler.decompileFunction(f, 90, monitor);
        if (dr != null && dr.decompileCompleted() && dr.getDecompiledFunction() != null)
            out.println(dr.getDecompiledFunction().getC());
        else out.println("<decompilation unavailable: "
            + (dr == null ? "no result" : dr.getErrorMessage()) + ">");
        out.println("INSTRUCTIONS (max 1800):");
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        int count = 0;
        while (it.hasNext() && count < 1800) {
            Instruction ins = it.next();
            out.println("  " + ins.getAddress() + "  " + ins);
            count++;
        }
    }

    private void dumpWindow(PrintWriter out, Address center, int before, int after) {
        Instruction ins = currentProgram.getListing().getInstructionAt(center);
        if (ins == null) ins = currentProgram.getListing().getInstructionAfter(center);
        if (ins == null) {
            out.println("<no instruction at/after address>");
            return;
        }
        for (int i = 0; i < before; i++) {
            Instruction prev = currentProgram.getListing().getInstructionBefore(ins.getAddress());
            if (prev == null) break;
            ins = prev;
        }
        int count = 0;
        while (ins != null && count < before + after + 1) {
            out.println("  " + ins.getAddress() + "  " + ins);
            ins = currentProgram.getListing().getInstructionAfter(ins.getAddress());
            count++;
        }
    }

    private void dumpReferences(PrintWriter out, Address target) {
        ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(target);
        int count = 0;
        while (refs.hasNext() && count < 200) {
            Reference r = refs.next();
            Function caller = currentProgram.getFunctionManager()
                    .getFunctionContaining(r.getFromAddress());
            out.println("  " + r.getFromAddress() + " | "
                + (caller == null ? "<no function>" : caller.getName())
                + " | " + r.getReferenceType());
            count++;
        }
        if (count == 0) out.println("  <none>");
    }
}
