// Ghidra 12.x Java script — DDD physical-pairing and indirect-state audit V9.
// READ-ONLY STATIC ANALYSIS. No target functions, IOCTLs or pairing operations
// are executed. No network requests, patches, symbol edits, or console changes.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

public class Export_DDD_PAIRING_DEPENDENCY_AUDIT_V9 extends GhidraScript {
    private static final String[] TARGETS = {
        "003c6e90", // physical DDD Pairing operation called by dddPairingSync
        "003c9e80", // client/configuration object setup
        "003c9730", // IsNeedShutdownDdd
        "003c97e0", // CancelAllRequest
        "003c65a0", // DDD client singleton accessor
        "003c6ae0", // client cleanup
        "00382120", // helper invoked after pairing/unpairing completion
        "00381610", // user of global object at 0x02093260
        "003816f0", // user of global object at 0x02093260
        "00381770", // user of global object at 0x02093260
        "00381190", // repeated user of global object at 0x02093260
        "019586e0", // indirect SDK trampoline
        "023e04a0"  // indirect trampoline destination reported by V8
    };

    private static final String[] GLOBALS = {
        "02065bc0", "02093260", "020a4d60", "020a4d68",
        "020a4d70", "020a4475",
        "02013378", "02013388", "02013398", "020133a8",
        "020133b8", "020133c8", "020133d8", "020133e8",
        "020f4120", "020f4121", "020f4122", "020f4123",
        "020f4124", "020f4125", "020f4126", "020f4127",
        "01c9c380", "000186a0", "01dfeff6"
    };

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File output = new File(desktop, "DDD_PAIRING_DEPENDENCY_AUDIT_V9.txt");

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(
                output.toPath(), StandardCharsets.UTF_8))) {
            out.println("PS5 DDD PAIRING-DEPENDENCY AUDIT V9");
            out.println("Program: " + currentProgram.getName());
            out.println("Language: " + currentProgram.getLanguageID());
            out.println("READ-ONLY STATIC ANALYSIS.");
            out.println("No target functions, IOCTLs or pairing operations are executed.");
            out.println("No network requests or patches are made.");
            out.println("No console pairing state is read or changed.");
            out.println();

            for (String target : TARGETS) {
                monitor.checkCancelled();
                Address address = toAddr(target);
                out.println("================================================================");
                out.println("TARGET 0x" + target);
                Function f = currentProgram.getFunctionManager().getFunctionAt(address);
                if (f == null) f = currentProgram.getFunctionManager().getFunctionContaining(address);
                if (f == null) {
                    out.println("NO FUNCTION AT OR CONTAINING TARGET");
                    dumpWindow(out, address, 32, 64);
                } else {
                    if (!f.getEntryPoint().equals(address)) {
                        out.println("Containing function: " + f.getName()
                                + " @ " + f.getEntryPoint());
                    }
                    dumpFunction(out, decompiler, f);
                }
                out.println();
            }

            out.println("================================================================");
            out.println("GLOBAL ADDRESS AUDIT — SYMBOL, VALUE, ALL STATIC XREFS");
            for (String global : GLOBALS) {
                monitor.checkCancelled();
                out.println("-- ADDRESS 0x" + global + " --");
                dumpDataAndRefs(out, toAddr(global));
            }

            out.println("================================================================");
            out.println("END OF REPORT");
        } finally {
            decompiler.dispose();
        }
        println("DDD_PAIRING_DEPENDENCY_AUDIT_V9 report written to: "
                + output.getAbsolutePath());
    }

    private void dumpFunction(PrintWriter out, DecompInterface decompiler, Function f)
            throws Exception {
        out.println("Name: " + f.getName());
        out.println("Entry: " + f.getEntryPoint());
        out.println("Body: " + f.getBody());
        out.println("Signature: " + f.getSignature());
        out.println("VARIABLE STORAGE:");
        Variable[] vars = f.getAllVariables();
        if (vars != null) {
            for (Variable v : vars) {
                out.println("  " + v.getName() + " | " + v.getDataType()
                        + " | length=" + v.getLength()
                        + " | storage=" + v.getVariableStorage());
            }
        }

        out.println("INCOMING REFERENCES:");
        dumpReferencesTo(out, f.getEntryPoint());

        out.println("DECOMPILATION:");
        DecompileResults result = decompiler.decompileFunction(f, 120, monitor);
        if (result != null && result.decompileCompleted()
                && result.getDecompiledFunction() != null) {
            out.println(result.getDecompiledFunction().getC());
        } else {
            out.println("<decompilation unavailable: "
                    + (result == null ? "no result" : result.getErrorMessage()) + ">");
        }

        out.println("OUTGOING CALL/DATA REFERENCES:");
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        int refsOut = 0;
        while (it.hasNext() && refsOut < 1200) {
            Instruction ins = it.next();
            Reference[] refs = currentProgram.getReferenceManager()
                    .getReferencesFrom(ins.getAddress());
            for (Reference ref : refs) {
                if (ref.getReferenceType().isCall() || ref.getReferenceType().isData()) {
                    Function callee = currentProgram.getFunctionManager()
                            .getFunctionContaining(ref.getToAddress());
                    out.println("  " + ref.getReferenceType() + " " + ins.getAddress()
                            + " -> " + ref.getToAddress()
                            + (callee == null ? "" : " | " + callee.getName()));
                    refsOut++;
                    if (refsOut >= 1200) break;
                }
            }
        }
        if (refsOut == 0) out.println("  <no call/data references found>");
        out.println("Reference entries exported: " + refsOut);

        out.println("INSTRUCTIONS (maximum 2600):");
        it = currentProgram.getListing().getInstructions(f.getBody(), true);
        int count = 0;
        while (it.hasNext() && count < 2600) {
            Instruction ins = it.next();
            out.println("  " + ins.getAddress() + "  " + ins);
            count++;
        }
        out.println("Instruction count exported: " + count);
    }

    private void dumpDataAndRefs(PrintWriter out, Address address) {
        Symbol symbol = currentProgram.getSymbolTable().getPrimarySymbol(address);
        out.println("  Symbol: " + (symbol == null ? "<none>" : symbol.toString()));
        Data data = currentProgram.getListing().getDataAt(address);
        if (data != null) {
            out.println("  Data: " + data.getDataType() + " | value=" + data.getValue());
        } else {
            CodeUnit cu = currentProgram.getListing().getCodeUnitAt(address);
            out.println("  Listing: " + (cu == null ? "<no defined code unit>" : cu.toString()));
        }
        dumpReferencesTo(out, address);
    }

    private void dumpReferencesTo(PrintWriter out, Address address) {
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(address);
        int count = 0;
        while (it.hasNext() && count < 800) {
            Reference ref = it.next();
            Function caller = currentProgram.getFunctionManager()
                    .getFunctionContaining(ref.getFromAddress());
            Instruction ins = currentProgram.getListing().getInstructionAt(ref.getFromAddress());
            out.println("  " + ref.getFromAddress() + " | "
                    + (caller == null ? "<no function>" : caller.getName())
                    + " | " + ref.getReferenceType()
                    + " | " + (ins == null ? "" : ins.toString()));
            count++;
        }
        if (count == 0) out.println("  <no static references>");
        if (count >= 800) out.println("  <reference list truncated>");
    }

    private void dumpWindow(PrintWriter out, Address center, int before, int after) {
        Instruction ins = currentProgram.getListing().getInstructionAt(center);
        if (ins == null) ins = currentProgram.getListing().getInstructionAfter(center);
        if (ins == null) {
            out.println("  <no instruction at/after requested address>");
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
        out.println("Window instruction count exported: " + count);
    }
}
