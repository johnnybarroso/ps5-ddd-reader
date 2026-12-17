// Ghidra 12.x Java script — DDD state-origin audit V8.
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

public class Export_DDD_STATE_ORIGIN_AUDIT_V8 extends GhidraScript {
    private static final String[] TARGETS = {
        "003c0250", // additional reader of DAT_020f4126 found by V7
        "003be720", // emulation gate mapping the eight flags to error states
        "003bea10", // caller/worker for emulation result
        "003bf810", // alternate caller/worker path referencing UnPairing
        "003c60d0", // pairing client configuration object
        "003c6700", // pairing-client initialization
        "003c68c0", // network/SSL/HTTP resource creation
        "003c8410", // CheckNetworkState-labelled routine
        "003820b0", // helper called by CheckNetworkState-labelled routine
        "019586e0"  // external/SDK helper called by FUN_003820b0
    };

    private static final String[] FLAGS = {
        "020f4120", "020f4121", "020f4122", "020f4123",
        "020f4124", "020f4125", "020f4126", "020f4127"
    };

    private static final String[] FLAG_POINTER_SLOTS = {
        "02013378", "02013388", "02013398", "020133a8",
        "020133b8", "020133c8", "020133d8", "020133e8"
    };

    private static final String[] OTHER_GLOBALS = {
        "02093260", "020a4d60", "020a4d70"
    };

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File output = new File(desktop, "DDD_STATE_ORIGIN_AUDIT_V8.txt");

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(
                output.toPath(), StandardCharsets.UTF_8))) {
            out.println("PS5 DDD STATE-ORIGIN AUDIT V8");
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
                    dumpWindow(out, address, 24, 48);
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
            out.println("FLAG XREF AUDIT — ALL READ/WRITE/OTHER REFERENCES");
            for (String flag : FLAGS) {
                out.println("-- FLAG 0x" + flag + " --");
                dumpDataAndRefs(out, toAddr(flag));
            }

            out.println("================================================================");
            out.println("POSSIBLE FLAG POINTER TABLE SLOTS");
            for (String slot : FLAG_POINTER_SLOTS) {
                out.println("-- SLOT 0x" + slot + " --");
                dumpDataAndRefs(out, toAddr(slot));
            }

            out.println("================================================================");
            out.println("OTHER GLOBALS USED BY THE NETWORK-STATE HELPER");
            for (String global : OTHER_GLOBALS) {
                out.println("-- GLOBAL 0x" + global + " --");
                dumpDataAndRefs(out, toAddr(global));
            }

            out.println("================================================================");
            out.println("END OF REPORT");
        } finally {
            decompiler.dispose();
        }
        println("DDD_STATE_ORIGIN_AUDIT_V8 report written to: "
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
        while (it.hasNext() && refsOut < 900) {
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
                    if (refsOut >= 900) break;
                }
            }
        }
        if (refsOut == 0) out.println("  <no call/data references found>");
        out.println("Reference entries exported: " + refsOut);

        out.println("INSTRUCTIONS (maximum 2200):");
        it = currentProgram.getListing().getInstructions(f.getBody(), true);
        int count = 0;
        while (it.hasNext() && count < 2200) {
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
        while (it.hasNext() && count < 600) {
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
        if (count >= 600) out.println("  <reference list truncated>");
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
