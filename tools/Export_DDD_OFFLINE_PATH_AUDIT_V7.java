// Ghidra 12.x Java script — DDD offline-path audit V7.
// READ-ONLY STATIC ANALYSIS ONLY.
// Does not execute target functions, IOCTLs, network requests or pairing operations.
// Does not patch bytes, alter symbols, or change console state.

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

public class Export_DDD_OFFLINE_PATH_AUDIT_V7 extends GhidraScript {
    private static final String[] TARGETS = {
        "003820b0", // helper reached from the V6 CheckNetworkState-labelled routine
        "003c7cc0", // helper called during the DDD status/pairing flow
        "003c68c0", // pairing-client initialization helper
        "003c7cc0", // retain explicit second reference in report target index
        "003c8210", // nearby helper candidate; exported only if a function starts here
        "003be720", // DDD emulation result gate from V6
        "003c8bd0", // authenticated HTTP ServerRequest from V5/V6
        "00a8e460", // DDD status wrapper (read-only status path)
        "00a8e130", // registration-request IOCTL wrapper
        "00a8e1c0"  // registration-response validation IOCTL wrapper
    };

    private static final String[] GLOBALS = {
        "020f4120", "020f4121", "020f4122", "020f4123",
        "020f4124", "020f4125", "020f4126", "020f4127"
    };

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File output = new File(desktop, "DDD_OFFLINE_PATH_AUDIT_V7.txt");

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(
                output.toPath(), StandardCharsets.UTF_8))) {
            out.println("PS5 DDD OFFLINE-PATH AUDIT V7");
            out.println("Program: " + currentProgram.getName());
            out.println("Language: " + currentProgram.getLanguageID());
            out.println("READ-ONLY STATIC ANALYSIS.");
            out.println("No target functions, IOCTLs or pairing operations are executed.");
            out.println("No network requests are made and no program bytes are modified.");
            out.println("No console pairing state is read or changed.");
            out.println();

            for (String target : TARGETS) {
                monitor.checkCancelled();
                Address address = toAddr(target);
                Function function = currentProgram.getFunctionManager().getFunctionAt(address);
                if (function == null) {
                    function = currentProgram.getFunctionManager().getFunctionContaining(address);
                }
                out.println("================================================================");
                out.println("TARGET 0x" + target);
                if (function == null) {
                    out.println("NO FUNCTION AT OR CONTAINING TARGET");
                    dumpWindow(out, address, 24, 48);
                } else {
                    if (!function.getEntryPoint().equals(address)) {
                        out.println("Containing function selected: " + function.getName()
                                + " @ " + function.getEntryPoint());
                    }
                    dumpFunction(out, decompiler, function);
                }
                out.println();
            }

            out.println("================================================================");
            out.println("PAIRING CONTROL-FLOW RANGE 0x003C6E9D–0x003C7CAE");
            dumpRange(out, toAddr("003c6e9d"), toAddr("003c7cae"), 1800);

            out.println("================================================================");
            out.println("CALLSITE CONTEXT: 0x003C77EE (V6 CheckNetworkState-labelled call)");
            dumpWindow(out, toAddr("003c77ee"), 40, 60);

            out.println("================================================================");
            out.println("CALLSITE CONTEXT: 0x003C7AFC (response-validation wrapper call)");
            dumpWindow(out, toAddr("003c7afc"), 40, 60);

            out.println("================================================================");
            out.println("XREF AUDIT FOR STATUS/EMULATION FLAGS DAT_020F4120–DAT_020F4127");
            for (String global : GLOBALS) {
                Address address = toAddr(global);
                out.println("-- 0x" + global + " --");
                dumpSymbolAndData(out, address);
                dumpReferencesTo(out, address);
            }

            out.println("================================================================");
            out.println("REFERENCES TO KEY ROUTINES");
            for (String target : new String[] {
                    "003820b0", "003c7cc0", "003c68c0", "003be720",
                    "003c8bd0", "00a8e460", "00a8e130", "00a8e1c0" }) {
                out.println("-- 0x" + target + " --");
                dumpReferencesTo(out, toAddr(target));
            }

            out.println("================================================================");
            out.println("END OF REPORT");
        } finally {
            decompiler.dispose();
        }
        println("DDD_OFFLINE_PATH_AUDIT_V7 report written to: "
                + output.getAbsolutePath());
    }

    private void dumpFunction(PrintWriter out, DecompInterface decompiler, Function f)
            throws Exception {
        out.println("Name: " + f.getName());
        out.println("Entry: " + f.getEntryPoint());
        out.println("Body: " + f.getBody());
        out.println("Signature: " + f.getSignature());

        out.println("VARIABLE STORAGE:");
        Variable[] variables = f.getAllVariables();
        if (variables != null) {
            for (Variable variable : variables) {
                out.println("  " + variable.getName() + " | " + variable.getDataType()
                        + " | length=" + variable.getLength()
                        + " | storage=" + variable.getVariableStorage());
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

        out.println("OUTGOING CALLS AND DATA REFERENCES:");
        InstructionIterator iterator = currentProgram.getListing()
                .getInstructions(f.getBody(), true);
        int emitted = 0;
        while (iterator.hasNext() && emitted < 700) {
            Instruction instruction = iterator.next();
            Reference[] refs = currentProgram.getReferenceManager()
                    .getReferencesFrom(instruction.getAddress());
            for (Reference ref : refs) {
                if (ref.getReferenceType().isCall()) {
                    Function callee = currentProgram.getFunctionManager()
                            .getFunctionContaining(ref.getToAddress());
                    out.println("  CALL " + instruction.getAddress() + " -> "
                            + ref.getToAddress() + " | "
                            + (callee == null ? "<no function>" : callee.getName()));
                    emitted++;
                } else if (ref.getReferenceType().isData()) {
                    out.println("  DATA " + instruction.getAddress() + " -> "
                            + ref.getToAddress() + " | " + ref.getReferenceType());
                    emitted++;
                }
                if (emitted >= 700) break;
            }
        }
        if (emitted == 0) out.println("  <no call/data references found>");
        out.println("Reference entries exported: " + emitted);

        out.println("INSTRUCTIONS (maximum 1800):");
        iterator = currentProgram.getListing().getInstructions(f.getBody(), true);
        int count = 0;
        while (iterator.hasNext() && count < 1800) {
            Instruction instruction = iterator.next();
            out.println("  " + instruction.getAddress() + "  " + instruction);
            count++;
        }
        out.println("Instruction count exported: " + count);
    }

    private void dumpRange(PrintWriter out, Address start, Address end, int maximum) {
        Instruction instruction = currentProgram.getListing().getInstructionAt(start);
        if (instruction == null) instruction = currentProgram.getListing().getInstructionAfter(start);
        if (instruction == null) {
            out.println("  <no instruction found at or after range start>");
            return;
        }
        int count = 0;
        while (instruction != null
                && instruction.getAddress().compareTo(end) <= 0
                && count < maximum) {
            out.println("  " + instruction.getAddress() + "  " + instruction);
            instruction = currentProgram.getListing()
                    .getInstructionAfter(instruction.getAddress());
            count++;
        }
        out.println("Range instruction count exported: " + count);
        if (count >= maximum) out.println("<range truncated at configured maximum>");
    }

    private void dumpWindow(PrintWriter out, Address center, int before, int after) {
        Instruction instruction = currentProgram.getListing().getInstructionAt(center);
        if (instruction == null) instruction = currentProgram.getListing().getInstructionAfter(center);
        if (instruction == null) {
            out.println("  <no instruction at/after requested address>");
            return;
        }
        for (int i = 0; i < before; i++) {
            Instruction previous = currentProgram.getListing()
                    .getInstructionBefore(instruction.getAddress());
            if (previous == null) break;
            instruction = previous;
        }
        int count = 0;
        int maximum = before + after + 1;
        while (instruction != null && count < maximum) {
            out.println("  " + instruction.getAddress() + "  " + instruction);
            instruction = currentProgram.getListing()
                    .getInstructionAfter(instruction.getAddress());
            count++;
        }
        out.println("Window instruction count exported: " + count);
    }

    private void dumpSymbolAndData(PrintWriter out, Address address) {
        Symbol symbol = currentProgram.getSymbolTable().getPrimarySymbol(address);
        out.println("  Symbol: " + (symbol == null ? "<no primary symbol>" : symbol.toString()));
        Data data = currentProgram.getListing().getDataAt(address);
        if (data != null) {
            out.println("  Data: " + data.getDataType() + " | value=" + data.getValue());
        } else {
            CodeUnit unit = currentProgram.getListing().getCodeUnitAt(address);
            out.println("  Listing unit: " + (unit == null ? "<no defined code unit>" : unit.toString()));
        }
        out.println("  Note: a lack of static references does not prove the value is unused; it may be accessed indirectly.");
    }

    private void dumpReferencesTo(PrintWriter out, Address target) {
        ReferenceIterator references = currentProgram.getReferenceManager()
                .getReferencesTo(target);
        int count = 0;
        while (references.hasNext() && count < 500) {
            Reference reference = references.next();
            Function caller = currentProgram.getFunctionManager()
                    .getFunctionContaining(reference.getFromAddress());
            Instruction instruction = currentProgram.getListing()
                    .getInstructionAt(reference.getFromAddress());
            out.println("  " + reference.getFromAddress()
                    + " | " + (caller == null ? "<no function>" : caller.getName())
                    + " | " + reference.getReferenceType()
                    + " | " + (instruction == null ? "" : instruction.toString()));
            count++;
        }
        if (count == 0) out.println("  <no static references>");
        if (count >= 500) out.println("  <reference list truncated>");
    }
}
