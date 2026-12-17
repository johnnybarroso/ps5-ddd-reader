// Ghidra 12.x Java script — READ-ONLY DDD network-gate audit.
// Does not execute target functions, IOCTLs, network requests or pairing operations.
// Does not patch program bytes or change target-console state.
//
// Exports the network pre-check, token helper routines and configuration setup
// referenced by the V5 registration-flow audit. Also exports a larger raw
// instruction window around the response-validation callsite 0x003C7AFC.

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

public class Export_DDD_NETWORK_GATE_AUDIT_V6 extends GhidraScript {
    private static final String[] TARGETS = {
        "003c8410", // CheckNetworkState(consumedRetryTime), referenced by Pairing flow
        "003aebf0", // Access Token helper
        "003aefc0", // Console Token helper
        "003be720", // DDD pairing emulation gate
        "003c60d0", // pairing-client config/state setup
        "003c6700", // pairing-client initialization/config validation
        "003c65a0", // pairing-client singleton accessor
        "003c8bd0", // authenticated HTTP request flow
        "00a8dd30", // local nonce/certificate/request generation
        "00a8e130", // local registration-request IOCTL wrapper
        "00a8e1c0"  // local registration-response validation IOCTL wrapper
    };

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File output = new File(desktop, "DDD_NETWORK_GATE_AUDIT_V6.txt");

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);

        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(
                output.toPath(), StandardCharsets.UTF_8))) {
            out.println("PS5 DDD NETWORK GATE AUDIT V6");
            out.println("Program: " + currentProgram.getName());
            out.println("Language: " + currentProgram.getLanguageID());
            out.println("READ-ONLY STATIC ANALYSIS.");
            out.println("No target functions or IOCTLs are executed.");
            out.println("No network requests are made; no program bytes are modified.");
            out.println("No console pairing state is read or changed.");
            out.println();

            for (String target : TARGETS) {
                monitor.checkCancelled();
                Address address = toAddr(target);
                Function function = currentProgram.getFunctionManager()
                        .getFunctionAt(address);

                out.println("================================================================");
                out.println("TARGET 0x" + target);
                if (function == null) {
                    function = currentProgram.getFunctionManager()
                            .getFunctionContaining(address);
                }
                if (function == null) {
                    out.println("NO FUNCTION AT OR CONTAINING TARGET");
                    out.println("RAW INSTRUCTION WINDOW:");
                    dumpWindow(out, address, 32, 64);
                    continue;
                }
                if (!function.getEntryPoint().equals(address)) {
                    out.println("Containing function selected: " + function.getName()
                            + " @ " + function.getEntryPoint());
                }
                dumpFunction(out, decompiler, function);
                out.println();
            }

            out.println("================================================================");
            out.println("PAIRING RESPONSE-VALIDATION CALLSITE — EXTENDED CONTEXT");
            Address callsite = toAddr("003c7afc");
            Function containing = currentProgram.getFunctionManager()
                    .getFunctionContaining(callsite);
            if (containing != null) {
                out.println("Containing function: " + containing.getName()
                        + " @ " + containing.getEntryPoint());
                out.println("Body: " + containing.getBody());
            } else {
                out.println("Ghidra has no containing function for 0x003C7AFC.");
            }
            dumpWindow(out, callsite, 260, 220);

            out.println("================================================================");
            out.println("REFERENCES TO KEY HELPERS");
            for (String target : new String[] {
                    "003c8410", "003aebf0", "003aefc0",
                    "003be720", "003c60d0", "003c6700", "003c8bd0" }) {
                out.println("-- 0x" + target + " --");
                dumpReferencesTo(out, toAddr(target));
            }

            out.println("================================================================");
            out.println("END OF REPORT");
        } finally {
            decompiler.dispose();
        }

        println("DDD_NETWORK_GATE_AUDIT_V6 report written to: "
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
                out.println("  " + variable.getName()
                        + " | " + variable.getDataType()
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

        out.println("OUTGOING CALLS:");
        InstructionIterator calls = currentProgram.getListing()
                .getInstructions(f.getBody(), true);
        int callCount = 0;
        while (calls.hasNext() && callCount < 600) {
            Instruction instruction = calls.next();
            // Ghidra 12.x returns Reference[] for getReferencesFrom(Address).
            Reference[] references = currentProgram.getReferenceManager()
                    .getReferencesFrom(instruction.getAddress());
            for (Reference reference : references) {
                if (reference.getReferenceType().isCall()) {
                    Function callee = currentProgram.getFunctionManager()
                            .getFunctionContaining(reference.getToAddress());
                    out.println("  " + instruction.getAddress() + " | "
                            + instruction + " | target=" + reference.getToAddress()
                            + " | " + (callee == null ? "<no function>" : callee.getName()));
                    callCount++;
                    if (callCount >= 600) break;
                }
            }
        }
        if (callCount == 0) out.println("  <no direct call references found>");

        out.println("INSTRUCTIONS (maximum 2500):");
        InstructionIterator instructions = currentProgram.getListing()
                .getInstructions(f.getBody(), true);
        int count = 0;
        while (instructions.hasNext() && count < 2500) {
            Instruction instruction = instructions.next();
            out.println("  " + instruction.getAddress() + "  " + instruction);
            count++;
        }
        out.println("Instruction count exported: " + count);
    }

    private void dumpWindow(PrintWriter out, Address center, int before, int after) {
        Instruction instruction = currentProgram.getListing().getInstructionAt(center);
        if (instruction == null) {
            instruction = currentProgram.getListing().getInstructionAfter(center);
        }
        if (instruction == null) {
            out.println("  <no decoded instruction at/after requested address>");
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
        out.println("  Window instruction count: " + count);
    }

    private void dumpReferencesTo(PrintWriter out, Address target) {
        ReferenceIterator references = currentProgram.getReferenceManager()
                .getReferencesTo(target);
        int count = 0;
        while (references.hasNext() && count < 300) {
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
        if (count == 0) out.println("  <none>");
    }
}
