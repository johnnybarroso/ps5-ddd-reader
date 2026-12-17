// Ghidra 12.x Java script — READ-ONLY static registration-flow audit.
// Does not execute IOCTLs, make network requests, modify program bytes,
// change analysis state, or write to the target console.
// Exports decompilation, stack-variable storage, call xrefs and assembly.
//
// Purpose: document the ShellCore registration/response-validation path.
// This is an audit aid only; it is not a pairing or activation implementation.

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

public class Export_DDD_REGISTRATION_AUDIT_V5 extends GhidraScript {
    private static final String[] TARGETS = {
        "00a8dd30", // nonce acquisition and certificate request orchestration
        "00a8e130", // local registration request construction (0xC0284402)
        "00a8e1c0", // server response validation (0xC0284403)
        "00a8e2a0", // delete/unpair wrapper — inspect references only; never execute
        "003c8bd0", // authenticated service request path
        "003c6e90", // higher-level DDD pairing flow
        "003bea10", // DDD pairing sync/orchestration
        "003bad80", // status getter, for comparison with prior findings
        "00a8e460"  // status wrapper, for comparison with prior findings
    };

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File output = new File(desktop, "DDD_REGISTRATION_AUDIT_V5.txt");

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);

        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(
                output.toPath(), StandardCharsets.UTF_8))) {
            out.println("PS5 DDD REGISTRATION FLOW AUDIT V5");
            out.println("Program: " + currentProgram.getName());
            out.println("Language: " + currentProgram.getLanguageID());
            out.println("READ-ONLY STATIC ANALYSIS.");
            out.println("No IOCTLs executed; no network requests; no program bytes changed.");
            out.println("No target-console state is read or modified.");
            out.println();
            out.println("IMPORTANT: The delete/unpair wrapper is included only as a static");
            out.println("comparison target. This script does not invoke or emulate it.");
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
                    if (function == null) {
                        out.println("NO FUNCTION AT OR CONTAINING TARGET");
                        continue;
                    }
                    out.println("Containing function selected: " + function.getName()
                            + " @ " + function.getEntryPoint());
                }

                dumpFunction(out, decompiler, function);
                out.println();
            }

            out.println("================================================================");
            out.println("RAW CALLSITE WINDOW AROUND RESPONSE VALIDATION 0x003C7AFC");
            dumpWindow(out, toAddr("003c7afc"), 64, 100);

            out.println("================================================================");
            out.println("REFERENCES TO REGISTRATION / NETWORK WRAPPERS");
            for (String target : new String[] {
                    "00a8e130", "00a8e1c0", "00a8e2a0", "003c8bd0", "00a8dd30" }) {
                out.println("-- 0x" + target + " --");
                dumpReferencesTo(out, toAddr(target));
            }

            out.println("================================================================");
            out.println("END OF REPORT");
        } finally {
            decompiler.dispose();
        }

        println("DDD_REGISTRATION_AUDIT_V5 report written to: "
                + output.getAbsolutePath());
    }

    private void dumpFunction(PrintWriter out, DecompInterface decompiler, Function f)
            throws Exception {
        out.println("Name: " + f.getName());
        out.println("Entry: " + f.getEntryPoint());
        out.println("Body: " + f.getBody());
        out.println("Signature: " + f.getSignature());
        out.println("VARIABLE STORAGE (stack offsets relative to function entry SP):");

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
        while (calls.hasNext() && callCount < 500) {
            Instruction instruction = calls.next();
            // Ghidra 12.x getReferencesFrom(Address) returns Reference[], not an iterator.
            Reference[] refs = currentProgram.getReferenceManager()
                    .getReferencesFrom(instruction.getAddress());
            for (Reference reference : refs) {
                if (reference.getReferenceType().isCall()) {
                    Function callee = currentProgram.getFunctionManager()
                            .getFunctionContaining(reference.getToAddress());
                    out.println("  " + instruction.getAddress() + " | "
                            + instruction + " | target=" + reference.getToAddress()
                            + " | " + (callee == null ? "<no function>" : callee.getName()));
                    callCount++;
                    if (callCount >= 500) break;
                }
            }
        }
        if (callCount == 0) out.println("  <no direct call references found>");

        out.println("INSTRUCTIONS (maximum 3000):");
        InstructionIterator instructions = currentProgram.getListing()
                .getInstructions(f.getBody(), true);
        int instructionCount = 0;
        while (instructions.hasNext() && instructionCount < 3000) {
            Instruction instruction = instructions.next();
            out.println("  " + instruction.getAddress() + "  " + instruction);
            instructionCount++;
        }
        out.println("Instruction count exported: " + instructionCount);
    }

    private void dumpWindow(PrintWriter out, Address center, int before, int after) {
        Instruction instruction = currentProgram.getListing().getInstructionAt(center);
        if (instruction == null) instruction = currentProgram.getListing().getInstructionAfter(center);
        if (instruction == null) {
            out.println("  <no decoded instruction at or after requested address>");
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
