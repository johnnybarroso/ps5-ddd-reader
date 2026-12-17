// Ghidra 12.x native Java script. READ-ONLY audit; does not execute target IOCTLs
// and does not modify program bytes.
// Exports the DDD status wrapper, CAM device-open path, ioctl wrapper call sites,
// and cross-references needed to validate the 0x28-byte DDD ioctl argument.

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

public class Export_DDD_IOCTL_ABI_V3 extends GhidraScript {

    private static final String[] TARGETS = {
        "00a8e460", // DDD status wrapper: nonce + optional certificate + status ioctl
        "00a8de80", // optional SCSI certificate retrieval
        "00a8e710", // CAM device open helper
        "0159b4d0", // CAM-aware path open helper
        "0159b530", // /dev/xpt0 CAMGETPASSTHRU lookup
        "0159bb10", // final device-open helper called after CAM lookup
        "01959b10", // open wrapper
        "01959170", // ioctl wrapper
        "019588b0"  // close wrapper
    };

    @Override
    public void run() throws Exception {
        String home = System.getProperty("user.home");
        File desktop = new File(home, "Desktop");
        if (!desktop.isDirectory()) desktop = new File(home);
        File output = new File(desktop, "DDD_IOCTL_ABI_V3.txt");

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);

        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(
                output.toPath(), StandardCharsets.UTF_8))) {
            out.println("PS5 DDD IOCTL ABI AUDIT V3");
            out.println("Program: " + currentProgram.getName());
            out.println("Language: " + currentProgram.getLanguageID());
            out.println("READ-ONLY. No IOCTLs executed. No program bytes changed.");
            out.println("Focus: status ioctl argument, optional certificate path, and device open helper.");
            out.println();

            for (String textAddress : TARGETS) {
                monitor.checkCancelled();
                Address address = toAddr(textAddress);
                Function function = currentProgram.getFunctionManager().getFunctionAt(address);
                out.println("============================================================");
                out.println("TARGET 0x" + textAddress);
                if (function == null) {
                    out.println("NO FUNCTION AT ADDRESS");
                    continue;
                }
                dumpFunction(out, decompiler, function);
            }

            dumpIoctlCallers(out);
            dumpStatusWrapperCallers(out);
            out.println("============================================================");
            out.println("END OF REPORT");
        }
        decompiler.dispose();
        println("DDD IOCTL ABI V3 report written to: " + output.getAbsolutePath());
    }

    private void dumpFunction(PrintWriter out, DecompInterface decompiler, Function function)
            throws Exception {
        out.println("Name: " + function.getName());
        out.println("Entry: " + function.getEntryPoint());
        out.println("Body: " + function.getBody());
        out.println("Signature: " + function.getSignature());
        out.println("VARIABLES / STORAGE:");
        Variable[] variables = function.getAllVariables();
        if (variables == null || variables.length == 0) {
            out.println("  <none reported>");
        } else {
            for (Variable variable : variables) {
                out.println("  " + variable.getName() + " | " + variable.getDataType()
                    + " | length=" + variable.getLength()
                    + " | storage=" + variable.getVariableStorage());
            }
        }

        out.println("REFERENCES TO ENTRY:");
        ReferenceIterator refs = currentProgram.getReferenceManager()
                .getReferencesTo(function.getEntryPoint());
        int refCount = 0;
        while (refs.hasNext() && refCount < 250) {
            Reference ref = refs.next();
            Function caller = currentProgram.getFunctionManager()
                    .getFunctionContaining(ref.getFromAddress());
            out.println("  " + ref.getFromAddress() + " | "
                + (caller == null ? "<no function>" : caller.getName())
                + " | " + ref.getReferenceType());
            refCount++;
        }
        if (refCount == 0) out.println("  <none>");

        out.println("DECOMPILATION:");
        DecompileResults result = decompiler.decompileFunction(function, 60, monitor);
        if (result != null && result.decompileCompleted()
                && result.getDecompiledFunction() != null) {
            out.println(result.getDecompiledFunction().getC());
        } else {
            out.println("<decompilation unavailable: "
                + (result == null ? "no result" : result.getErrorMessage()) + ">");
        }

        out.println("INSTRUCTIONS (max 1200):");
        InstructionIterator instructions = currentProgram.getListing()
                .getInstructions(function.getBody(), true);
        int count = 0;
        while (instructions.hasNext() && count < 1200) {
            Instruction instruction = instructions.next();
            out.println("  " + instruction.getAddress() + "  " + instruction);
            count++;
        }
    }

    private void dumpIoctlCallers(PrintWriter out) throws Exception {
        out.println();
        out.println("============================================================");
        out.println("CALL SITES TO IOCTL WRAPPER 0x01959170");
        Address wrapper = toAddr("01959170");
        ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(wrapper);
        int count = 0;
        while (refs.hasNext() && count < 300) {
            Reference ref = refs.next();
            Function caller = currentProgram.getFunctionManager()
                    .getFunctionContaining(ref.getFromAddress());
            if (caller == null) continue;
            out.println("CALLER " + caller.getName() + " @ " + caller.getEntryPoint()
                + " ; callsite=" + ref.getFromAddress());
            InstructionIterator it = currentProgram.getListing()
                    .getInstructions(caller.getBody(), true);
            int emitted = 0;
            while (it.hasNext()) {
                Instruction ins = it.next();
                long distance = ins.getAddress().subtract(ref.getFromAddress());
                if (distance > -64 && distance < 16) {
                    out.println("  " + ins.getAddress() + "  " + ins);
                    emitted++;
                }
            }
            if (emitted == 0) out.println("  <no nearby instructions>");
            count++;
        }
        if (count == 0) out.println("<no direct references found>");
    }

    private void dumpStatusWrapperCallers(PrintWriter out) throws Exception {
        out.println();
        out.println("============================================================");
        out.println("CALL SITES TO DDD STATUS WRAPPER 0x00A8E460");
        Address wrapper = toAddr("00a8e460");
        ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(wrapper);
        int count = 0;
        while (refs.hasNext() && count < 100) {
            Reference ref = refs.next();
            Function caller = currentProgram.getFunctionManager()
                    .getFunctionContaining(ref.getFromAddress());
            out.println("  " + ref.getFromAddress() + " | "
                + (caller == null ? "<no function>" : caller.getName())
                + " | " + ref.getReferenceType());
            count++;
        }
        if (count == 0) out.println("<no references found>");
    }
}
