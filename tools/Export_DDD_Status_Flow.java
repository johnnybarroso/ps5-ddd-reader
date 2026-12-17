// PS5 DDD Status Flow Audit - Ghidra 12.2 native Java script.
// Read-only static analysis; does not invoke device IOCTLs or modify the program.
// @author PS5 DDD Research
// @category PS5.DDD
// @menupath Tools.PS5 DDD.Export Status Flow

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;

public class Export_DDD_Status_Flow extends GhidraScript {

    private static final String[][] TARGETS = {
        {"003bad80", "ShellCore DDD pairing status getter"},
        {"003bb7d0", "ShellCore DDD status interpretation"},
        {"00a8e460", "Low-level DDD status wrapper"},
        {"00a8de80", "Drive certificate retrieval"},
        {"00a8e710", "Certificate helper: open device"},
        {"00a8e770", "Certificate helper: SCSI command"},
        {"00a8e130", "Registration request wrapper; analysis only"},
        {"00a8e1c0", "Registration response validation; analysis only"},
        {"00a8e2a0", "Deletion request wrapper; analysis only, never invoked"},
        {"003c8bd0", "Authenticated DDD server request flow"}
    };

    private void out(BufferedWriter w, String s) throws Exception {
        w.write(s == null ? "null" : s);
        w.newLine();
    }

    private Function functionAt(Address a) {
        Function f = currentProgram.getFunctionManager().getFunctionAt(a);
        if (f == null) {
            f = currentProgram.getFunctionManager().getFunctionContaining(a);
        }
        return f;
    }

    private void references(BufferedWriter w, Address a) throws Exception {
        out(w, "REFERENCES:");
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(a);
        int count = 0;
        while (it.hasNext()) {
            Reference r = it.next();
            Function owner = functionAt(r.getFromAddress());
            String ownerName = owner == null ? "<no function>" : owner.getName();
            out(w, "  " + r.getFromAddress() + " | " + ownerName + " | " + r.getReferenceType());
            count++;
        }
        if (count == 0) out(w, "  <none>");
    }

    private void instructions(BufferedWriter w, Address a) throws Exception {
        out(w, "INSTRUCTIONS:");
        InstructionIterator it = currentProgram.getListing().getInstructions(a, true);
        long base = a.getOffset();
        int count = 0;
        while (it.hasNext() && count < 80) {
            Instruction ins = it.next();
            if (count > 0 && ins.getAddress().getOffset() - base > 0x200) break;
            out(w, "  " + ins.getAddress() + "  " + ins);
            count++;
        }
        if (count == 0) out(w, "  <none>");
    }

    @Override
    public void run() throws Exception {
        if (currentProgram == null) {
            printerr("No program is open. Open SceShellCore.elf in CodeBrowser.");
            return;
        }

        File home = new File(System.getProperty("user.home"));
        File desktop = new File(home, "Desktop");
        File destination = desktop.isDirectory() ? desktop : home;
        File report = new File(destination, "DDD_STATUS_FLOW_AUDIT.txt");

        DecompInterface decompiler = new DecompInterface();
        BufferedWriter writer = null;
        int completedTargets = 0;
        try {
            writer = new BufferedWriter(new FileWriter(report, false));
            decompiler.openProgram(currentProgram);
            out(writer, "PS5 DDD STATUS FLOW AUDIT");
            out(writer, "Program: " + currentProgram.getName());
            out(writer, "Language: " + currentProgram.getLanguageID());
            out(writer, "Compiler: " + currentProgram.getCompilerSpec().getCompilerSpecID());
            out(writer, "Image base: " + currentProgram.getImageBase());
            out(writer, "READ-ONLY. No device IOCTLs are executed; program bytes are not changed.");
            out(writer, "Targets configured: " + TARGETS.length);
            writer.flush();

            for (int i = 0; i < TARGETS.length; i++) {
                String hex = TARGETS[i][0];
                out(writer, "");
                out(writer, "============================================================");
                out(writer, "TARGET " + (i + 1) + "/" + TARGETS.length + " 0x" + hex + " | " + TARGETS[i][1]);
                writer.flush();

                try {
                    Address a = currentProgram.getAddressFactory().getDefaultAddressSpace()
                        .getAddress(Long.parseLong(hex, 16));
                    if (a == null) {
                        out(writer, "Address is not valid in the default address space.");
                        writer.flush();
                        continue;
                    }

                    Function f = functionAt(a);
                    if (f == null) {
                        out(writer, "Function not defined at or containing this address.");
                    }
                    else {
                        out(writer, "Name: " + f.getName());
                        out(writer, "Entry: " + f.getEntryPoint());
                        out(writer, "Body: " + f.getBody());
                        out(writer, "Calling convention: " + f.getCallingConventionName());
                        out(writer, "Signature: " + f.getSignature());
                        references(writer, f.getEntryPoint());

                        DecompileResults result = decompiler.decompileFunction(f, 90, monitor);
                        if (result != null && result.decompileCompleted() && result.getDecompiledFunction() != null) {
                            out(writer, "DECOMPILATION:");
                            out(writer, result.getDecompiledFunction().getC());
                        }
                        else {
                            out(writer, "Decompilation incomplete: " +
                                (result == null ? "no result" : result.getErrorMessage()));
                        }
                    }
                    instructions(writer, a);
                    completedTargets++;
                }
                catch (Exception targetError) {
                    out(writer, "TARGET ERROR: " + targetError.toString());
                    printerr("DDD audit target 0x" + hex + " failed: " + targetError.toString());
                }
                writer.flush();
            }

            out(writer, "");
            out(writer, "Targets processed: " + completedTargets + "/" + TARGETS.length);
            out(writer, "END OF REPORT");
            writer.flush();
            println("DDD audit saved: " + report.getAbsolutePath());
            println("Targets processed: " + completedTargets + "/" + TARGETS.length);
        }
        catch (Exception e) {
            printerr("DDD audit failed: " + e.toString());
            throw e;
        }
        finally {
            if (writer != null) writer.close();
            decompiler.dispose();
        }
    }
}
