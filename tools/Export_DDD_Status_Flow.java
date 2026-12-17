// PS5 DDD Status Flow Audit - native Ghidra Java script.
// Exports decompilation, signatures, references and instruction windows for DDD/SBL routines.
// Ghidra 12.2 compatible; native Java script, no PyGhidra/JPype bridge required.
// READ-ONLY: does not modify the program, invoke device IOCTLs, or contact the PS5.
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
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;

public class Export_DDD_Status_Flow extends GhidraScript {

    private final String[][] targets = {
        {"003bad80", "ShellCore getDddPairingStatus"},
        {"003bb7d0", "ShellCore checkDddPairingStatus / status mapping"},
        {"00a8e460", "Low-level DDD status wrapper: IOCTL 0xC0284401 and 0xC0284406"},
        {"00a8de80", "Read DDD drive certificate (0xE0 bytes)"},
        {"00a8e710", "Open helper for certificate retrieval"},
        {"00a8e770", "SCSI command helper for certificate retrieval"},
        {"00a8e130", "Registration request wrapper: IOCTL 0xC0284402 (analysis only)"},
        {"00a8e1c0", "Registration response validation: IOCTL 0xC0284403 (analysis only)"},
        {"00a8e2a0", "Pairing deletion request: IOCTL 0xC0284404 (analysis only; never invoked)"},
        {"003c8bd0", "Authenticated DDD ServerRequest flow"}
    };

    private void writeLine(BufferedWriter writer, String value) throws Exception {
        writer.write(value == null ? "null" : value);
        writer.newLine();
    }

    private Function findFunction(Address address) {
        Function fn = currentProgram.getFunctionManager().getFunctionAt(address);
        if (fn == null) {
            fn = currentProgram.getFunctionManager().getFunctionContaining(address);
        }
        return fn;
    }

    private void writeReferences(BufferedWriter writer, Address address) throws Exception {
        writeLine(writer, "References to entry:");
        ReferenceIterator iterator =
            currentProgram.getReferenceManager().getReferencesTo(address);
        int count = 0;
        while (iterator.hasNext()) {
            Reference reference = iterator.next();
            Address from = reference.getFromAddress();
            Function owner = findFunction(from);
            String ownerName = owner == null ? "<no function>" : owner.getName();
            writeLine(writer, "  " + from + " | " + ownerName + " | " +
                reference.getReferenceType());
            count++;
        }
        if (count == 0) {
            writeLine(writer, "  <no references>");
        }
    }

    private void writeInstructions(BufferedWriter writer, Address address) throws Exception {
        writeLine(writer, "--- INSTRUCTIONS ---");
        InstructionIterator iterator =
            currentProgram.getListing().getInstructions(address, true);
        int count = 0;
        long start = address.getOffset();
        while (iterator.hasNext() && count < 100) {
            Instruction instruction = iterator.next();
            if (count > 0 && instruction.getAddress().getOffset() - start > 0x300) {
                break;
            }
            writeLine(writer, "  " + instruction.getAddress() + "  " + instruction);
            count++;
        }
        if (count == 0) {
            writeLine(writer, "  <no decoded instructions>");
        }
    }

    @Override
    public void run() throws Exception {
        if (currentProgram == null) {
            printerr("Open the decrypted SceShellCore.elf in CodeBrowser first.");
            return;
        }

        File home = new File(System.getProperty("user.home"));
        File desktop = new File(home, "Desktop");
        File outputDir = desktop.isDirectory() ? desktop : home;
        File report = new File(outputDir, "DDD_STATUS_FLOW_AUDIT.txt");
        File errorReport = new File(outputDir, "DDD_STATUS_FLOW_ERROR.txt");

        DecompInterface decompiler = new DecompInterface();
        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(report), StandardCharsets.UTF_8))) {

            decompiler.openProgram(currentProgram);
            writeLine(writer, "PS5 DDD STATUS FLOW AUDIT");
            writeLine(writer, "Program: " + currentProgram.getName());
            writeLine(writer, "Language: " + currentProgram.getLanguageID());
            writeLine(writer, "Compiler: " + currentProgram.getCompilerSpec().getCompilerSpecID());
            writeLine(writer, "Image base: " + currentProgram.getImageBase());
            writeLine(writer, "READ-ONLY REPORT. No IOCTL is issued; no program bytes are changed.");

            for (String[] target : targets) {
                monitor.checkCanceled();
                String hex = target[0];
                Address address = currentProgram.getAddressFactory()
                    .getDefaultAddressSpace().getAddress(Long.parseLong(hex, 16));
                Function function = findFunction(address);

                writeLine(writer, "");
                writeLine(writer, "==============================================================================");
                writeLine(writer, "TARGET 0x" + hex + " | " + target[1]);

                if (function == null) {
                    writeLine(writer, "Function: not defined at/containing target");
                }
                else {
                    writeLine(writer, "Name: " + function.getName());
                    writeLine(writer, "Entry: " + function.getEntryPoint());
                    writeLine(writer, "Body: " + function.getBody());
                    writeLine(writer, "Calling convention: " + function.getCallingConventionName());
                    writeLine(writer, "Signature: " + function.getSignature());
                    writeReferences(writer, function.getEntryPoint());

                    DecompileResults result =
                        decompiler.decompileFunction(function, 120, monitor);
                    if (result != null && result.decompileCompleted() &&
                            result.getDecompiledFunction() != null) {
                        writeLine(writer, "--- DECOMPILATION ---");
                        writeLine(writer, result.getDecompiledFunction().getC());
                    }
                    else {
                        String message = result == null ? "no result" : result.getErrorMessage();
                        writeLine(writer, "Decompilation incomplete: " + message);
                    }
                }

                writeInstructions(writer, address);
            }

            writeLine(writer, "");
            writeLine(writer, "END OF REPORT");
        }
        catch (Exception exception) {
            try (BufferedWriter errorWriter = new BufferedWriter(
                    new OutputStreamWriter(new FileOutputStream(errorReport),
                        StandardCharsets.UTF_8))) {
                writeLine(errorWriter, "DDD audit failed:");
                writeLine(errorWriter, exception.toString());
                for (StackTraceElement element : exception.getStackTrace()) {
                    writeLine(errorWriter, "  at " + element.toString());
                }
            }
            throw exception;
        }
        finally {
            decompiler.dispose();
        }

        println("DDD audit saved to: " + report.getAbsolutePath());
    }
}
