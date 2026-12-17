// PS5 DDD CAM Internals Audit - Ghidra 12.2 native Java script.
// Static, read-only export of CAM helper functions used by ShellCore's DDD path.
// Does not invoke IOCTLs, communicate with the PS5, or modify program bytes.
// @author PS5 DDD Research
// @category PS5.DDD
// @menupath Tools.PS5 DDD.Export CAM Internals

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;

public class Export_DDD_CAM_Internals extends GhidraScript {

    private static final String[][] TARGETS = {
        {"0159b240", "CAM CCB allocation/initialization helper"},
        {"0159b220", "CAM CCB submission helper"},
        {"0159ea80", "SCSI sense-data extraction helper"},
        {"0195d870", "0x4000-byte transfer-buffer allocation helper"},
        {"0159b4d0", "Open helper used by /dev/cd0 path"},
        {"0159bfe0", "Close helper used by /dev/cd0 path"},
        {"01959b10", "Open wrapper used by /dev/ddd path"},
        {"01959170", "ioctl wrapper used by DDD IOCTL calls"},
        {"019588b0", "Close wrapper used by /dev/ddd path"},
        {"01958670", "Error retrieval helper used after failed IOCTL"}
    };

    private void line(BufferedWriter w, String s) throws Exception {
        w.write(s == null ? "null" : s);
        w.newLine();
    }

    private Function findFunction(Address a) {
        Function f = currentProgram.getFunctionManager().getFunctionAt(a);
        if (f == null) f = currentProgram.getFunctionManager().getFunctionContaining(a);
        return f;
    }

    private void dumpVariables(BufferedWriter w, Function f) throws Exception {
        line(w, "VARIABLES / STORAGE:");
        Variable[] vars = f.getAllVariables();
        for (int i = 0; i < vars.length; i++) {
            Variable v = vars[i];
            String type = v.getDataType() == null ? "<no type>" : v.getDataType().getName();
            String storage = v.getVariableStorage() == null ? "<no storage>" : v.getVariableStorage().toString();
            line(w, "  " + v.getName() + " | " + type + " | size=" + v.getLength() + " | " + storage);
        }
        if (vars.length == 0) line(w, "  <none>");
    }

    private void dumpReferences(BufferedWriter w, Function f) throws Exception {
        line(w, "REFERENCES TO ENTRY:");
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
        int count = 0;
        while (it.hasNext()) {
            Reference r = it.next();
            Function owner = findFunction(r.getFromAddress());
            line(w, "  " + r.getFromAddress() + " | " +
                (owner == null ? "<no function>" : owner.getName()) + " | " + r.getReferenceType());
            count++;
        }
        if (count == 0) line(w, "  <none>");
    }

    private void dumpInstructions(BufferedWriter w, Address a) throws Exception {
        line(w, "INSTRUCTIONS:");
        InstructionIterator it = currentProgram.getListing().getInstructions(a, true);
        int count = 0;
        long base = a.getOffset();
        while (it.hasNext() && count < 120) {
            Instruction ins = it.next();
            if (count > 0 && ins.getAddress().getOffset() - base > 0x300) break;
            line(w, "  " + ins.getAddress() + "  " + ins);
            count++;
        }
        if (count == 0) line(w, "  <none>");
    }

    @Override
    public void run() throws Exception {
        if (currentProgram == null) {
            printerr("Open SceShellCore.elf in CodeBrowser first.");
            return;
        }

        File home = new File(System.getProperty("user.home"));
        File desktop = new File(home, "Desktop");
        File outputDir = desktop.isDirectory() ? desktop : home;
        File report = new File(outputDir, "DDD_CAM_INTERNALS.txt");

        DecompInterface decompiler = new DecompInterface();
        BufferedWriter w = null;
        int processed = 0;
        try {
            w = new BufferedWriter(new FileWriter(report, false));
            decompiler.openProgram(currentProgram);
            line(w, "PS5 DDD CAM INTERNALS AUDIT");
            line(w, "Program: " + currentProgram.getName());
            line(w, "Language: " + currentProgram.getLanguageID());
            line(w, "READ-ONLY. No IOCTLs executed. No program bytes changed.");
            line(w, "");

            for (int i = 0; i < TARGETS.length; i++) {
                String hex = TARGETS[i][0];
                line(w, "============================================================");
                line(w, "TARGET " + (i + 1) + "/" + TARGETS.length + " 0x" + hex + " | " + TARGETS[i][1]);
                w.flush();
                try {
                    Address a = currentProgram.getAddressFactory().getDefaultAddressSpace()
                        .getAddress(Long.parseLong(hex, 16));
                    Function f = findFunction(a);
                    if (f == null) {
                        line(w, "Function not defined at or containing address.");
                    }
                    else {
                        line(w, "Name: " + f.getName());
                        line(w, "Entry: " + f.getEntryPoint());
                        line(w, "Body: " + f.getBody());
                        line(w, "Signature: " + f.getSignature());
                        dumpVariables(w, f);
                        dumpReferences(w, f);
                        DecompileResults result = decompiler.decompileFunction(f, 90, monitor);
                        if (result != null && result.decompileCompleted() &&
                            result.getDecompiledFunction() != null) {
                            line(w, "DECOMPILATION:");
                            line(w, result.getDecompiledFunction().getC());
                        }
                        else {
                            line(w, "DECOMPILATION INCOMPLETE: " +
                                (result == null ? "no result" : result.getErrorMessage()));
                        }
                    }
                    dumpInstructions(w, a);
                    processed++;
                }
                catch (Exception e) {
                    line(w, "TARGET ERROR: " + e.toString());
                    printerr("CAM audit target 0x" + hex + " failed: " + e.toString());
                }
                w.flush();
            }

            line(w, "");
            line(w, "Targets processed: " + processed + "/" + TARGETS.length);
            line(w, "END OF REPORT");
            w.flush();
            println("DDD CAM audit saved: " + report.getAbsolutePath());
            println("Targets processed: " + processed + "/" + TARGETS.length);
        }
        finally {
            if (w != null) w.close();
            decompiler.dispose();
        }
    }
}
