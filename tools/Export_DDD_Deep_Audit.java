// PS5 DDD Deep Audit - Ghidra 12.2 native Java script.
// Exports local variable storage, decompilation, signatures, and references.
// READ-ONLY: does not modify the program or communicate with the console.
// @author PS5 DDD Research
// @category PS5.DDD
// @menupath Tools.PS5 DDD.Export Deep Audit

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;

public class Export_DDD_Deep_Audit extends GhidraScript {

    private static final String[][] TARGETS = {
        {"00a8e460", "Status query IOCTL wrapper and 0x28-byte argument"},
        {"00a8de80", "Drive certificate retrieval and CAM SCSI command setup"},
        {"00a8e770", "CAM CCB submission helper"},
        {"00a8dd30", "Registration request generation"},
        {"003c6e90", "DddPairingClient Pairing routine"},
        {"003bea10", "DiscHandler dddPairingSync caller"},
        {"003c8bd0", "Authenticated server request"},
        {"00a8e130", "Registration request IOCTL wrapper"},
        {"00a8e1c0", "Registration response validation IOCTL wrapper"},
        {"003c7cc0", "DddPairingClient UnPairing routine"}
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
            String typeName = v.getDataType() == null ? "<no datatype>" : v.getDataType().getName();
            String storage = v.getVariableStorage() == null ? "<no storage>" : v.getVariableStorage().toString();
            String extra = "";
            if (v.isStackVariable()) {
                Varnode node = v.getFirstStorageVarnode();
                if (node != null) extra = " | stack-offset=" + node.getOffset();
            }
            line(w, "  " + v.getName() + " | " + typeName + " | length=" +
                v.getLength() + " | " + storage + extra);
        }
        if (vars.length == 0) line(w, "  <no variables recorded>");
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

    @Override
    public void run() throws Exception {
        if (currentProgram == null) {
            printerr("Open SceShellCore.elf in CodeBrowser first.");
            return;
        }

        File home = new File(System.getProperty("user.home"));
        File desktop = new File(home, "Desktop");
        File dir = desktop.isDirectory() ? desktop : home;
        File report = new File(dir, "DDD_DEEP_AUDIT.txt");

        DecompInterface decompiler = new DecompInterface();
        BufferedWriter w = null;
        int processed = 0;
        try {
            w = new BufferedWriter(new FileWriter(report, false));
            decompiler.openProgram(currentProgram);
            line(w, "PS5 DDD DEEP AUDIT");
            line(w, "Program: " + currentProgram.getName());
            line(w, "Language: " + currentProgram.getLanguageID());
            line(w, "Image base: " + currentProgram.getImageBase());
            line(w, "READ-ONLY. No IOCTLs executed. No program bytes changed.");
            line(w, "");

            for (int i = 0; i < TARGETS.length; i++) {
                String hex = TARGETS[i][0];
                line(w, "============================================================");
                line(w, "TARGET " + (i + 1) + "/" + TARGETS.length + " 0x" + hex + " | " + TARGETS[i][1]);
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
                    processed++;
                }
                catch (Exception targetError) {
                    line(w, "TARGET ERROR: " + targetError.toString());
                    printerr("DDD deep audit target " + hex + " failed: " + targetError.toString());
                }
                w.flush();
            }

            line(w, "");
            line(w, "Targets processed: " + processed + "/" + TARGETS.length);
            line(w, "END OF REPORT");
            w.flush();
            println("DDD deep audit saved: " + report.getAbsolutePath());
        }
        finally {
            if (w != null) w.close();
            decompiler.dispose();
        }
    }
}
