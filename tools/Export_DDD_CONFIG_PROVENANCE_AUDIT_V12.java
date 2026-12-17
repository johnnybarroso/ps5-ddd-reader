// Ghidra 12.x Java script — DDD endpoint cross-reference and config provenance audit V12.
// READ-ONLY STATIC ANALYSIS ONLY.
// Does not execute target functions/IOCTLs, send requests, modify files in the program,
// patch firmware, alter memory, or read/write console pairing state.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

public class Export_DDD_CONFIG_PROVENANCE_AUDIT_V12 extends GhidraScript {
    private static final String ENDPOINT = "01d252f0";

    private static final String[] TARGETS = {
        "003bea10", // caller that initializes the primary DDD client and starts pairing
        "003bf810", // alternate caller that initializes the DDD client

        "003c8bd0", // ServerRequest
        "003c60d0", // default DDD config constructor
        "003c6700", // initialize client and copy config
        "003c9e80", // config object copy
        "003c68c0", // NetPool/SSL/HTTP template initialization
        "003c6e90", // physical pairing routine
        "003aebf0", // GetAccessToken
        "003aefc0", // GetConsoleToken
        "00a8dd30", // driver registration request IOCTL
        "00a8e130", // driver certificate registration/validation request
        "00a8e1c0", // driver registration response validation IOCTL
        "00a8e460"  // driver status wrapper
    };

    private static final String[] CONFIG_ADDRS = {
        "01d252f0", "01d25299", "01d25329",
        "01e5d956", "01db7594", "01eabc60",
        "020a4d60", "020a4d68", "020a4d70",
        "01c9c380", "000186a0", "01d7b570", "01d7b5a5", "01d4bb3a", "01dd22ca"
    };

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File output = new File(desktop, "DDD_CONFIG_PROVENANCE_AUDIT_V12.txt");

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(
                output.toPath(), StandardCharsets.UTF_8))) {
            out.println("PS5 DDD CONFIGURATION PROVENANCE AUDIT V12");
            out.println("Program: " + currentProgram.getName());
            out.println("Language: " + currentProgram.getLanguageID());
            out.println("READ-ONLY STATIC ANALYSIS.");
            out.println("No target functions or IOCTLs are executed.");
            out.println("No network requests, patches, memory writes, or console state changes are made.");
            out.println();

            out.println("================================================================");
            out.println("PRIMARY DDD PAIRING ENDPOINT");
            dumpAddress(out, toAddr(ENDPOINT));
            dumpReferenceCallers(out, toAddr(ENDPOINT), decompiler);

            out.println("================================================================");
            out.println("TARGET FUNCTIONS");
            for (String target : TARGETS) {
                monitor.checkCancelled();
                Address address = toAddr(target);
                out.println("----------------------------------------------------------------");
                out.println("TARGET 0x" + target);
                Function f = currentProgram.getFunctionManager().getFunctionAt(address);
                if (f == null) f = currentProgram.getFunctionManager().getFunctionContaining(address);
                if (f == null) {
                    out.println("NO FUNCTION AT OR CONTAINING TARGET");
                    dumpWindow(out, address, 24, 48);
                } else {
                    dumpFunction(out, decompiler, f);
                }
            }

            out.println("================================================================");
            out.println("CONFIGURATION AND AUTHENTICATION CONSTANTS");
            for (String value : CONFIG_ADDRS) {
                monitor.checkCancelled();
                out.println("-- ADDRESS 0x" + value + " --");
                dumpAddress(out, toAddr(value));
            }

            out.println("================================================================");
            out.println("ALL REFERENCES TO DDD ENDPOINT, URL FRAGMENTS, AND CONFIGURATION STRINGS");
            dumpUrlStrings(out);

            out.println("================================================================");
            out.println("END OF REPORT");
        } finally {
            decompiler.dispose();
        }
        println("DDD_CONFIG_PROVENANCE_AUDIT_V12 report written to: "
                + output.getAbsolutePath());
    }

    private void dumpAddress(PrintWriter out, Address address) {
        Symbol symbol = currentProgram.getSymbolTable().getPrimarySymbol(address);
        out.println("Address: " + address);
        out.println("Symbol: " + (symbol == null ? "<none>" : symbol.toString()));
        Data data = currentProgram.getListing().getDataAt(address);
        if (data != null) {
            out.println("Data type: " + data.getDataType());
            out.println("Value: " + data.getValue());
        } else {
            out.println("No defined Data object at exact address.");
        }
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(address);
        int count = 0;
        while (it.hasNext() && count < 500) {
            Reference ref = it.next();
            Function caller = currentProgram.getFunctionManager()
                    .getFunctionContaining(ref.getFromAddress());
            Instruction ins = currentProgram.getListing().getInstructionAt(ref.getFromAddress());
            out.println("  XREF " + ref.getFromAddress() + " | "
                    + (caller == null ? "<no function>" : caller.getName())
                    + " | " + ref.getReferenceType()
                    + " | " + (ins == null ? "" : ins.toString()));
            count++;
        }
        if (count == 0) out.println("  <no static references>");
        if (count >= 500) out.println("  <references truncated>");
    }

    private void dumpReferenceCallers(PrintWriter out, Address address,
                                      DecompInterface decompiler) throws Exception {
        out.println("CALLER CONTEXT FOR ENDPOINT REFERENCES");
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(address);
        int count = 0;
        while (it.hasNext() && count < 100) {
            Reference ref = it.next();
            Function caller = currentProgram.getFunctionManager()
                    .getFunctionContaining(ref.getFromAddress());
            Instruction ins = currentProgram.getListing().getInstructionAt(ref.getFromAddress());
            out.println("-- XREF " + ref.getFromAddress() + " --");
            out.println("Function: " + (caller == null ? "<no function>" : caller.getName()));
            out.println("Instruction: " + (ins == null ? "<none>" : ins.toString()));
            dumpInstructionWindow(out, ref.getFromAddress(), 12, 20);
            if (caller != null) {
                out.println("Containing function decompilation:");
                DecompileResults dr = decompiler.decompileFunction(caller, 120, monitor);
                if (dr != null && dr.decompileCompleted()
                        && dr.getDecompiledFunction() != null) {
                    out.println(dr.getDecompiledFunction().getC());
                } else {
                    out.println("<decompilation unavailable>");
                }
            }
            count++;
        }
        if (count == 0) out.println("<no static XREF to the endpoint string>");
    }

    private void dumpFunction(PrintWriter out, DecompInterface decompiler, Function f)
            throws Exception {
        out.println("Name: " + f.getName());
        out.println("Entry: " + f.getEntryPoint());
        out.println("Body: " + f.getBody());
        out.println("Signature: " + f.getSignature());
        out.println("Incoming references:");
        ReferenceIterator refs = currentProgram.getReferenceManager()
                .getReferencesTo(f.getEntryPoint());
        int inCount = 0;
        while (refs.hasNext() && inCount < 300) {
            Reference ref = refs.next();
            Function caller = currentProgram.getFunctionManager()
                    .getFunctionContaining(ref.getFromAddress());
            Instruction ins = currentProgram.getListing().getInstructionAt(ref.getFromAddress());
            out.println("  " + ref.getFromAddress() + " | "
                    + (caller == null ? "<no function>" : caller.getName())
                    + " | " + ref.getReferenceType()
                    + " | " + (ins == null ? "" : ins.toString()));
            inCount++;
        }
        if (inCount == 0) out.println("  <no incoming references>");

        out.println("Decompilation:");
        DecompileResults dr = decompiler.decompileFunction(f, 120, monitor);
        if (dr != null && dr.decompileCompleted() && dr.getDecompiledFunction() != null) {
            out.println(dr.getDecompiledFunction().getC());
        } else {
            out.println("<decompilation unavailable: "
                    + (dr == null ? "no result" : dr.getErrorMessage()) + ">");
        }

        out.println("Instructions (maximum 1800):");
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        int count = 0;
        while (it.hasNext() && count < 1800) {
            Instruction ins = it.next();
            out.println("  " + ins.getAddress() + "  " + ins);
            count++;
        }
        out.println("Instruction count exported: " + count);
    }

    private void dumpUrlStrings(PrintWriter out) {
        ghidra.program.model.listing.DataIterator it =
                currentProgram.getListing().getDefinedData(true);
        int count = 0;
        while (it.hasNext() && count < 1000) {
            Data data = it.next();
            if (!(data.getValue() instanceof String)) continue;
            String value = ((String)data.getValue()).trim();
            String lower = value.toLowerCase();
            if (lower.contains("drive/pair") || lower.contains("api/devices")
                    || lower.contains("server_url") || lower.contains("client_secret")
                    || lower.contains("psn-console-token")) {
                out.println(data.getAddress() + " | " + value);
                dumpAddress(out, data.getAddress());
                count++;
            }
        }
        out.println("Related string count exported: " + count);
    }

    private void dumpWindow(PrintWriter out, Address center, int before, int after) {
        dumpInstructionWindow(out, center, before, after);
    }

    private void dumpInstructionWindow(PrintWriter out, Address center, int before, int after) {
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
