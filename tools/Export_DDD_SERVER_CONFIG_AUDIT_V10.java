// Ghidra 12.x Java script — DDD server endpoint/config audit V10.
// READ-ONLY STATIC ANALYSIS ONLY.
// Does not execute target functions/IOCTLs, send requests, alter binaries,
// change memory, patch firmware, or modify console pairing state.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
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
import java.util.Locale;

public class Export_DDD_SERVER_CONFIG_AUDIT_V10 extends GhidraScript {
    private static final String[] TARGETS = {
        "003c60d0", // constructs default DDD client config
        "003c6700", // initializes DDD client and copies config
        "003c68c0", // initializes net/SSL/HTTP stack/template
        "003c6e90", // physical Pairing path
        "003c8410", // CheckNetworkState label; verify actual body
        "003c8bd0", // authenticated server request
        "003c9e80", // config copy into client
        "003c9a80", // request-running/cancel check
        "003aebf0", // access-token helper (if present)
        "003aefc0", // console-token helper (if present)
        "00a8e460", // driver DDD status wrapper
        "00a8dd30", // registration IOCTL wrapper
        "00a8e1c0", // registration response validation wrapper
        "003820b0", // telemetry timing start
        "00382120", // telemetry timing completion
        "00381190", // telemetry JSON serialization
        "00381770"  // telemetry event dispatch
    };

    private static final String[] CONSTANTS = {
        "01c9c380", "000186a0", "01dfeff6",
        "01d9f002", "01d552bb", "01e51621", "01e51692",
        "02065bc0", "023e04a0"
    };

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File output = new File(desktop, "DDD_SERVER_CONFIG_AUDIT_V10.txt");

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(
                output.toPath(), StandardCharsets.UTF_8))) {
            out.println("PS5 DDD SERVER/CONFIG AUDIT V10");
            out.println("Program: " + currentProgram.getName());
            out.println("Language: " + currentProgram.getLanguageID());
            out.println("READ-ONLY STATIC ANALYSIS.");
            out.println("No functions or IOCTLs are executed.");
            out.println("No network requests, patches, or console state changes are made.");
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
                    dumpWindow(out, address, 20, 50);
                } else {
                    dumpFunction(out, decompiler, f);
                }
                out.println();
            }

            out.println("================================================================");
            out.println("CONFIG/ENDPOINT CONSTANTS — DATA, STRINGS, XREFS");
            for (String constant : CONSTANTS) {
                monitor.checkCancelled();
                Address address = toAddr(constant);
                out.println("-- ADDRESS 0x" + constant + " --");
                Symbol symbol = currentProgram.getSymbolTable().getPrimarySymbol(address);
                out.println("Symbol: " + (symbol == null ? "<none>" : symbol.toString()));
                Data data = currentProgram.getListing().getDataAt(address);
                if (data != null) {
                    out.println("Data type: " + data.getDataType());
                    Object value = data.getValue();
                    out.println("Value: " + value);
                    if (value instanceof String) out.println("String value: " + value);
                } else {
                    out.println("No defined data at exact address.");
                }
                dumpRefs(out, address);
                dumpAscii(out, address, 192);
            }

            out.println("================================================================");
            out.println("DEFINED STRING CANDIDATES IN DDD/SERVER-RELATED RANGE");
            dumpCandidateStrings(out);

            out.println("================================================================");
            out.println("END OF REPORT");
        } finally {
            decompiler.dispose();
        }
        println("DDD_SERVER_CONFIG_AUDIT_V10 report written to: "
                + output.getAbsolutePath());
    }

    private void dumpFunction(PrintWriter out, DecompInterface decompiler, Function f)
            throws Exception {
        out.println("Name: " + f.getName());
        out.println("Entry: " + f.getEntryPoint());
        out.println("Body: " + f.getBody());
        out.println("Signature: " + f.getSignature());
        out.println("Incoming references:");
        dumpRefs(out, f.getEntryPoint());

        out.println("Decompilation:");
        DecompileResults result = decompiler.decompileFunction(f, 120, monitor);
        if (result != null && result.decompileCompleted()
                && result.getDecompiledFunction() != null) {
            out.println(result.getDecompiledFunction().getC());
        } else {
            out.println("<decompilation unavailable: "
                    + (result == null ? "no result" : result.getErrorMessage()) + ">");
        }

        out.println("Outgoing call/data references:");
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        int refs = 0;
        while (it.hasNext() && refs < 1000) {
            Instruction ins = it.next();
            for (Reference ref : currentProgram.getReferenceManager()
                    .getReferencesFrom(ins.getAddress())) {
                if (ref.getReferenceType().isCall() || ref.getReferenceType().isData()) {
                    Function dst = currentProgram.getFunctionManager()
                            .getFunctionContaining(ref.getToAddress());
                    out.println("  " + ins.getAddress() + " | " + ref.getReferenceType()
                            + " -> " + ref.getToAddress()
                            + (dst == null ? "" : " | " + dst.getName()));
                    refs++;
                    if (refs >= 1000) break;
                }
            }
        }

        out.println("Instructions (maximum 3000):");
        it = currentProgram.getListing().getInstructions(f.getBody(), true);
        int count = 0;
        while (it.hasNext() && count < 3000) {
            Instruction ins = it.next();
            out.println("  " + ins.getAddress() + "  " + ins);
            count++;
        }
        out.println("Instruction count exported: " + count);
    }

    private void dumpRefs(PrintWriter out, Address address) {
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(address);
        int count = 0;
        while (it.hasNext() && count < 500) {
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
        if (count >= 500) out.println("  <references truncated>");
    }

    private void dumpAscii(PrintWriter out, Address start, int length) {
        try {
            if (!currentProgram.getMemory().contains(start)) {
                out.println("ASCII window: address is outside mapped memory.");
                return;
            }
            StringBuilder ascii = new StringBuilder();
            StringBuilder hex = new StringBuilder();
            for (int i = 0; i < length; i++) {
                Address a = start.add(i);
                if (!currentProgram.getMemory().contains(a)) break;
                byte b = currentProgram.getMemory().getByte(a);
                hex.append(String.format("%02x ", b & 0xff));
                int c = b & 0xff;
                ascii.append(c >= 32 && c <= 126 ? (char)c : '.');
            }
            out.println("Raw bytes (hex): " + hex);
            out.println("ASCII view: " + ascii);
        } catch (Exception e) {
            out.println("ASCII window unavailable: " + e.getMessage());
        }
    }

    private void dumpCandidateStrings(PrintWriter out) {
        DataIterator it = currentProgram.getListing().getDefinedData(true);
        int count = 0;
        while (it.hasNext() && count < 500) {
            Data data = it.next();
            if (!(data.getValue() instanceof String)) continue;
            String value = ((String)data.getValue()).trim();
            if (value.isEmpty()) continue;
            String lower = value.toLowerCase(Locale.ROOT);
            if (lower.contains("http") || lower.contains("server_url")
                    || lower.contains("detachabledisc") || lower.contains("ddd")
                    || lower.contains("pairing") || lower.contains("psn-console-token")) {
                out.println(data.getAddress() + " | " + data.getDataType() + " | " + value);
                count++;
            }
        }
        out.println("Candidate string count exported: " + count);
    }

    private void dumpWindow(PrintWriter out, Address center, int before, int after) {
        Instruction ins = currentProgram.getListing().getInstructionAt(center);
        if (ins == null) ins = currentProgram.getListing().getInstructionAfter(center);
        if (ins == null) {
            out.println("<no instruction at/after address>");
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
