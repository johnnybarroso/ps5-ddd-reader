// Ghidra 12.x Java script — DDD configuration data-flow/provenance audit V13.
// READ-ONLY STATIC ANALYSIS ONLY.
// Does not execute target functions/IOCTLs, send requests, modify memory, patch firmware,
// or read/write console pairing state.
//
// V13 objectives:
// 1) Re-check the actual pairing/unpairing callers and their config construction.
// 2) Export HID/config consumers identified by V12.
// 3) Enumerate XREFs to DDD config functions and singleton globals.
// 4) Perform a program-wide heuristic scan for instructions using relevant structure
//    offsets (0x18, 0x20, 0x50, 0x60, 0x70, 0x90, 0x94). These are CANDIDATES only;
//    a scalar match is not proof that an instruction accesses the DDD config object.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashSet;
import java.util.Set;

public class Export_DDD_CONFIG_DATAFLOW_PROVENANCE_AUDIT_V13 extends GhidraScript {
    private static final String[] TARGETS = {
        "003bea10", // primary pairing caller: constructs default config, initializes client
        "003bf810", // unpairing caller: constructs default config, initializes client
        "003c60d0", // default DDD config constructor
        "003c6700", // DDD client creation and config copy
        "003c9e80", // config string/object copy
        "003c68c0", // client HTTP/SSL initialization
        "003c6e90", // physical pairing routine
        "003c8bd0", // authenticated ServerRequest
        "00607f50", // SceHidConfigService SERVER_URL log/consumer
        "008460a0", // SERVER_URL and NET_FILE_PATH condition
        "003c6ae0"  // client cleanup/error path
    };

    private static final String[] DATA_ADDRS = {
        "020a4d60", // DDD client singleton
        "020a4d68", // adjacent synchronization/global object
        "01d252f0", // full endpoint literal
        "01d7b570", // endpoint suffix
        "01d4bb3a", // SceHidConfigService SERVER_URL log
        "01d7cf4d", // HTTP Get config log
        "01dd22ca", // SERVER_URL/NET_FILE_PATH condition log
        "01dff078", // ServerRequest config log
        "01db7594", // access-token helper log
        "01db7613"  // console-token header log
    };

    private static final long[] OFFSET_CANDIDATES = {
        0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40, 0x48,
        0x50, 0x60, 0x68, 0x70, 0x90, 0x94
    };

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File output = new File(desktop, "DDD_CONFIG_DATAFLOW_PROVENANCE_AUDIT_V13.txt");

        DecompInterface decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(
                output.toPath(), StandardCharsets.UTF_8))) {
            out.println("PS5 DDD CONFIG DATA-FLOW / PROVENANCE AUDIT V13");
            out.println("Program: " + currentProgram.getName());
            out.println("Language: " + currentProgram.getLanguageID());
            out.println("READ-ONLY STATIC ANALYSIS.");
            out.println("No target functions or IOCTLs are executed.");
            out.println("No network requests, patches, memory writes, or console state changes are made.");
            out.println("Scalar-offset scan is heuristic and must be validated against data flow.");
            out.println();

            out.println("================================================================");
            out.println("1. TARGET FUNCTION DECOMPILATIONS AND INCOMING REFERENCES");
            Set<String> emitted = new HashSet<>();
            for (String target : TARGETS) {
                monitor.checkCancelled();
                Address address = toAddr(target);
                Function f = currentProgram.getFunctionManager().getFunctionAt(address);
                if (f == null) f = currentProgram.getFunctionManager().getFunctionContaining(address);
                out.println("----------------------------------------------------------------");
                out.println("REQUESTED TARGET 0x" + target);
                if (f == null) {
                    out.println("NO FUNCTION AT OR CONTAINING TARGET");
                    dumpRefs(out, address);
                    continue;
                }
                if (emitted.add(f.getEntryPoint().toString())) {
                    dumpFunction(out, decompiler, f);
                } else {
                    out.println("Function already exported: " + f.getName() + " @ " + f.getEntryPoint());
                }
            }

            out.println("================================================================");
            out.println("2. CONFIGURATION / SINGLETON / STRING XREFS");
            for (String value : DATA_ADDRS) {
                monitor.checkCancelled();
                Address address = toAddr(value);
                out.println("-- ADDRESS 0x" + value + " --");
                Symbol symbol = currentProgram.getSymbolTable().getPrimarySymbol(address);
                out.println("Symbol: " + (symbol == null ? "<none>" : symbol.toString()));
                dumpRefs(out, address);
            }

            out.println("================================================================");
            out.println("3. PROGRAM-WIDE SCALAR OFFSET CANDIDATES");
            out.println("IMPORTANT: a scalar constant match alone does NOT establish a DDD config access.");
            dumpOffsetCandidates(out);

            out.println("================================================================");
            out.println("4. INTERPRETATION CHECKLIST");
            out.println("- Distinguish stack-local default config from service-provided config.");
            out.println("- Confirm whether caller writes occur between FUN_003c60d0 and FUN_003c6700.");
            out.println("- For each candidate, verify base register/pointer provenance and field offset.");
            out.println("- Separate reads, writes, address calculations, and unrelated constants.");
            out.println("- Do not infer that the HID subsystem supplies DDD config without a data-flow link.");
            out.println("- No conclusion about the runtime URL is valid from string presence alone.");
            out.println();
            out.println("END OF REPORT");
        } finally {
            decompiler.dispose();
        }
        println("DDD_CONFIG_DATAFLOW_PROVENANCE_AUDIT_V13 report written to: "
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
        DecompileResults dr = decompiler.decompileFunction(f, 120, monitor);
        if (dr != null && dr.decompileCompleted() && dr.getDecompiledFunction() != null) {
            out.println(dr.getDecompiledFunction().getC());
        } else {
            out.println("<decompilation unavailable: "
                    + (dr == null ? "no result" : dr.getErrorMessage()) + ">");
        }

        out.println("Instructions (maximum 2500):");
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        int count = 0;
        while (it.hasNext() && count < 2500) {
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
            out.println("  XREF " + ref.getFromAddress() + " | "
                    + (caller == null ? "<no function>" : caller.getName())
                    + " | " + ref.getReferenceType()
                    + " | " + (ins == null ? "" : ins.toString()));
            count++;
        }
        if (count == 0) out.println("  <no static references>");
        if (count >= 500) out.println("  <references truncated>");
    }

    private void dumpOffsetCandidates(PrintWriter out) throws Exception {
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        int hits = 0;
        final int MAX_HITS = 12000;
        while (it.hasNext() && hits < MAX_HITS) {
            monitor.checkCancelled();
            Instruction ins = it.next();
            boolean matched = false;
            StringBuilder values = new StringBuilder();
            for (int op = 0; op < ins.getNumOperands(); op++) {
                Object[] objects = ins.getOpObjects(op);
                for (Object obj : objects) {
                    if (obj instanceof Scalar) {
                        long value = ((Scalar)obj).getUnsignedValue();
                        for (long candidate : OFFSET_CANDIDATES) {
                            if (value == candidate) {
                                if (matched) values.append(",");
                                values.append("op").append(op).append("=0x")
                                      .append(Long.toHexString(value));
                                matched = true;
                                break;
                            }
                        }
                    }
                }
            }
            if (matched) {
                Function f = currentProgram.getFunctionManager()
                        .getFunctionContaining(ins.getAddress());
                out.println(ins.getAddress() + " | "
                        + (f == null ? "<no function>" : f.getName())
                        + " | " + ins + " | " + values);
                hits++;
            }
        }
        out.println("Offset candidate instruction count: " + hits);
        if (hits >= MAX_HITS) out.println("<candidate list truncated at " + MAX_HITS + ">");
    }
}
