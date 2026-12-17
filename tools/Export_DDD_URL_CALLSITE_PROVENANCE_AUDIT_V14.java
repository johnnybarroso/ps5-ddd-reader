// Ghidra 12.x — PS5 DDD URL call-site and configuration write-provenance audit V14.
// READ-ONLY STATIC ANALYSIS. Does not execute target functions/IOCTLs, make network
// requests, patch firmware, write memory, or access/change console pairing state.
//
// V14 narrows the unresolved V13 questions:
// 1) Resolve the function containing the CALL at 0x003c799c to FUN_003c8bd0.
// 2) Export the caller and a bounded instruction window around that CALL so RSI/RDX/RCX/R8
//    argument setup can be traced (x86-64 System V ABI).
// 3) Export DDD lifecycle/config functions and singleton references.
// 4) Scan only the DDD code neighborhood for memory operands using candidate offsets.
// Scalar/displacement matches remain candidates until the base pointer is proven.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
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

public class Export_DDD_URL_CALLSITE_PROVENANCE_AUDIT_V14 extends GhidraScript {
    private static final String[] TARGETS = {
        "003c799c", // CALL site to FUN_003c8bd0; resolve containing function
        "003c8bd0", // ServerRequest(client, URL, ...)
        "003c60d0", // default config constructor
        "003c6700", // DDD client construction/config copy
        "003c9e80", // config copy routine
        "003c68c0", // DDD HTTP/SSL initialization
        "003c6e90", // pairing entry
        "003c9730", // DDD client operation/lifecycle
        "003c97e0", // DDD client operation/lifecycle
        "003ca010", // DDD client operation/lifecycle
        "003c6ae0", // DDD client cleanup
        "003c65a0"  // DDD singleton getter
    };

    private static final String[] DATA_ADDRS = {
        "020a4d60", // DDD client singleton
        "020a4d68", // DDD synchronization object
        "01d252f0", // endpoint literal (no static XREF in V13)
        "01d7b570", // endpoint suffix (no static XREF in V13)
        "01dff078"  // ServerRequest config log
    };

    private static final long[] OFFSETS = {
        0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40, 0x48,
        0x50, 0x58, 0x60, 0x68, 0x70, 0x78, 0x80, 0x88,
        0x90, 0x94
    };

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File output = new File(desktop, "DDD_URL_CALLSITE_PROVENANCE_AUDIT_V14.txt");
        DecompInterface dec = new DecompInterface();
        dec.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(
                output.toPath(), StandardCharsets.UTF_8))) {
            out.println("PS5 DDD URL CALL-SITE / CONFIG WRITE-PROVENANCE AUDIT V14");
            out.println("Program: " + currentProgram.getName());
            out.println("Language: " + currentProgram.getLanguageID());
            out.println("READ-ONLY STATIC ANALYSIS ONLY.");
            out.println("No target code, IOCTLs, network requests, firmware patches, or console state changes.");
            out.println("V13 established that the DDD initializer receives a stack-local default config.");
            out.println("V14 tests the URL argument at the actual ServerRequest call site.");
            out.println();

            out.println("============================================================");
            out.println("1. TARGET FUNCTIONS / CALL-SITE CONTAINERS");
            Set<String> done = new HashSet<>();
            for (String s : TARGETS) {
                monitor.checkCancelled();
                Address a = toAddr(s);
                Function f = currentProgram.getFunctionManager().getFunctionContaining(a);
                if (f == null) f = currentProgram.getFunctionManager().getFunctionAt(a);
                out.println("------------------------------------------------------------");
                out.println("TARGET ADDRESS: 0x" + s);
                if (f == null) {
                    out.println("No containing/entry function. Exporting nearby instructions.");
                    dumpWindow(out, a, 24, 36);
                    continue;
                }
                if (done.add(f.getEntryPoint().toString())) {
                    dumpFunction(out, dec, f);
                } else {
                    out.println("Already exported: " + f.getName() + " @ " + f.getEntryPoint());
                }
                if (s.equals("003c799c")) {
                    out.println("CALL-SITE WINDOW AROUND 0x003c799c:");
                    dumpWindow(out, a, 24, 36);
                }
            }

            out.println("============================================================");
            out.println("2. XREFS TO DDD SINGLETONS / ENDPOINT STRINGS");
            for (String s : DATA_ADDRS) {
                monitor.checkCancelled();
                Address a = toAddr(s);
                Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(a);
                out.println("-- 0x" + s + " symbol=" + (sym == null ? "<none>" : sym.toString()));
                dumpRefs(out, a);
            }

            out.println("============================================================");
            out.println("3. DDD-REGION MEMORY-OFFSET CANDIDATES");
            out.println("Region: 0x003c0000 through 0x003ca200 (candidate scan, not proof).");
            scanDddRegion(out);

            out.println("============================================================");
            out.println("4. REQUIRED INTERPRETATION");
            out.println("- On x86-64 System V, inspect argument setup immediately before CALL 0x003c8bd0:");
            out.println("  RDI=param_1 (client), RSI=param_2 (URL string), RDX=param_3, RCX=param_4,");
            out.println("  R8=param_5, R9=param_6 (subject to compiler lowering and call-site confirmation).");
            out.println("- Determine whether RSI points to a literal, constructed string, config field, or other source.");
            out.println("- Do not equate DDD config's first string with the URL argument without a data-flow link.");
            out.println("- Do not equate HID SERVER_URL with DDD URL without a proven pointer/data-flow link.");
            out.println("- Distinguish reads, writes, LEA/address calculations, and unrelated offset constants.");
            out.println("- Static call-site evidence does not establish runtime reachability or server acceptance.");
            out.println();
            out.println("END OF REPORT");
        } finally {
            dec.dispose();
        }
        println("V14 report written to: " + output.getAbsolutePath());
    }

    private void dumpFunction(PrintWriter out, DecompInterface dec, Function f) throws Exception {
        out.println("FUNCTION: " + f.getName() + " @ " + f.getEntryPoint());
        out.println("BODY: " + f.getBody());
        out.println("SIGNATURE: " + f.getSignature());
        out.println("INCOMING REFERENCES:");
        dumpRefs(out, f.getEntryPoint());
        out.println("DECOMPILATION:");
        DecompileResults dr = dec.decompileFunction(f, 120, monitor);
        if (dr != null && dr.decompileCompleted() && dr.getDecompiledFunction() != null)
            out.println(dr.getDecompiledFunction().getC());
        else
            out.println("<unavailable: " + (dr == null ? "no result" : dr.getErrorMessage()) + ">");
        out.println("INSTRUCTIONS (max 1800):");
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        int n = 0;
        while (it.hasNext() && n < 1800) {
            monitor.checkCancelled();
            Instruction ins = it.next();
            out.println("  " + ins.getAddress() + "  " + ins);
            n++;
        }
        out.println("Instruction count exported: " + n);
    }

    private void dumpRefs(PrintWriter out, Address a) {
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(a);
        int n = 0;
        while (it.hasNext() && n < 300) {
            Reference r = it.next();
            Function f = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress());
            Instruction ins = currentProgram.getListing().getInstructionAt(r.getFromAddress());
            out.println("  XREF " + r.getFromAddress() + " | "
                + (f == null ? "<no function>" : f.getName()) + " | "
                + r.getReferenceType() + " | " + (ins == null ? "" : ins.toString()));
            n++;
        }
        if (n == 0) out.println("  <no static references>");
        if (n >= 300) out.println("  <references truncated>");
    }

    private void dumpWindow(PrintWriter out, Address center, int before, int after) {
        Instruction at = currentProgram.getListing().getInstructionAt(center);
        if (at == null) at = currentProgram.getListing().getInstructionContaining(center);
        if (at == null) {
            out.println("  <no instruction at target>");
            return;
        }
        Instruction first = at;
        for (int i = 0; i < before; i++) {
            Instruction p = currentProgram.getListing().getInstructionBefore(first.getAddress());
            if (p == null) break;
            first = p;
        }
        Instruction cur = first;
        int n = 0;
        int limit = before + after + 1;
        while (cur != null && n < limit) {
            out.println("  " + cur.getAddress() + "  " + cur);
            if (cur.getAddress().compareTo(at.getAddress()) >= 0 && n >= before) {
                // Continue through the requested post-call window.
            }
            cur = currentProgram.getListing().getInstructionAfter(cur.getAddress());
            n++;
        }
    }

    private void scanDddRegion(PrintWriter out) throws Exception {
        Address start = toAddr("003c0000");
        Address end = toAddr("003ca200");
        AddressSet set = new AddressSet(start, end);
        InstructionIterator it = currentProgram.getListing().getInstructions(set, true);
        int hits = 0;
        final int MAX = 6000;
        while (it.hasNext() && hits < MAX) {
            monitor.checkCancelled();
            Instruction ins = it.next();
            StringBuilder matched = new StringBuilder();
            for (int op = 0; op < ins.getNumOperands(); op++) {
                for (Object obj : ins.getOpObjects(op)) {
                    if (obj instanceof Scalar) {
                        long v = ((Scalar)obj).getUnsignedValue();
                        for (long off : OFFSETS) {
                            if (v == off) {
                                if (matched.length() > 0) matched.append(",");
                                matched.append("op").append(op).append("=0x")
                                    .append(Long.toHexString(v));
                                break;
                            }
                        }
                    }
                }
            }
            if (matched.length() > 0) {
                Function f = currentProgram.getFunctionManager().getFunctionContaining(ins.getAddress());
                out.println(ins.getAddress() + " | " + (f == null ? "<no function>" : f.getName())
                    + " | " + ins + " | " + matched);
                hits++;
            }
        }
        out.println("DDD-region candidate count: " + hits);
        if (hits >= MAX) out.println("<DDD-region scan truncated at " + MAX + ">");
    }
}
