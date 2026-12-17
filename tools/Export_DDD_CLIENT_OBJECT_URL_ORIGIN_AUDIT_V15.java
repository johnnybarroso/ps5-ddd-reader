// Ghidra 12.x — PS5 DDD client-object and SERVER_URL origin trace V15.
// READ-ONLY STATIC ANALYSIS ONLY. Does not execute target code/IOCTLs, make network
// requests, patch firmware, write memory, or access/change console pairing state.
//
// V14 proved that the URL argument at CALL 0x003c799c is the std::string at RBX+0x18.
// V14 also showed FUN_003c6700 allocates the DDD client, copies config to client+0x18,
// and publishes the client pointer in DAT_020a4d60.
// The caller containing 0x003c799c has no Ghidra function boundary in the current analysis.
//
// V15 exports the entire relevant code region without relying on function boundaries,
// so the origin of RBX can be followed backward and the configuration source can be audited.

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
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
import java.util.HashSet;
import java.util.Set;

public class Export_DDD_CLIENT_OBJECT_URL_ORIGIN_AUDIT_V15 extends GhidraScript {
    private static final String[] ADDRS = {
        "003c60d0", "003c6700", "003c68c0", "003c6ae0", "003c6e90",
        "003c6f00", "003c7000", "003c7100", "003c7200", "003c7300",
        "003c7400", "003c7500", "003c7600", "003c7700", "003c7800",
        "003c7900", "003c799c", "003c7a00", "003c7b00", "003c7c00",
        "003c7cc0", "003c8bd0", "003c9e80"
    };

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File output = new File(desktop, "DDD_CLIENT_OBJECT_URL_ORIGIN_AUDIT_V15.txt");
        DecompInterface dec = new DecompInterface();
        dec.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(Files.newBufferedWriter(
                output.toPath(), StandardCharsets.UTF_8))) {
            out.println("PS5 DDD CLIENT OBJECT / SERVER_URL ORIGIN AUDIT V15");
            out.println("Program: " + currentProgram.getName());
            out.println("Language: " + currentProgram.getLanguageID());
            out.println("READ-ONLY STATIC ANALYSIS ONLY.");
            out.println("No target code, IOCTLs, network requests, firmware patches, or console state changes.");
            out.println("V14: CALL 0x003c799c passes RDI=RBX and RSI=RBX+0x18.");
            out.println("V14: FUN_003c6700 copies caller config into allocated client+0x18.");
            out.println("Question: where is RBX established, and what populates the source config string?");
            out.println();

            out.println("============================================================");
            out.println("1. FULL INSTRUCTION STREAM 0x003c6e90..0x003c7cc0");
            out.println("This region is exported independently of Ghidra function boundaries.");
            AddressSet region = new AddressSet(toAddr("003c6e90"), toAddr("003c7cc0"));
            InstructionIterator it = currentProgram.getListing().getInstructions(region, true);
            int n = 0;
            while (it.hasNext()) {
                monitor.checkCancelled();
                Instruction ins = it.next();
                Function f = currentProgram.getFunctionManager().getFunctionContaining(ins.getAddress());
                out.println(ins.getAddress() + " | "
                    + (f == null ? "<no function>" : f.getName() + "@" + f.getEntryPoint())
                    + " | " + ins);
                n++;
            }
            out.println("Instruction count in region: " + n);

            out.println("============================================================");
            out.println("2. FUNCTION DECOMPILATIONS FOR CONFIG/CLIENT LIFECYCLE");
            Set<String> done = new HashSet<>();
            for (String s : new String[] {
                "003c60d0", "003c6700", "003c68c0", "003c6ae0",
                "003c6e90", "003c7cc0", "003c8bd0", "003c9e80"
            }) {
                monitor.checkCancelled();
                Address a = toAddr(s);
                Function f = currentProgram.getFunctionManager().getFunctionContaining(a);
                if (f == null) f = currentProgram.getFunctionManager().getFunctionAt(a);
                out.println("-- TARGET 0x" + s + " --");
                if (f == null) {
                    out.println("<no function boundary>");
                    continue;
                }
                if (!done.add(f.getEntryPoint().toString())) {
                    out.println("<already exported: " + f.getName() + ">");
                    continue;
                }
                out.println("FUNCTION " + f.getName() + " @ " + f.getEntryPoint());
                out.println("SIGNATURE " + f.getSignature());
                DecompileResults dr = dec.decompileFunction(f, 120, monitor);
                if (dr != null && dr.decompileCompleted() && dr.getDecompiledFunction() != null)
                    out.println(dr.getDecompiledFunction().getC());
                else
                    out.println("<decompilation unavailable: "
                        + (dr == null ? "no result" : dr.getErrorMessage()) + ">");
            }

            out.println("============================================================");
            out.println("3. XREFS TO CLIENT SINGLETON AND RELEVANT FUNCTIONS/STRINGS");
            for (String s : new String[] {
                "020a4d60", "020a4d68", "01d252f0", "01d7b570",
                "003c6700", "003c8bd0", "003c9e80"
            }) {
                Address a = toAddr(s);
                Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(a);
                out.println("-- 0x" + s + " symbol=" + (sym == null ? "<none>" : sym.toString()));
                ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(a);
                int count = 0;
                while (refs.hasNext() && count < 500) {
                    Reference r = refs.next();
                    Function f = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress());
                    Instruction ins = currentProgram.getListing().getInstructionAt(r.getFromAddress());
                    out.println("  XREF " + r.getFromAddress() + " | "
                        + (f == null ? "<no function>" : f.getName()) + " | "
                        + r.getReferenceType() + " | " + (ins == null ? "" : ins.toString()));
                    count++;
                }
                if (count == 0) out.println("  <no static references>");
            }

            out.println("============================================================");
            out.println("4. INTERPRETATION REQUIREMENTS");
            out.println("- Trace the last definition of RBX before 0x003c7981, across basic blocks.");
            out.println("- If RBX is loaded from DAT_020a4d60 or a getter returning it, document the exact instruction.");
            out.println("- Confirm whether the object base is the DDD singleton allocated by FUN_003c6700.");
            out.println("- Trace FUN_003c6700 param_1 backward to FUN_003bea10/FUN_003bf810 callers.");
            out.println("- Identify any write to the source config's first std::string before FUN_003c6700.");
            out.println("- A zero-initialized default string does not prove the runtime string stays empty if later writes exist.");
            out.println("- Do not infer a live URL or HID provenance without an explicit data-flow chain.");
            out.println();
            out.println("END OF REPORT");
        } finally {
            dec.dispose();
        }
        println("V15 report written to: " + output.getAbsolutePath());
    }
}
