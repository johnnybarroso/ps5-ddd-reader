// Ghidra 12.x — PS5 DDD configuration-source and client-this provenance audit V16.
// READ-ONLY STATIC ANALYSIS ONLY.
// Does not execute target code, IOCTLs, network requests, firmware patches,
// memory writes, or access/change console pairing state.
//
// Scope: close the two V15 gaps:
// (1) trace the config argument passed by FUN_003bea10/FUN_003bf810 into FUN_003c6700;
// (2) trace callers of FUN_003c6e90 and determine whether its this pointer is
//     obtained from DAT_020a4d60 or another source.
// This report exports evidence; it does not claim whole-program dataflow completeness.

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
import java.util.LinkedHashSet;
import java.util.Set;

public class Export_DDD_CONFIG_SOURCE_THIS_PROVENANCE_AUDIT_V16 extends GhidraScript {
    private PrintWriter out;
    private DecompInterface dec;
    private final Set<String> exportedFunctions = new LinkedHashSet<>();

    private Address addr(String s) { return toAddr(s); }

    private Function functionAt(String s) {
        Address a = addr(s);
        Function f = currentProgram.getFunctionManager().getFunctionContaining(a);
        if (f == null) f = currentProgram.getFunctionManager().getFunctionAt(a);
        return f;
    }

    private void dumpFunction(String label, Function f) throws Exception {
        out.println("\n--- " + label + " ---");
        if (f == null) { out.println("<no function boundary>"); return; }
        String key = f.getEntryPoint().toString();
        out.println("FUNCTION " + f.getName() + " @ " + key);
        out.println("SIGNATURE " + f.getSignature());
        if (!exportedFunctions.add(key)) {
            out.println("<instruction/decompilation body already exported>");
            return;
        }

        out.println("[DECOMPILATION]");
        DecompileResults dr = dec.decompileFunction(f, 180, monitor);
        if (dr != null && dr.decompileCompleted() && dr.getDecompiledFunction() != null)
            out.println(dr.getDecompiledFunction().getC());
        else
            out.println("<decompilation unavailable: " +
                (dr == null ? "no result" : dr.getErrorMessage()) + ">");

        out.println("[ALL INSTRUCTIONS IN FUNCTION BODY]");
        InstructionIterator it = currentProgram.getListing().getInstructions(f.getBody(), true);
        int count = 0;
        while (it.hasNext()) {
            monitor.checkCancelled();
            Instruction ins = it.next();
            out.println(ins.getAddress() + " | " + ins);
            count++;
        }
        out.println("Instruction count: " + count);
    }

    private void dumpXrefs(String title, String target, int limit) {
        Address a = addr(target);
        Symbol sym = currentProgram.getSymbolTable().getPrimarySymbol(a);
        out.println("\n--- XREFS " + title + " @ 0x" + target +
            " symbol=" + (sym == null ? "<none>" : sym.toString()) + " ---");
        ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(a);
        int count = 0;
        while (refs.hasNext() && count < limit) {
            monitor.checkCancelled();
            Reference r = refs.next();
            Instruction ins = currentProgram.getListing().getInstructionAt(r.getFromAddress());
            Function f = currentProgram.getFunctionManager().getFunctionContaining(r.getFromAddress());
            out.println(r.getFromAddress() + " | " +
                (f == null ? "<no function>" : f.getName() + "@" + f.getEntryPoint()) +
                " | " + r.getReferenceType() + " | " + (ins == null ? "" : ins));
            count++;
        }
        out.println("XREF count exported: " + count + (refs.hasNext() ? " (limit reached)" : ""));
        if (count == 0) out.println("<no static references>");
    }

    private void dumpCallsiteContexts(String title, String target, int before, int after) {
        Address a = addr(target);
        out.println("\n--- CALLSITE CONTEXTS " + title + " target=0x" + target + " ---");
        ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(a);
        int sites = 0;
        while (refs.hasNext()) {
            monitor.checkCancelled();
            Reference r = refs.next();
            Instruction call = currentProgram.getListing().getInstructionAt(r.getFromAddress());
            if (call == null) continue;
            sites++;
            out.println("\nCALLSITE #" + sites + " at " + call.getAddress() +
                " type=" + r.getReferenceType());
            Instruction p = call;
            for (int i = 0; i < before && p != null; i++) p = p.getPrevious();
            int n = 0;
            while (p != null && n < before + after + 1) {
                out.println((p.getAddress().equals(call.getAddress()) ? " >>> " : "     ") + p);
                if (p.getAddress().equals(call.getAddress())) {
                    Instruction q = p;
                    for (int j = 0; j < after && q != null; j++) {
                        q = q.getNext();
                        if (q != null) out.println("     " + q);
                    }
                    break;
                }
                p = p.getNext();
                n++;
            }
            Function caller = currentProgram.getFunctionManager().getFunctionContaining(call.getAddress());
            if (caller != null) out.println("Containing function: " + caller.getName() +
                " @ " + caller.getEntryPoint());
        }
        if (sites == 0) out.println("<no static call/reference sites found>");
    }

    @Override
    public void run() throws Exception {
        File desktop = new File(System.getProperty("user.home"), "Desktop");
        if (!desktop.isDirectory()) desktop = new File(System.getProperty("user.home"));
        File output = new File(desktop, "DDD_CONFIG_SOURCE_THIS_PROVENANCE_AUDIT_V16.txt");
        dec = new DecompInterface();
        dec.openProgram(currentProgram);

        try (PrintWriter writer = new PrintWriter(Files.newBufferedWriter(
                output.toPath(), StandardCharsets.UTF_8))) {
            out = writer;
            out.println("PS5 DDD CONFIG SOURCE / THIS POINTER PROVENANCE AUDIT V16");
            out.println("Program: " + currentProgram.getName());
            out.println("Language: " + currentProgram.getLanguageID());
            out.println("READ-ONLY STATIC ANALYSIS ONLY.");
            out.println("No target execution, IOCTL, network request, firmware patch, memory write,");
            out.println("or console pairing/authentication state access or modification.");
            out.println();
            out.println("V15 established: FUN_003c6e90 copies RDI to RBX at entry;");
            out.println("the call at 0x003c799c passes RBX and RBX+0x18 to FUN_003c8bd0.");
            out.println("V15 also showed FUN_003c6700 copies the input config into client+0x18");
            out.println("and stores the allocated client pointer in DAT_020a4d60.");
            out.println("This audit tests caller-side provenance; static evidence may remain incomplete.");

            out.println("\n============================================================");
            out.println("1. CONFIGURATION PRODUCERS AND THEIR CALLERS");
            dumpFunction("PAIRING ENTRY", functionAt("003bea10"));
            dumpFunction("UNPAIRING ENTRY", functionAt("003bf810"));
            dumpCallsiteContexts("FUN_003c6700", "003c6700", 16, 8);
            dumpXrefs("FUN_003c6700", "003c6700", 300);

            out.println("\n============================================================");
            out.println("2. THIS-POINTER PROVENANCE FOR FUN_003c6e90");
            dumpXrefs("FUN_003c6e90 entry", "003c6e90", 500);
            dumpCallsiteContexts("FUN_003c6e90", "003c6e90", 20, 10);

            out.println("\n============================================================");
            out.println("3. SINGLETON AND CONFIG FIELD REFERENCES");
            dumpXrefs("DAT_020a4d60 singleton", "020a4d60", 500);
            dumpXrefs("FUN_003c60d0 initializer", "003c60d0", 300);
            dumpXrefs("FUN_003c9e80 config copier", "003c9e80", 300);
            dumpXrefs("FUN_003c6e90 implementation", "003c6e90", 500);

            out.println("\n============================================================");
            out.println("4. TARGETED LIFECYCLE FUNCTION DECOMPILATIONS");
            dumpFunction("CONFIG INITIALIZER FUN_003c60d0", functionAt("003c60d0"));
            dumpFunction("CLIENT FACTORY FUN_003c6700", functionAt("003c6700"));
            dumpFunction("CLIENT CONFIG COPIER FUN_003c9e80", functionAt("003c9e80"));
            dumpFunction("DDD EXECUTION FUNCTION FUN_003c6e90", functionAt("003c6e90"));

            out.println("\n============================================================");
            out.println("5. REQUIRED INTERPRETATION CHECKLIST");
            out.println("- Determine the exact register/stack argument used at each CALL FUN_003c6700.");
            out.println("- Follow the source config pointer to its initialization and any later writes.");
            out.println("- Check writes to the first std::string (source config offset 0) before the copy.");
            out.println("- At every call to FUN_003c6e90, identify the value passed in RDI.");
            out.println("- Only equate that value with DAT_020a4d60 if the instructions establish it.");
            out.println("- Distinguish a direct singleton load from a copied pointer, wrapper, or alias.");
            out.println("- Do not infer runtime contents, live URL, HID provenance, or absent writes");
            out.println("  beyond the functions and references actually exported.");
            out.println("- XREF absence is not proof of no indirect/dynamic references.");
            out.println("\nEND OF REPORT");
        } finally {
            dec.dispose();
        }
        println("V16 report written to: " + output.getAbsolutePath());
    }
}
