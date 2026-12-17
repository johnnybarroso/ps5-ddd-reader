# PS5 DDD Status Flow Audit - Ghidra Jython script
# Read-only: exports decompilation, signatures, references and instruction windows.
# It does NOT patch the program, execute PS5 IOCTLs, or modify the input ELF.

from ghidra.app.decompiler import DecompInterface
from java.io import BufferedWriter, FileWriter

TARGETS = [
    ("003bad80", "ShellCore getDddPairingStatus - caller of low-level status wrapper"),
    ("003bb7d0", "ShellCore checkDddPairingStatus - interpret SBL status values"),
    ("00a8e460", "Low-level DDD status wrapper - IOCTL 0xC0284401 and 0xC0284406"),
    ("00a8de80", "Read DDD drive certificate - 0xE0-byte certificate path"),
    ("00a8e710", "Open helper used by DDD certificate retrieval"),
    ("00a8e770", "SCSI command helper used by DDD certificate retrieval"),
    ("00a8e130", "Registration request wrapper - IOCTL 0xC0284402 (do not invoke)"),
    ("00a8e1c0", "Registration response validation wrapper - IOCTL 0xC0284403 (do not invoke)"),
    ("00a8e2a0", "Pairing deletion request wrapper - IOCTL 0xC0284404 (do not invoke)"),
    ("003c8bd0", "ServerRequest - authenticated DDD request/response flow"),
]

def addr(s):
    return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(long(s, 16))

def line(w, value=""):
    w.write(str(value))
    w.newLine()

def fn_for(a):
    fm = currentProgram.getFunctionManager()
    fn = fm.getFunctionAt(a)
    if fn is None:
        fn = fm.getFunctionContaining(a)
    return fn

def xrefs(w, a):
    refs = currentProgram.getReferenceManager().getReferencesTo(a)
    n = 0
    for ref in refs:
        n += 1
        src = ref.getFromAddress()
        fn = fn_for(src)
        name = fn.getName() if fn is not None else "<no function>"
        line(w, "  0x%s | %s | %s" % (src, name, ref.getReferenceType()))
    if n == 0:
        line(w, "  <no references>")

def instructions(w, a, max_count=100):
    listing = currentProgram.getListing()
    it = listing.getInstructions(a, True)
    count = 0
    start = a.getOffset()
    while it.hasNext() and count < max_count:
        ins = it.next()
        if count > 0 and ins.getAddress().getOffset() - start > 0x300:
            break
        line(w, "  %s  %s" % (ins.getAddress(), ins))
        count += 1
    if count == 0:
        line(w, "  <no decoded instructions>")

def main():
    if currentProgram is None:
        printerr("Open the decrypted SceShellCore.elf in Ghidra first.")
        return
    out = askFile("Save DDD status-flow audit", "Save")
    if out is None:
        return
    writer = BufferedWriter(FileWriter(out))
    decomp = DecompInterface()
    decomp.openProgram(currentProgram)
    try:
        line(writer, "PS5 DDD STATUS FLOW AUDIT")
        line(writer, "Program: %s" % currentProgram.getName())
        line(writer, "Language: %s" % currentProgram.getLanguageID())
        line(writer, "Compiler: %s" % currentProgram.getCompilerSpec().getCompilerSpecID())
        line(writer, "Image base: %s" % currentProgram.getImageBase())
        line(writer, "READ-ONLY REPORT. No program modification or device operation is performed.")
        for address_text, description in TARGETS:
            monitor.checkCanceled()
            a = addr(address_text)
            fn = fn_for(a)
            line(writer)
            line(writer, "=" * 78)
            line(writer, "TARGET 0x%s | %s" % (address_text, description))
            if fn is None:
                line(writer, "Function: not defined at/containing target")
            else:
                line(writer, "Name: %s" % fn.getName())
                line(writer, "Entry: %s" % fn.getEntryPoint())
                line(writer, "Body: %s" % fn.getBody())
                line(writer, "Calling convention: %s" % fn.getCallingConventionName())
                line(writer, "Signature: %s" % fn.getSignature())
                line(writer, "References to entry:")
                xrefs(writer, fn.getEntryPoint())
                try:
                    result = decomp.decompileFunction(fn, 120, monitor)
                    if result is not None and result.decompileCompleted() and result.getDecompiledFunction() is not None:
                        line(writer, "--- DECOMPILATION ---")
                        line(writer, result.getDecompiledFunction().getC())
                    else:
                        line(writer, "Decompilation incomplete: %s" % (result.getErrorMessage() if result is not None else "no result"))
                except Exception as exc:
                    line(writer, "Decompilation exception: %s" % exc)
            line(writer, "--- INSTRUCTIONS ---")
            instructions(writer, a)
        line(writer)
        line(writer, "END OF REPORT")
    finally:
        try:
            decomp.dispose()
        except:
            pass
        writer.close()
    println("DDD status-flow audit written to: %s" % out.getAbsolutePath())

main()
