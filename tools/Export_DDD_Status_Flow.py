# @runtime PyGhidra
# PS5 DDD Status Flow Audit - Ghidra 12.2 / PyGhidra
# READ-ONLY: does not modify the program or communicate with the PS5.
#
# Output is written to the current user's Desktop to avoid the Ghidra
# askFile()/Java file-dialog bridge. Any Python exception is recorded in
# DDD_STATUS_FLOW_ERROR.txt on the Desktop.

import os
import traceback
from ghidra.app.decompiler import DecompInterface

TARGETS = [
    ("003bad80", "ShellCore getDddPairingStatus"),
    ("003bb7d0", "ShellCore checkDddPairingStatus / status mapping"),
    ("00a8e460", "Low-level DDD status wrapper: IOCTL 0xC0284401 and 0xC0284406"),
    ("00a8de80", "Read DDD drive certificate (0xE0 bytes)"),
    ("00a8e710", "Open helper for certificate retrieval"),
    ("00a8e770", "SCSI command helper for certificate retrieval"),
    ("00a8e130", "Registration request wrapper: IOCTL 0xC0284402 (analysis only)"),
    ("00a8e1c0", "Registration response validation: IOCTL 0xC0284403 (analysis only)"),
    ("00a8e2a0", "Pairing deletion request: IOCTL 0xC0284404 (analysis only; never invoked)"),
    ("003c8bd0", "Authenticated DDD ServerRequest flow"),
]

HOME = os.path.expanduser("~")
REPORT_PATH = os.path.join(HOME, "Desktop", "DDD_STATUS_FLOW_AUDIT.txt")
ERROR_PATH = os.path.join(HOME, "Desktop", "DDD_STATUS_FLOW_ERROR.txt")

def emit(lines, message):
    text = str(message)
    lines.append(text)
    println(text)

def get_address(text):
    space = currentProgram.getAddressFactory().getDefaultAddressSpace()
    return space.getAddress(int(text, 16))

def find_function(address):
    manager = currentProgram.getFunctionManager()
    fn = manager.getFunctionAt(address)
    if fn is None:
        fn = manager.getFunctionContaining(address)
    return fn

def append_xrefs(lines, address):
    emit(lines, "References to entry:")
    refs = currentProgram.getReferenceManager().getReferencesTo(address)
    count = 0
    while refs.hasNext():
        ref = refs.next()
        src = ref.getFromAddress()
        owner = find_function(src)
        owner_name = owner.getName() if owner is not None else "<no function>"
        emit(lines, "  %s | %s | %s" % (src, owner_name, ref.getReferenceType()))
        count += 1
    if count == 0:
        emit(lines, "  <no references>")

def append_instructions(lines, address, limit=100):
    emit(lines, "--- INSTRUCTIONS ---")
    iterator = currentProgram.getListing().getInstructions(address, True)
    count = 0
    start = address.getOffset()
    while iterator.hasNext() and count < limit:
        ins = iterator.next()
        if count > 0 and ins.getAddress().getOffset() - start > 0x300:
            break
        emit(lines, "  %s  %s" % (ins.getAddress(), ins))
        count += 1
    if count == 0:
        emit(lines, "  <no decoded instructions>")

def run_audit():
    if currentProgram is None:
        raise RuntimeError("No currentProgram. Open SceShellCore.elf in CodeBrowser first.")

    lines = []
    stage = "initialization"
    decomp = None
    emit(lines, "PS5 DDD STATUS FLOW AUDIT")
    emit(lines, "Program: %s" % currentProgram.getName())
    emit(lines, "Language: %s" % currentProgram.getLanguageID())
    emit(lines, "Compiler: %s" % currentProgram.getCompilerSpec().getCompilerSpecID())
    emit(lines, "Image base: %s" % currentProgram.getImageBase())
    emit(lines, "READ-ONLY REPORT. No IOCTL is issued; no program bytes are changed.")

    try:
        stage = "initialize decompiler"
        decomp = DecompInterface()
        decomp.openProgram(currentProgram)

        for address_text, description in TARGETS:
            monitor.checkCanceled()
            stage = "resolve target 0x" + address_text
            address = get_address(address_text)
            fn = find_function(address)

            emit(lines, "")
            emit(lines, "=" * 78)
            emit(lines, "TARGET 0x%s | %s" % (address_text, description))

            if fn is None:
                emit(lines, "Function: not defined at/containing target")
            else:
                emit(lines, "Name: %s" % fn.getName())
                emit(lines, "Entry: %s" % fn.getEntryPoint())
                emit(lines, "Body: %s" % fn.getBody())
                emit(lines, "Calling convention: %s" % fn.getCallingConventionName())
                emit(lines, "Signature: %s" % fn.getSignature())

                stage = "enumerate references for 0x" + address_text
                append_xrefs(lines, fn.getEntryPoint())

                stage = "decompile 0x" + address_text
                result = decomp.decompileFunction(fn, 120, monitor)
                if result is not None and result.decompileCompleted():
                    decompiled = result.getDecompiledFunction()
                    if decompiled is not None:
                        emit(lines, "--- DECOMPILATION ---")
                        emit(lines, decompiled.getC())
                    else:
                        emit(lines, "Decompilation completed but returned no C representation.")
                else:
                    error = result.getErrorMessage() if result is not None else "no result"
                    emit(lines, "Decompilation incomplete: %s" % error)

            stage = "disassemble window at 0x" + address_text
            append_instructions(lines, address)

        emit(lines, "")
        emit(lines, "END OF REPORT")
        stage = "write report"
        with open(REPORT_PATH, "w", encoding="utf-8") as output:
            output.write("\n".join(lines))
            output.write("\n")
        println("DDD audit saved to: " + REPORT_PATH)
        println("Attach DDD_STATUS_FLOW_AUDIT.txt from your Desktop.")
    finally:
        if decomp is not None:
            decomp.dispose()

try:
    run_audit()
except BaseException:
    details = traceback.format_exc()
    try:
        with open(ERROR_PATH, "w", encoding="utf-8") as error_file:
            error_file.write("DDD audit failed. Full Python traceback follows.\n\n")
            error_file.write(details)
        printerr("DDD audit failed. Details saved to: " + ERROR_PATH)
    except BaseException:
        printerr(details)
    raise
