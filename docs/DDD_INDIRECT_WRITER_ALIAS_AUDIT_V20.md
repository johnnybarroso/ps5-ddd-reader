# DDD Indirect Writer / Alias Audit V20

## Objective
Continue the static provenance investigation of the DDD client's URL string at `client+0x18`, focusing on indirect writers, pointer/alias candidates, configuration object identity, and the call chains around the singleton `DAT_020a4d60`.

## Run
1. Save `tools/Export_DDD_INDIRECT_WRITER_ALIAS_AUDIT_V20.java` in `C:\Users\johnn\ghidra_scripts`.
2. Open the same `SceShellCore.elf` Ghidra project used for V14–V19.
3. Open Script Manager, refresh, select the V20 script, and run it.
4. Send the complete TXT created on the Desktop: `DDD_INDIRECT_WRITER_ALIAS_AUDIT_V20_*.txt`.

## Scope
- DDD factory, getter, initializer, cleanup, request path and HTTP URL consumer.
- HID `FUN_00607F50` and Ps4SisrCtl `FUN_008460A0` for comparison only.
- Direct callers and XREFs to singleton/configuration functions and relevant data addresses.
- Decompiler output, disassembly and P-code STORE/CALL/CALLIND candidate inventory.

## Safety and limits
This is static, read-only analysis. The script does not execute the target, access the network, issue IOCTLs, change firmware, write target memory, or alter pairing/authentication state.

P-code STORE and indirect-call output is a candidate inventory, not complete alias analysis or proof of a write to the DDD URL. Validate each destination pointer, base object, caller chain, and string representation before classifying a writer. Indirect calls, callbacks, vtables, external library routines and runtime-only behavior may remain unresolved.
