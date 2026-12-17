# DDD Pairing Dependency Audit V9

## Purpose

V8 established that:
- `FUN_003bea10` first checks the DDD emulation result; when emulation is not active, it initializes the client and calls `FUN_003c6e90` for the physical pairing flow.
- `FUN_003c0250` is the cancellation routine and consumes `DAT_020f4126`; it does not establish the source of that flag.
- `FUN_003820b0` calls `0x019586e0`, which is only an indirect jump through `0x02065bc0` to the reported destination `0x023e04a0`.
- V8 did not find direct static writes to the eight emulation/error flags or static references to their pointer-table slots.

V9 audits the physical pairing function, client configuration copy, cancellation/shutdown routines, singleton/cleanup helpers, and the indirect SDK destination. It also exports static references and data values for the associated globals, pointer slots, and relevant configuration addresses.

## Run

1. Download `tools/Export_DDD_PAIRING_DEPENDENCY_AUDIT_V9.java`.
2. Put it in the configured Ghidra scripts directory.
3. Refresh Script Manager.
4. Open the same analyzed `SceShellCore.elf` project.
5. Run `Export_DDD_PAIRING_DEPENDENCY_AUDIT_V9.java`.
6. Upload the complete `DDD_PAIRING_DEPENDENCY_AUDIT_V9.txt` report.

## Scope and limitations

This is a read-only static audit. It does not execute target functions or IOCTLs, contact Sony, perform pairing, write console memory, modify the ELF, or change firmware/network settings.

Indirect calls may resolve through runtime-populated pointers or external SDK code. A missing static reference does not prove that no runtime writer or callback exists. The report is evidence for analysis, not an activation payload.
