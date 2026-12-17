# DDD URL Provenance Closure Audit V22

## Purpose

Close the remaining static-analysis gap from V21: determine the provenance of the string copied into the DDD client field at `client+0x18`, and identify relevant initialization/configuration paths without repeating the broad capped candidate scan.

## Scope

- Direct xrefs/callers of `FUN_003c60d0`, `FUN_003c6700`, `FUN_003c65a0`, `FUN_003c68c0`, `FUN_003c6ae0`, `FUN_003c6e90`, `FUN_003c8bd0`, `FUN_003c9e80`, `FUN_003bea10`, and `FUN_003bf810`.
- Xrefs to singleton global `DAT_020a4d60`.
- Decompilation and selected disassembly for the bounded relevant function set.
- Review of instructions involving the known URL-field offset and core function/global references.

## Safety and execution constraints

This script is read-only. It does not patch bytes, create functions, rename symbols, modify analysis settings, emulate code, execute firmware, access devices, perform network requests, invoke IOCTLs, or interact with pairing/authentication/DRM.

## Run

1. Save `Export_DDD_URL_PROVENANCE_CLOSURE_AUDIT_V22.java` in the Ghidra user scripts directory.
2. In Ghidra 12.x, refresh the Script Manager and run **Export_DDD_URL_PROVENANCE_CLOSURE_AUDIT_V22** against the same program/database used for V21.
3. The report is written to the Windows Desktop as `DDD_URL_PROVENANCE_CLOSURE_AUDIT_V22.txt` (or the user home directory if Desktop is unavailable).
4. Attach the complete TXT report. If compilation fails, attach the complete compiler output.

## Interpretation standard

- **CONFIRMED**: object identity and dataflow are demonstrated by exact instruction/call-argument evidence.
- **PLAUSIBLE**: evidence is consistent but alias identity or callee semantics remain incomplete.
- **UNRESOLVED**: indirect call/store or alias target cannot be resolved statically in this pass.
- **UNRELATED**: a matching offset/value belongs to another object or service.

A missing hit in this bounded, reference-driven audit is not proof that no other writer exists. The report is a static-analysis artifact, not a runtime observation. Do not infer that the URL is populated, empty, accepted by the server, or used successfully at runtime from static references alone.

## Expected deliverable

The complete TXT report, including function inventory, decompilation, disassembly, xrefs, and any truncation notices.
