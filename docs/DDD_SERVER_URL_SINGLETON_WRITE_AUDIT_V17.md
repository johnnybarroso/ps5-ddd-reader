# DDD SERVER_URL / SINGLETON WRITE AUDIT V17

## Purpose

V17 narrows the static investigation to the remaining provenance questions from V16:

1. Determine whether `FUN_003c65a0` returns the value loaded from `DAT_020a4d60`.
2. Inspect the lifecycle functions `FUN_003c6700`, `FUN_003c68c0`, `FUN_003c6ae0`, and `FUN_003c9e80` for writes affecting the URL field.
3. Revisit `FUN_003c6e90` and its HTTP callsite at `0x003c799c`.
4. Export direct XREFs and bounded caller contexts for the relevant functions.
5. Produce a heuristic, bounded scan for memory-write candidates involving displacement `0x18` or the singleton global.

## Run instructions

1. Open the existing `SceShellCore.elf` program in Ghidra.
2. Place `Export_DDD_SERVER_URL_SINGLETON_WRITE_AUDIT_V17.java` in the Ghidra scripts directory.
3. Refresh scripts and run the script from the Script Manager.
4. Retrieve the complete `DDD_SERVER_URL_SINGLETON_WRITE_AUDIT_V17_*.txt` report from the Desktop (or the user's home directory if Desktop is unavailable).
5. Send the complete TXT report for analysis.

## Scope and limitations

- Static inspection only.
- Does not execute target code or issue network requests.
- Does not write firmware, target memory, pairing state, or configuration.
- Does not invoke IOCTLs or attempt to alter authentication, DRM, or pairing behavior.
- The displacement scan is heuristic. It is not complete pointer/alias analysis and cannot prove that every possible writer has been found.
- Decompiled output is an interpretation of machine code; retain the corresponding disassembly as primary corroboration.
- A missing candidate in this bounded scan is not proof that no indirect writer exists.

## Key evidence to capture

- Complete decompilation and disassembly of all named functions.
- Full XREF list to `DAT_020a4d60`.
- Direct XREFs and caller contexts for each target function.
- Instructions surrounding `0x003c799c`.
- All bounded write candidates, with surrounding instructions.

## Expected output

A timestamped TXT report named:

`DDD_SERVER_URL_SINGLETON_WRITE_AUDIT_V17_YYYYMMDD_HHMMSS.txt`
