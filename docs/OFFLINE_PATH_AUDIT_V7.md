# DDD Offline-Path Audit V7 — execution guide

## Purpose

V6 identified the normal registration client path and a separate DDD-emulation result gate, but it did not adequately identify every helper or where the emulation/error flags are written.

V7 is a read-only Ghidra audit intended to answer these remaining static-analysis questions:

- What does `0x003820B0` actually do when reached from the V6 routine labelled `CheckNetworkState`?
- What does `0x003C7CC0` check in the larger pairing flow?
- What does `0x003C68C0` initialize, and does its path configure endpoints or authentication?
- What instructions and branch decisions exist across `0x003C6E9D–0x003C7CAE`?
- Which functions statically reference the eight status/emulation globals at `0x020F4120–0x020F4127`?
- Where are the helper routines called from?

This is not an activation payload and does not attempt to alter pairing.

## Outputs

The script writes `DDD_OFFLINE_PATH_AUDIT_V7.txt` to the Desktop, falling back to the user's home directory.

It exports function decompilations, variable storage, incoming references, outgoing call/data references, a continuous instruction range for the main pairing flow, callsite context, and references to each of the eight global flag addresses.

## Run in Ghidra 12.2

1. Download `tools/Export_DDD_OFFLINE_PATH_AUDIT_V7.java`.
2. Copy it into the configured Ghidra scripts directory.
3. Refresh Script Manager.
4. Open the same analyzed `SceShellCore.elf` project used for V5/V6.
5. Run `Export_DDD_OFFLINE_PATH_AUDIT_V7.java`.
6. Retrieve `DDD_OFFLINE_PATH_AUDIT_V7.txt` from the Desktop (or home-directory fallback).
7. Upload the complete TXT report.

## Safety and interpretation

The script only reads Ghidra's existing analysis database and exports static information. It does not invoke target functions, execute IOCTLs, contact Sony, perform pairing, patch program bytes, modify symbols, or change console state.

The eight global flag references are static cross-references only. If no references are found, that does not prove there are no indirect, computed, or runtime-only accesses.

Do not infer that the emulation flag is equivalent to a successfully paired physical drive. V7 is intended to distinguish those code paths and document what the binary actually supports. It does not create certificates, tokens, server responses, or persistent pairing records.
