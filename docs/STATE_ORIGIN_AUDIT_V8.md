# DDD State-Origin Audit V8

## Purpose

V7 established that:
- `FUN_003c68c0` creates the DDD pairing client's network pool, SSL and HTTP resources.
- `FUN_003c7cc0` is an internal `UnPairing` state/mutex routine, not a visible persistent-drive unpair IOCTL.
- `FUN_003820b0` calls an as-yet-unidentified helper and stores its output in a structure at offset `+0xB0`.
- The flag `DAT_020f4126` has an additional static reader at `FUN_003c0250`, while V7 found no direct static write references to the eight flags.

V8 targets `FUN_003c0250`, the callers of the emulation gate, the network-state helper, and the SDK helper at `0x019586E0`. It also re-exports all cross-references to the eight flags and inspects the nearby pointer-table slots and helper globals.

## Run

1. Download `tools/Export_DDD_STATE_ORIGIN_AUDIT_V8.java`.
2. Put it in the configured Ghidra scripts directory.
3. Refresh Script Manager.
4. Open the same analyzed `SceShellCore.elf` project.
5. Run `Export_DDD_STATE_ORIGIN_AUDIT_V8.java`.
6. Upload the complete `DDD_STATE_ORIGIN_AUDIT_V8.txt` report.

## Scope

This script performs static reads from the existing Ghidra database only. It does not execute target functions or IOCTLs, contact Sony, perform pairing, write console memory, modify the ELF, or alter the user's firmware-protection settings.

Cross-references are static-analysis evidence only. Missing write references do not exclude indirect, computed, callback-driven, or runtime writes. V8 is an investigation report, not an activation payload.
