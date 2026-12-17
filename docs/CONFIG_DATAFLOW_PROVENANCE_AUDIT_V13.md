# DDD Config Data-Flow / Provenance Audit V13

## Purpose

V12 established the following facts for the examined SceShellCore.elf analysis:

- FUN_003bea10 constructs a local configuration with FUN_003c60d0 and passes its address to FUN_003c6700.
- FUN_003bf810 follows the same default-config construction pattern before initializing the client.
- FUN_003c6700 passes the received config object to FUN_003c9e80, then stores the created client in DAT_020a4d60 and calls FUN_003c68c0.
- The pairing routine eventually passes the client's SERVER_URL field to FUN_003c8bd0.
- The full endpoint string at 0x01D252F0 has no static XREF in the V12 analysis.
- V12 also found a SERVER_URL log in FUN_00607f50 and a SERVER_URL/NET_FILE_PATH condition in FUN_008460a0, but did not establish that either produces the DDD client's configuration.

V13 expands the static evidence collection around these paths and adds a program-wide heuristic scan for instructions containing candidate structure offsets.

## Files

- Script: `tools/Export_DDD_CONFIG_DATAFLOW_PROVENANCE_AUDIT_V13.java`
- Output: `DDD_CONFIG_DATAFLOW_PROVENANCE_AUDIT_V13.txt`

## Run in Ghidra 12.2

1. Open the same Ghidra project and the same analyzed `SceShellCore.elf` used for V12.
2. Open **Window → Script Manager**.
3. Refresh the repository's `tools` script directory.
4. Run `Export_DDD_CONFIG_DATAFLOW_PROVENANCE_AUDIT_V13.java`.
5. Find the generated TXT on the Desktop, or in the user's home directory if no Desktop directory exists.
6. Upload the complete TXT report for review.

## V13 targets

- `FUN_003bea10`: primary pairing caller.
- `FUN_003bf810`: unpairing caller.
- `FUN_003c60d0`: default configuration constructor.
- `FUN_003c6700`: DDD client creation/config copy.
- `FUN_003c9e80`: configuration copy routine.
- `FUN_003c68c0`: client HTTP/SSL initialization.
- `FUN_003c6e90`: physical pairing routine.
- `FUN_003c8bd0`: authenticated HTTP request.
- `FUN_00607f50`: HID configuration-related consumer/log.
- `FUN_008460a0`: SERVER_URL/NET_FILE_PATH condition.
- `FUN_003c6ae0`: client cleanup/error path.

## Important interpretation limits

The program-wide scalar-offset scan is deliberately heuristic. A constant such as 0x18 or 0x50 may appear in unrelated code. A match is not proof of a DDD structure access, field read, or field write.

For every candidate, validate:
- whether the base register derives from the DDD config pointer or client object;
- whether the instruction reads, writes, copies, or merely computes an address;
- whether the access occurs before or after the call to `FUN_003c6700`;
- whether the candidate belongs to the same structure layout;
- whether the data flow is direct, indirect, or unresolved.

Do not infer that the HID subsystem supplies the DDD configuration without a demonstrable data-flow link. Do not infer the runtime URL from a string literal alone.

## Safety and scope

Read-only static analysis. The script only decompiles/disassembles selected functions, enumerates references, and scans instruction operands. It does not execute target functions or IOCTLs, send network requests, patch code/data, write console memory, or modify pairing state.

No firmware modification, DNS changes, or pairing attempts are part of this audit.
