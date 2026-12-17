# DDD Configuration Provenance Audit V12

## Purpose

V11 established that the DDD pairing routine passes the first configuration string to the HTTP connection/request creation functions, but the static endpoint literal has no direct static XREF. V12 focuses on the missing provenance step: the two functions that call both the DDD default-config initializer and the DDD client initializer.

## New targets

- `FUN_003bea10`: caller associated with the primary DDD pairing path.
- `FUN_003bf810`: alternate caller that also invokes `FUN_003c60d0` and `FUN_003c6700`.

The audit also retains the V11 target set and adds the related URL fragment/log strings at `0x01D7B570`, `0x01D7B5A5`, `0x01D4BB3A`, and `0x01DD22CA` to the configuration/string reference section.

## Run in Ghidra 12.x

1. Open the same `SceShellCore.elf` program and project used for V11.
2. Open **Window → Script Manager**.
3. Add or refresh the repository's `tools` script directory.
4. Run `Export_DDD_CONFIG_PROVENANCE_AUDIT_V12.java`.
5. Locate `DDD_CONFIG_PROVENANCE_AUDIT_V12.txt` on the Desktop (or the user's home directory if no Desktop directory exists).
6. Upload the complete report.

## Safety and scope

Read-only static analysis. The script decompiles and disassembles selected functions, enumerates references to selected addresses, and scans defined strings. It does not execute target functions or IOCTLs, send network requests, patch code/data, write console memory, or modify pairing state.

## What V12 should establish

The bodies of `FUN_003bea10` and `FUN_003bf810` may expose whether the source configuration string is assigned, copied from a service/configuration object, assembled dynamically, or left empty on the examined path. The script itself may still not resolve indirect writes or runtime-populated configuration; conclusions must be based on the actual output and its limits.
