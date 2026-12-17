# DDD Network Gate Audit V6 — execution guide

## Purpose

The V5 audit showed that the observed NOT_PAIRED registration path performs a network-state check, obtains Access and Console Tokens, sends an HTTP request, then validates a 0x160-byte response through the DDD driver.

V6 is a read-only Ghidra audit of the helper routines surrounding those steps. It is intended to distinguish ordinary network availability checks from required authentication and configuration dependencies.

## Targets

| Address | Known role from V5 |
|---|---|
| `0x003C8410` | `CheckNetworkState(consumedRetryTime)` |
| `0x003AEBF0` | Access Token helper |
| `0x003AEFC0` | Console Token helper |
| `0x003BE720` | DDD pairing-emulation gate |
| `0x003C60D0` | Pairing-client config/state setup |
| `0x003C6700` | Pairing-client initialization/config validation |
| `0x003C65A0` | Pairing-client singleton accessor |
| `0x003C8BD0` | Authenticated HTTP request |
| `0x00A8DD30` | Local nonce/certificate/request generation |
| `0x00A8E130` | Registration-request IOCTL wrapper |
| `0x00A8E1C0` | Response-validation IOCTL wrapper |

It also exports an extended instruction window around `0x003C7AFC`, the response-validation callsite, because Ghidra did not assign that callsite a containing function in V5.

## Run in Ghidra 12.2

1. Download `tools/Export_DDD_NETWORK_GATE_AUDIT_V6.java`.
2. Copy it into the configured Ghidra scripts directory.
3. Refresh Script Manager.
4. Open the same analyzed `SceShellCore.elf` project.
5. Run `Export_DDD_NETWORK_GATE_AUDIT_V6.java`.
6. Retrieve `DDD_NETWORK_GATE_AUDIT_V6.txt` from the Desktop (or home directory fallback).
7. Upload the full TXT report.

## Scope

The script only decompiles and exports static information. It does not invoke functions, execute IOCTLs, contact Sony, perform pairing, alter program bytes, or modify console state.

Do not infer from the word "network gate" that changing or bypassing the gate is part of this task. The objective is to understand what the supported flow requires and whether a documented/local recovery route exists while preserving the console's firmware-protection configuration.
