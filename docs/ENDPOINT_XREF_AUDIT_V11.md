# DDD Endpoint Cross-Reference Audit V11

## Purpose

V10 located the DDD pairing endpoint string in the SceShellCore image:

`https://ps5.np.playstation.net/api/devices/v1/drive/pair` at address `0x01D252F0`.

However, V10's string scan did not export cross-references for candidate strings. V11 therefore checks every static reference to that exact address, prints caller instructions and decompilation, and audits the pairing request, configuration-copy, auth-token and driver-IOCTL functions.

The key question is whether the endpoint string is directly referenced by the DDD `ServerRequest` path, or whether the request URL is supplied through a separate runtime/configuration value.

## Run

1. Download `tools/Export_DDD_ENDPOINT_XREF_AUDIT_V11.java`.
2. Put it in the configured Ghidra scripts directory.
3. Refresh Script Manager.
4. Open the same analyzed `SceShellCore.elf` project.
5. Run `Export_DDD_ENDPOINT_XREF_AUDIT_V11.java`.
6. Upload the complete `DDD_ENDPOINT_XREF_AUDIT_V11.txt` report.

## Limits

This is read-only static analysis. It does not make HTTP requests, generate tokens, invoke IOCTLs, alter firmware, memory or console state, or attempt a pairing bypass. Static cross-references do not reveal every runtime-populated pointer or indirect call.
