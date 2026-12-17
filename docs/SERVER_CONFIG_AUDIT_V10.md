# DDD Server/Config Audit V10

## Purpose

V9 established that the physical pairing method reads the DDD driver status and, for the not-paired route, calls the server-request routine with `m_config.SERVER_URL`. It also clarified that the `CheckNetworkState`-named routine updates the DDD pairing telemetry context; the telemetry structure contains certification, connection, result, timing, HTTP, response and cancellation fields.

V10 is a read-only static audit of:
- the default client configuration constructor and its constant data;
- client initialization and HTTP/SSL template creation;
- the physical pairing caller and its server-request routine;
- the copied client configuration;
- response-validation and driver registration wrappers;
- candidate static strings and references around configuration constants.

The aim is to establish which endpoint/configuration is embedded in this binary and what the normal request/response path expects. This does not attempt to emulate, forge, bypass, or submit a pairing response.

## Run

1. Download `tools/Export_DDD_SERVER_CONFIG_AUDIT_V10.java`.
2. Put it in the configured Ghidra scripts folder.
3. Refresh Script Manager.
4. Open the same analyzed `SceShellCore.elf` project.
5. Run `Export_DDD_SERVER_CONFIG_AUDIT_V10.java`.
6. Upload the complete `DDD_SERVER_CONFIG_AUDIT_V10.txt` file.

## Limits

Read-only static analysis only. No functions or IOCTLs are executed; no network request is sent; no firmware or memory is patched; no console pairing state is accessed or changed. Indirect imports or runtime-loaded pointers may remain unresolved in a static ELF dump.
