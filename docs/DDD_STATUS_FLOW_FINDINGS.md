# PS5 DDD status flow — audit v2 findings

Source: user's Ghidra 12.2 audit of the supplied decrypted `SceShellCore.elf` (x86:LE:64, GCC). All findings below are static disassembly/decompilation evidence; they do not mean a standalone payload has executed these operations.

## Confirmed status-query flow

1. `FUN_003bad80(int *outStatus)` is the ShellCore status getter. It can return a cached value from `DAT_0206d470` while the BD drive power-on interval is still within its cache window. Otherwise it calls `FUN_00a8e460(outStatus)`, then caches the returned 32-bit value and marks the status checked. The cache is ShellCore runtime state, not proof of persistent pairing storage.
2. `FUN_00a8e460` opens `/dev/ddd` with access mode 2 (`O_RDWR`). It first issues IOCTL `0xC0284401` with a 16-byte output area used as a nonce. It then calls `FUN_00a8de80(nonce, certificateBuffer)` to retrieve the drive certificate. Finally, it issues IOCTL `0xC0284406` with the certificate pointer/length (0xE0 when obtained) and a caller-provided 32-bit status output pointer. It closes the DDD descriptor before returning.
3. The report's C decompilation and instruction window confirm the semantic buffer sizes above. The exact native C struct field offsets/alignment for the 0x28-byte ioctl argument still need a dedicated stack-variable/storage audit before a third-party payload should construct the argument. Do not infer a struct layout merely from decompiler variable names.
4. `FUN_00a8de80` opens `/dev/cd0`, allocates a CAM transfer buffer, sends two drive-specific SCSI command blocks (opcodes `0xA3` and `0xA4`), checks the returned certificate marker/size, and copies 0xE0 bytes into the output certificate buffer. The first command uses the 16-byte nonce obtained from `0xC0284401`; the second obtains the certificate response.
5. `FUN_00a8e770` constructs/submits the CAM CCB using internal ShellCore helpers and validates the CCB/SCSI sense result. This is not a simple `read()` of `/dev/cd0`; a standalone payload needs a correctly understood CAM transport path or a supported exported API.

## State interpretation and gating

`FUN_003bb7d0` calls the status getter and separately checks `sceKernelIccIsExtBDDriveAttached()`. It handles status values as follows:

| Value | ShellCore label |
|---:|---|
| 0 | PAIRED |
| 1 | PAIRED_TO_ANOTHER |
| 2 | NOT_PAIRED |
| 3 | REGISTER_INCOMPLETE |
| 4 | DELETE_INCOMPLETE |
| 5 | FACTORY_PAIRED |
| 6 | FACTORY_PAIRED_TO_ANOTHER |

Status 0 sets the operational global `DAT_020a4475`. Status 5 also sets that operational global but returns a special result. The physical attachment check and other ShellCore conditions mean a status value alone is not a complete end-to-end drive-health test.

## Registration and server path

- `FUN_00a8e130` uses IOCTL `0xC0284402` to generate the registration request from a 0xE0-byte certificate and a request output buffer capped at 400 bytes.
- `FUN_00a8e1c0` uses IOCTL `0xC0284403` to validate a server registration response with a 0x160-byte (352-byte) response structure.
- `FUN_00a8e2a0` uses IOCTL `0xC0284404` for the delete/unpair request. It is not part of status querying and must not be invoked for diagnostic work.
- `FUN_003c8bd0` shows the authenticated HTTP path: obtains an Access Token and Console Token, sets `Authorization`, `X-Psn-Console-Token`, and `Content-Type: application/octet-stream`, sends the generated body, checks the HTTP status, and reads the response. Registration and deletion use different request-generation branches.

The report does not include the complete `FUN_00a8dd30` implementation or the higher-level `DddPairingClient::Pairing` caller. Those are the next static-analysis targets needed to trace how the registration body and server URL/configuration are assembled.

## Implementation decision

Do not publish a standalone status-query ELF yet. The read-only probe established that the tested console process can open `/dev/ddd` and `/dev/cd0`; it did not test nonce retrieval, CAM commands, certificate extraction, or either DDD ioctl. Before a query beta is safe to test, close these items:

1. Obtain exact stack variable offsets/types for the 0x28-byte ioctl argument in `FUN_00a8e460`.
2. Export and inspect `FUN_00a8dd30`, `FUN_003c6e90` (pairing caller), and direct helpers involved in the registration-request creation.
3. Determine whether a supported CAM SCSI submission interface is exposed to a payload on the target firmware, rather than copying ShellCore-private CCB internals blindly.
4. Only then implement a status-only payload, with no registration or deletion IOCTLs, and validate it on the user's PS5.

## Console evidence

The user's `DDD Probe v0.1.0` notification reported `OPEN_OK (read-only)` for both `/dev/ddd` and `/dev/cd0`. This proves only that those device nodes were openable by the probe in that tested environment. No status IOCTL or certificate read has yet been executed by the standalone payload.
