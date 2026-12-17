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
3. Reconstruct and verify the CAM v0x19 userland ABI exposed by the target firmware. The ioctl numbers and CCB size match FreeBSD CAMIOCOMMAND/CAMGETPASSTHRU; the actual device-node path and exact CCB field setup still require confirmation.
4. Only then implement a status-only payload, with no registration or deletion IOCTLs, and validate it on the user's PS5.

## Console evidence

The user's `DDD Probe v0.1.0` notification reported `OPEN_OK (read-only)` for both `/dev/ddd` and `/dev/cd0`. This proves only that those device nodes were openable by the probe in that tested environment. No status IOCTL or certificate read has yet been executed by the standalone payload.


## Deep-audit v1: shared ioctl argument layout

The follow-up Ghidra variable-storage export confirms that the stack-backed argument passed to the DDD ioctl wrappers occupies 0x28 bytes. For `FUN_00a8e460`, the observable offsets relative to the argument base are:

| Offset | Decompiled local | Observed use |
|---:|---|---|
| `0x00` | `local_150[4]` | 4-byte field; value not explicitly established by this decompilation |
| `0x04` | `local_14c` | 32-bit length field |
| `0x08` | `local_148` | pointer field |
| `0x10` | `local_140` | 32-bit length field |
| `0x14` | alignment gap | 4 bytes before next 8-byte pointer |
| `0x18` | `local_138` | pointer field |
| `0x20` | `local_130` | 32-bit result/status returned by the ioctl |
| `0x24` | tail padding | total ioctl argument size is 0x28 |

In the `0xC0284401` call, the visible assignments set `local_138 = &nonceBuffer`, `local_140 = 0x10`, and the pointer/length fields at offsets `0x08`/`0x04` to null/zero. In the later `0xC0284406` call, the visible assignments set `local_138 = callerStatusPointer`, `local_140 = 4`, `local_148 = certificateBuffer`, and `local_14c = 0xE0`. This supports a shared 0x28-byte argument envelope with direction-dependent fields; it does not yet establish the semantic name or required initialization of offset `0x00`.

The 0x28-byte argument layout is an observation from the specific audited ShellCore build, not yet an approved public ABI. Before use in a payload, confirm the first dword, padding, and exact native pointer types against disassembly and kernel-side handling. The CCB/transport path remains a separate prerequisite.

## Deep-audit v1: registration argument sizes

The registration wrapper `FUN_00a8e130` visibly supplies:
- certificate pointer and length `0xE0`;
- request output pointer;
- request output capacity `400` bytes;
- IOCTL `0xC0284402`.

The response validator `FUN_00a8e1c0` uses IOCTL `0xC0284403` and a response structure size of `0x160` (352 bytes). The deletion wrapper `FUN_00a8e2a0` uses `0xC0284404` and a `0x110`-byte request structure. These are separate operations; status diagnostics must not call the deletion path.

## Remaining low-level transport audit

The deep audit identifies the private CAM helper chain used by certificate retrieval:
- `FUN_0159b240`: allocates/initializes a CAM CCB;
- `FUN_0159b220`: submits the CCB for the device request;
- `FUN_0159ea80`: extracts SCSI sense information;
- `FUN_0195d870`: allocation helper used for the 0x4000-byte transfer buffer;
- `FUN_0159b4d0` and `FUN_0159bfe0`: open/close helpers used for `/dev/cd0`.

A standalone status-query payload is not ready until we establish whether these helpers map to supported/exported APIs or require a compatible public CAM interface. Do not transplant private CCB layouts or invoke the IOCTLs based only on these static observations.

## CAM v0x19 ABI finding — deep-audit v2

The latest read-only Ghidra export resolves the key CAM helper calls:

- FUN_0159b240 allocates 0x4E0 bytes for a CCB object.
- FUN_0159b220 passes that object to an ioctl wrapper with request 0xC4E01902 and the file descriptor stored at offset +0x664 of the ShellCore CAM-device context.
- FUN_0159b530 opens a CAM control node and invokes request 0xC4E01903 with a CCB-sized argument. The exported disassembly references the pathname through a string pointer at 0x1DB32B1; the report did not resolve the literal string. The subsequent code handles the returned CAM status and builds/opens a device context.
- FUN_0159ea80 decodes SCSI sense data, supporting the interpretation that the command path is the CAM SCSI transport path rather than an ordinary file read.

The ioctl values match the FreeBSD CAM v0x19 definitions:
- CAMIOCOMMAND_0x19 = _IOWR(0x19, 2, union ccb) -> 0xC4E01902.
- CAMGETPASSTHRU_0x19 = _IOWR(0x19, 3, union ccb) -> 0xC4E01903.

The matching FreeBSD source change explicitly documents those v0x19 definitions and later bumps CAM_VERSION from 0x19 to 0x1a. The size bits in the two observed ioctl constants encode 0x4E0, consistent with the CCB allocation size observed in ShellCore. This is strong evidence that the target's CAM path uses the FreeBSD CAM v0x19 ioctl ABI; it is not yet proof that every upstream structure field is identical in the PS5 kernel.

### Consequence for the payload

The previous blocker is narrowed: a known CAM userland ioctl interface exists in the observed ShellCore path, so it is no longer appropriate to treat CAM submission as an unknown private ioctl. We should reconstruct the minimum required v0x19 union ccb / ccb_scsiio fields from the target's exact offsets and compare them with the upstream v0x19 header before compiling the status-only payload.

Still unresolved:
1. The exact CAM control-device pathname referenced at 0x1DB32B1.
2. The precise CAMGETPASSTHRU input fields and how the returned pass-through path is formed/opened by FUN_0159b530.
3. A field-by-field mapping from the ShellCore CCB writes (+0x50, +0x70, +0xB0, +0xD8, +0xE0, +0x1E0, +0x20A) to the v0x19 structure.
4. Whether the PS5 kernel's CCB layout and pointer mapping rules match the upstream v0x19 ABI in all fields used by this SCSI transaction.

Safety boundary remains unchanged: the next payload should only retrieve a real nonce, read the real drive certificate using the validated CAM path, and issue DDD status query 0xC0284406. It must not send registration 0xC0284402/0xC0284403 or deletion 0xC0284404.

## CAM path audit v2 — resolved xpt node and SCSI request fields

The user's Ghidra 12.2 audit `DDD_CAM_PATH_V2.txt` resolves the previously unknown string at `0x01DB32B1` to `/dev/xpt0`.

`FUN_0159b530` opens `/dev/xpt0` with access mode 2 (`O_RDWR`). It prepares an XPT_GDEVLIST CCB (function code `3`) with the peripheral name and unit number parsed from the requested device path, then submits `CAMGETPASSTHRU_0x19` (`0xC4E01903`). The returned `ccb_getdevlist.status` value `3` is treated as `CAM_GDEVLIST_ERROR`; otherwise ShellCore constructs `/dev/<periph_name><unit_number>` and passes that path to `FUN_0159bb10` for the next open step. This confirms the path-validation / CAM device lookup sequence, but does not by itself prove the target path was successfully opened.

The constants and field use align with upstream FreeBSD CAM definitions:
- `XPT_GDEVLIST = 0x03`.
- `XPT_SCSI_IO = 0x01 | XPT_FC_DEV_QUEUED = 0x901`.
- `CAMGETPASSTHRU_0x19` is `_IOWR(0x19, 3, union ccb)` and `CAMIOCOMMAND_0x19` is `_IOWR(0x19, 2, union ccb)`.
- In the SCSI helper, `0x40` is used for data-in and `0x80` for data-out; these match CAM_DIR_IN and CAM_DIR_OUT in the CAM flag definitions.

`FUN_00a8e770` allocates a 0x4E0-byte CCB, sets function code `0x901` (the upstream `XPT_SCSI_IO` value), a 10,000 ms timeout, data buffer pointer/length, and a 12-byte CDB. The 16-bit value `0x0CFC` is written at the sense/CDB-length position; on little-endian x86 this is consistent with `sense_len=0xFC` followed by `cdb_len=0x0C`. The output data pointer and transfer length are written at offsets `+0xD8` and `+0xE0`; the 12-byte CDB is copied into the CCB's embedded command area. Direction bits are `0x80` for data-out and `0x40` for data-in. The additional `0x10400` decodes in upstream CAM flags as `CAM_PASS_ERR_RECOVER (0x10000) | CAM_DEV_QFRZDIS (0x400)`. These observations give a much stronger field-level cross-check against the FreeBSD `ccb_scsiio` definition, but the full PS5 kernel ABI must still be verified before payload use.

`FUN_00a8de80` performs two SCSI transfers through `/dev/cd0`:
- Command `0xA3` sends a 20-byte data-out buffer containing the nonce material.
- Command `0xA4` requests 0xE4 bytes data-in; it checks the response marker (`0xE2`) and copies the 0xE0-byte certificate body to the output buffer.

## Important correction: CAM certificate retrieval is optional for the status ioctl

The same audit reconfirms that `FUN_00a8e460` attempts `FUN_00a8de80` after obtaining the 16-byte nonce with `0xC0284401`. If certificate retrieval fails, it sets the certificate pointer to NULL and length to zero, logs that certificate retrieval was skipped, and still proceeds to `0xC0284406` when the caller supplied a status output pointer. For that call it uses a 4-byte status output length and certificate length zero.

Therefore the CAM/SCSI path is not a prerequisite for the basic DDD status query as ShellCore implements it. It is an optional certificate-enrichment step for `0xC0284406`. The next minimal payload investigation should focus first on reproducing the nonce + status IOCTL sequence with a zero-length/NULL certificate, after fully verifying the 0x28-byte argument layout, including its first dword and any required initialization. Do not start with CAM or registration. A later enhanced query can add the validated CAM certificate path.

The audit remains static: it executed no IOCTLs and changed no program bytes. None of these findings is evidence that a standalone payload has queried status or paired the drive.

## IOCTL ABI audit v3 — argument base and status-query decision

The user's Ghidra export `DDD_IOCTL_ABI_V3.txt` provides an important machine-code cross-check for `FUN_00a8e460`.

Immediately before the `0xC0284401` ioctl call, the third argument is passed in RDX as `RBP-0x148`. Relative to that actual pointer value, the audited instructions show:
- `arg+0x04`: 32-bit zero.
- `arg+0x08`: 64-bit zero.
- `arg+0x10`: 32-bit `0x10` (16-byte nonce output length).
- `arg+0x18`: pointer to the 16-byte nonce buffer.
- `arg+0x20`: 32-bit result slot read after ioctl.
- `arg+0x00` and the remaining padding bytes are not conclusively initialized/defined by the exported instruction window.

For the subsequent `0xC0284406` call, RDX is again `RBP-0x148`, and the observed writes are:
- `arg+0x04`: certificate length (`0xE0` after successful retrieval, otherwise zero).
- `arg+0x08`: certificate pointer (real certificate buffer, or NULL after retrieval failure).
- `arg+0x10`: 32-bit status output length `4`.
- `arg+0x18`: caller's 32-bit status output pointer.
- `arg+0x20`: 32-bit result slot read after ioctl.

This is an instruction-derived mapping relative to the pointer actually passed in RDX. It deliberately does not assign a semantic name or value to `arg+0x00`; the Ghidra local-variable names/storage annotations are not fully consistent with the explicit pointer calculation, so the pointer-relative disassembly is the safer reference. The ioctl size encoding is 0x28 bytes, leaving an additional 4-byte tail after the result slot. Do not assume either unknown region may safely contain arbitrary data or that zero-initialization is accepted until the driver-side contract is confirmed.

The branch after certificate retrieval confirms that when the SCSI/certificate operation fails, ShellCore sets the certificate pointer to NULL and length to zero but still reaches `0xC0284406`, provided the caller supplied a non-NULL status output pointer. On success it passes the 0xE0-byte certificate. Therefore the basic status-query path can be investigated without implementing CAM first, while the certificate remains an optional enrichment step.

The export also confirms that `FUN_01959b10` and `FUN_01959170` are short indirection stubs through global function pointers (the actual open/ioctl implementations are dynamically bound). `FUN_00a8e710` opens the CAM device path `/dev/cd0` through the CAM path-resolution helpers. The full `FUN_0159bb10` open flow runs further CAM inquiries; this is avoidable for the first status-only experiment because the DDD status wrapper already contains the NULL-certificate fallback.

### Next ABI verification gate

Before writing a status-only ELF, verify the unknown first 4-byte field and tail padding against an authoritative target-driver definition or another fully initialized caller. The report is static evidence only: it did not execute `0xC0284401` or `0xC0284406` and did not establish the driver's response when the certificate pointer is NULL.

## Correction to the v3 argument-offset interpretation

The pointer in RDX at the IOCTL call is `RBP-0x148`. Ghidra's `VariableStorage` stack offsets are relative to the function-entry stack pointer, while the assembly operands are relative to RBP. Since the prologue establishes `RBP = entry_RSP - 8`, the address `RBP-0x148` is exactly Ghidra `Stack[-0x150]`, i.e. the start of `local_150`. The correct 0x28-byte argument layout therefore remains the layout from the deep-audit stack-storage table, not the alternate pointer-relative mapping in the immediately preceding v3 note.

| Argument offset | Ghidra local | Field observation |
|---:|---|---|
| `0x00` | `local_150[4]` | First 32-bit field; not explicitly assigned in the observed status/nonce call sites |
| `0x04` | `local_14c` | 32-bit input/certificate length; zero for nonce request, certificate length for status query |
| `0x08` | `local_148` | Input/certificate pointer; NULL for nonce request, certificate buffer or NULL for status query |
| `0x10` | `local_140` | 32-bit output length; 0x10 for nonce, 4 for status |
| `0x14` | alignment gap | 4 bytes of padding before the next pointer |
| `0x18` | `local_138` | Output pointer; nonce buffer for 0x4401, status destination for 0x4406 |
| `0x20` | `local_130` | 32-bit ioctl result written/read by ShellCore |
| `0x24` | tail padding | 4 bytes; total structure size 0x28 |

Machine-code cross-check: at the 0xC0284401 call, RDX is loaded with `RBP-0x148`; the following stores initialize `local_14c=0`, `local_148=NULL`, `local_140=0x10`, and `local_138=&nonceBuffer`. At the 0xC0284406 call, the same base is passed, then `local_14c` receives the certificate length, `local_148` receives the certificate pointer (or NULL), `local_140=4`, and `local_138` receives the caller's status pointer. `local_130` is read as the ioctl result after each call.

The first 32-bit field at offset 0 is not assigned in the shown call-site sequences. Do not assume it should be populated with zero or any guessed value; determine whether it is reserved, an in/out field, or intentionally unspecified by comparing additional callers and, ideally, the kernel-side DDD ioctl implementation. The previous v3 paragraph describing the structure as beginning at argument offset 0 with `local_148` was incorrect and is superseded by this section.

The registration nonce path `FUN_00a8dd30` also uses IOCTL `0xC0284401` with the same field sequence, providing an additional caller for cross-checking. The next investigation should examine that complete function and the second call site to the status wrapper at `0x003C709A`.