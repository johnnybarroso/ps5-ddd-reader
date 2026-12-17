# PS5 DDD status flow — static findings

Scope: analysis of the supplied decrypted `SceShellCore.elf` and its disassembly. This is not a claim that the query has been executed by a standalone payload.

## Findings confirmed in the disassembly

1. `FUN_003bad80` is the ShellCore status getter. It calls `FUN_00a8e460` with the caller's output pointer. On success, it reads the returned 32-bit value, marks the status cache as checked, and stores the value in the ShellCore cache at `0x206d470`.
2. `FUN_003bb7d0` interprets the returned pairing status. The known values are `0` PAIRED, `1` PAIRED_TO_ANOTHER, `2` NOT_PAIRED, `3` REGISTER_INCOMPLETE, `4` DELETE_INCOMPLETE, `5` FACTORY_PAIRED, and `6` FACTORY_PAIRED_TO_ANOTHER.
3. `FUN_00a8e460` opens `/dev/ddd` with access mode `O_RDWR`; its low-level path uses IOCTL `0xC0284401`. It then calls `FUN_00a8de80` to obtain a 0xE0-byte drive certificate and uses IOCTL `0xC0284406` to return a 32-bit result through the caller-provided pointer.
4. `FUN_00a8de80` obtains data from the drive through `/dev/cd0` using helper routines `FUN_00a8e710` and `FUN_00a8e770`. The instruction stream shows vendor/device-specific SCSI command blocks beginning with opcodes `0xA3` and `0xA4`, and a response marker check for `0xE2` before copying the 0xE0-byte certificate.
5. The distinct registration path is not the status query: `FUN_00a8e130` uses IOCTL `0xC0284402`, and `FUN_00a8e1c0` uses IOCTL `0xC0284403` to validate a registration response. `FUN_00a8e2a0` uses IOCTL `0xC0284404` for deletion. The beta status-query work must not invoke the registration or deletion paths.

## Implementation gate

The raw 0xC0284401 / 0xC0284406 control structure must be reconstructed from the Ghidra decompilation and checked against the exact 13.40 binary before placing it in a standalone payload. The raw disassembly shows pointer/length fields and a returned status field, but a guessed C struct would be unsafe. The standalone payload must also reproduce the certificate-read helper correctly, or call an officially exposed API if one is available in the target runtime.

The included `tools/Export_DDD_Status_Flow.py` Ghidra script exports the decompilation, function signatures, xrefs, and instruction windows needed to close that gate. It is read-only and does not patch the ELF or communicate with the console.

## Console evidence

The user's `DDD Probe v0.1.0` notification reported `OPEN_OK (read-only)` for both `/dev/ddd` and `/dev/cd0`. This proves those device nodes were openable by that payload in the tested environment. It does not prove pairing, certificate retrieval, SBL status, or disc-read functionality.
