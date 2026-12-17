# DDD v0.2.0 — status diagnostic beta

## Purpose

Provide a standalone payload to query the detachable disc drive's reported pairing state. This is the first executable IOCTL step beyond the v0.1.0 device-open probe.

## Implemented

- Uses the PS5 Payload SDK credential helpers used by the independent public `ddd_status` implementation.
- Opens `/dev/ddd` using `O_RDWR`.
- Submits `0xC0284406` with an input size of zero, a null input pointer, a 4-byte output size, and a pointer to a 32-bit status.
- Uses a zero-initialized 0x28-byte argument structure and compile-time assertions for the critical field offsets.
- Separates the operating-system `ioctl()` return/errno from the driver's result field at offset `0x20`.
- Rejects status values outside 0–6 rather than indexing the label array.
- Reports the firmware code and diagnostic result to stdout and a system notification.

## Explicitly not implemented

This payload does not register or unregister a drive, modify pairing records, write NVRAM, synthesize certificates, forge server responses, or patch ShellCore. It does not claim to enable disc-reading or movie playback.

## ABI evidence

The argument layout follows the 0x28-byte structure reconstructed from the user's Ghidra audit of `SceShellCore.elf`:

| Offset | Field | Size |
|---:|---|---:|
| 0x00 | reserved/unknown, initialized to zero | 4 |
| 0x04 | input size | 4 |
| 0x08 | input pointer | 8 |
| 0x10 | output size | 4 |
| 0x14 | compiler alignment padding | 4 |
| 0x18 | output pointer | 8 |
| 0x20 | driver result | 4 |
| 0x24 | tail padding | 4 |

The first field's meaning is still unknown. Initializing it to zero is supported by the independently published `earthonion/ddd_status` implementation, but the target kernel driver's interpretation has not yet been audited.

## Test procedure

1. Build the artifact with GitHub Actions.
2. Run it on the intended PS5 using the user's existing ELF loader.
3. Capture the entire system notification and stdout/loader output.
4. Record the PS5 firmware version and whether the detachable drive is physically connected.
5. Compare the reported status with the console's official Disc Drive settings and a physical-disc test.

## Acceptance criteria for v0.2.0

- The ELF builds successfully for Prospero.
- The payload loads without crashing.
- It reports either a valid status 0–6 or a specific, actionable error (open, credential preparation, ioctl errno, or driver result).
- No persistent pairing or registration state is changed.

A successful v0.2.0 test is diagnostic progress only. Game and movie playback requires separate confirmation of official pairing/authorization and successful media reads.
