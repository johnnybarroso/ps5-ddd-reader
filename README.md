# PS5 DDD Reader

**Current version: v0.4.0 — offline readiness probe.**

This repository investigates the PS5 detachable disc drive (DDD). The v0.4.0 payload:
- opens `/dev/ddd`;
- obtains the 16-byte nonce with IOCTL `0xC0284401`;
- issues the read-only pairing-status query `0xC0284406` using the NULL/zero-length certificate fallback observed in ShellCore;
- reports the driver's status and firmware code through a system notification.

The decoded status values are `PAIRED`, `PAIRED_TO_ANOTHER`, `NOT_PAIRED`, `REGISTER_INCOMPLETE`, `DELETE_INCOMPLETE`, `FACTORY_PAIRED`, and `FACTORY_PAIRED_TO_ANOTHER`.

## Scope and limitations

**v0.4.0 is a read-only diagnostic payload, not an activation payload.** It does not submit registration or deletion requests, generate authorization responses, modify persistent pairing state, patch ShellCore, or emulate Sony services. A successful build does not establish that the drive is paired or operational.

The registration audit found that ShellCore generates a request locally but validates a response obtained through its authenticated service path. The available analysis has not established a valid offline response or a supported offline activation procedure.

## Build

GitHub Actions builds the ELF using PS5 Payload SDK v0.50 and uploads the artifact. No local build environment is required.

## Validation

A successful Actions run confirms compilation only. Runtime behavior and IOCTL results must be tested on the target console. Do not treat a status notification as proof that disc playback works.
