# PS5 DDD Reader

**Current versions: v0.4.0 offline readiness probe; v0.1.0 Sony network preflight.**

This repository investigates the PS5 detachable disc drive (DDD). The v0.4.0 payload:
- opens `/dev/ddd`;
- obtains the 16-byte nonce with IOCTL `0xC0284401`;
- issues the read-only pairing-status query `0xC0284406` using the NULL/zero-length certificate fallback observed in ShellCore;
- reports the driver's status and firmware code through a system notification.

The decoded status values are `PAIRED`, `PAIRED_TO_ANOTHER`, `NOT_PAIRED`, `REGISTER_INCOMPLETE`, `DELETE_INCOMPLETE`, `FACTORY_PAIRED`, and `FACTORY_PAIRED_TO_ANOTHER`.

## Sony online preflight v0.1.0

`DDD_Sony_Online_Pairing_v0.1.0.elf` performs DNS resolution and a TCP connection test to `www.playstation.com:443`. This is only a basic public-site reachability test. It is **not** the Sony DDD registration endpoint and does not authenticate, pair the drive, or establish that Sony accepts registration on the installed firmware. The payload contains no firmware download or update functionality.

## Scope and limitations

**v0.4.0 is a read-only diagnostic payload, not an activation payload.** It does not submit registration or deletion requests, generate authorization responses, modify persistent pairing state, patch ShellCore, or emulate Sony services. A successful build does not establish that the drive is paired or operational.

The registration audit found that ShellCore generates a request locally but validates a response obtained through its authenticated service path. The available analysis has not established a valid offline response or a supported offline activation procedure.

## Build

GitHub Actions builds the ELF using PS5 Payload SDK v0.50 and uploads the artifact. No local build environment is required.

## Validation

A successful Actions run confirms compilation only. Runtime behavior and IOCTL results must be tested on the target console. Do not treat a status notification as proof that disc playback works.
