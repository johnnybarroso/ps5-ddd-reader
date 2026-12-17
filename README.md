# PS5 DDD Reader

**Current version: v0.3.0 — status diagnostic beta.**

This repository investigates the PS5 detachable disc drive (DDD). The v0.3.0 payload:
- prepares the payload process credentials using the PS5 Payload SDK helpers;
- opens `/dev/ddd`;
- first obtains the 16-byte nonce with `0xC0284401`, then issues the read-only pairing-status query `0xC0284406` using the NULL/zero-length certificate fallback;
- checks the ioctl return, the driver's result field, and the returned 32-bit status;
- displays the status and firmware code in a system notification.

The seven decoded values are `PAIRED`, `PAIRED_TO_ANOTHER`, `NOT_PAIRED`, `REGISTER_INCOMPLETE`, `DELETE_INCOMPLETE`, `FACTORY_PAIRED`, and `FACTORY_PAIRED_TO_ANOTHER`.

## Important scope

**v0.3.0 is a diagnostic beta, not a drive activation or media-playback payload. It adds the nonce-first sequence observed in ShellCore, but still does not activate or pair a drive.** It does not pair or unpair a drive, submit registration/deletion requests, forge certificates or tokens, patch ShellCore, write persistent pairing state, or emulate Sony services. A reported `PAIRED` state is not proof that game discs or movies can be read.

The argument structure is 0x28 bytes and uses the offsets reconstructed from the supplied ShellCore disassembly. The first DWORD is initialized to zero, consistent with the independent public status-query implementation. Its kernel-side semantics have not been independently verified for every firmware.

## Build

Install the [PS5 Payload SDK](https://github.com/ps5-payload-dev/sdk), then run:

```sh
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
make clean all
```

Expected output: `DDD_Status_v0.3.0.elf`.

## GitHub Actions

A push to `main` builds the ELF and uploads it as an Actions artifact. The v0.3.0 diagnostic pre-release is published by the release workflow when its commit condition is met.

## Run on console

A compatible PS5 ELF loader must already be running. This repository does not provide or install a loader. Run the payload on the target console and record the complete notification and console output.

## Validation status

A successful GitHub Actions build establishes that the source compiles against the configured PS5 Payload SDK. It does not establish runtime compatibility or successful IOCTL execution on a physical console. Hardware validation is still required, including on the target firmware.
