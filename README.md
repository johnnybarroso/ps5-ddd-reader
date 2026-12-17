# PS5 DDD Reader

**Current version: v0.1.0 — read-only diagnostic probe.**

This repository is a focused research project for the PS5 detachable disc drive (DDD). The first payload checks whether the console process can open two device nodes:

- `/dev/ddd`
- `/dev/cd0`

It reports the result through a system notification.

## Important scope

This first version is a diagnostic probe, **not a pairing or activation payload**. It does not pair or unpair the drive, issue SBL/DDD registration or deletion ioctls, write persistent state, patch ShellCore, generate certificates or tokens, or contact Sony services. Opening a device node does not prove that a drive is paired or fully operational.

## Build

Install the [PS5 Payload SDK](https://github.com/ps5-payload-dev/sdk), then build:

```sh
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
make clean all
```

The expected output is `DDD_Probe_v0.1.0.elf`.

## GitHub Actions

A push to `main` builds the ELF and uploads it as an Actions artifact. A pushed version tag (for example `v0.1.0`) builds the ELF and attaches it to a GitHub Release.

## Run on console

A compatible PS5 ELF loader must already be running. This project does not exploit the console or start a loader.

## Validation status

The workflow is configured to compile the ELF in GitHub Actions. The payload must still be tested on a physical PS5 before it can be considered hardware-validated.
