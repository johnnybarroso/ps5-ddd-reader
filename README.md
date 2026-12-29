# PS5 DDD Reader

**Current project state: v1.2.2-rc.1 protocol-aware read-only drive diagnostics. Hardware behavior is pending a new PS5 test; this is not a drive-pairing or activation release.**

This repository investigates the PS5 detachable disc drive (DDD), its read-only status interface, and the CAM device-discovery path.

## Current diagnostic capabilities

The v1.2.0-rc.1 payload:

- queries the DDD nonce and pairing status without recording nonce bytes;
- resolves the CD peripheral through CAM pass-through;
- records CAM Path Inquiry and Get Device Type results;
- compares read-only TEST UNIT READY and SCSI INQUIRY submissions with CAM error recovery disabled and enabled;
- writes a persistent diagnostic log under `/data/ddd_drive/logs/`.

It does **not** register or delete a drive, submit a registration response, change persistent pairing state, patch ShellCore, or update firmware.

## v1.2.1-rc.1 — read-only drive activity diagnostics

The v1.2.1-rc.1 payload adds a separate diagnostic target using the SDK's official CAM CCB types:

- read-only DDD pairing-status query before and after the tests;
- CAM pass-through discovery and Path Inquiry;
- Get Device Type;
- ATA IDENTIFY PACKET DEVICE (command 0xA1) to test whether the ATAPI device responds over the ATA/SATA path;
- SCSI INQUIRY, TEST UNIT READY, and READ TOC to inspect the optical media path.

The ATA identity parser logs model and firmware only; it does not log the drive serial number. Data buffers have alignment and guard checks. Logs are written to `/data/ddd_drive/logs/ddd_reader_v1.2.1-rc1_<timestamp>_<pid>.log`.

All submitted commands are read-only. No packet command that writes, erases, changes firmware, changes drive settings, or authenticates content is sent. The payload does not change pairing state, patch kernel/ShellCore, bypass AACS, or mount a disc by force.

Interpretation:
- ATA IDENTIFY success means the drive answered a device-identification command; it does not prove a disc can be read.
- SCSI INQUIRY success means the optical SCSI interface answered an identification command.
- TEST UNIT READY and READ TOC help distinguish a ready drive, absent media, and an inaccessible media path.
- A successful build is not a hardware test. Runtime behavior must be confirmed with the console log.

See [v1.2.1 diagnostic notes](docs/DDD_READER_V121_READ_ONLY_DRIVE_DIAGNOSTICS.md).

## v1.2.2-rc.1 — protocol-aware optical-drive diagnostics

The v1.2.2-rc.1 payload corrects protocol selection and expands read-only checks:

- Uses the target protocol returned by CAM Get Device Type to select ATA versus SCSI commands. The controller's ATA/SATA transport is no longer treated as proof that the target device itself uses the ATA protocol.
- Sends ATA IDENTIFY only when Get Device Type reports `PROTO_ATA`.
- Sends SCSI INQUIRY, TEST UNIT READY, and READ TOC only when the target protocol is `PROTO_SCSI` or `PROTO_ATAPI`.
- Opens `/dev/cd0` read-only and performs `CDIOCCAPABILITY` and `CDIOREADTOCHEADER` queries to test the optical device's native CD interface independently of the CAM pass-through CCB path.
- Decodes fixed and descriptor-format SCSI sense data. A valid CHECK CONDITION is recorded as evidence that the target responded; NOT READY / ASC `0x3A` is classified as no medium, rather than as a transport failure.
- Keeps the before/after DDD pairing-status checks and persistent logging.

The previous PS5 log reported `PATH_INQ protocol=PROTO_ATA` but `GET_DEVICE_TYPE protocol=2`. In SDK v0.50, protocol value 2 is `PROTO_SCSI`; therefore the earlier build's ATA IDENTIFY selection was based on the controller path rather than the target device protocol. The new payload corrects this selection.

The new `CDIO` probes are metadata/capability queries only. No tray, disc, firmware, pairing, or security state is changed. The code does not attempt to interpret CAM status `0x2A` as a known FreeBSD status; it remains an unmapped value pending PS5-specific evidence.

See [v1.2.2 diagnostic notes](docs/DDD_READER_V122_PROTOCOL_AWARE_DIAGNOSTICS.md).

## Findings from the PS5 13.40 test

The console log supplied for v1.2.0-rc.1 reported:

- firmware code `0x13400002`;
- DDD status `NOT_PAIRED` before and after diagnostics;
- successful opening of `/dev/ddd`, `/dev/xpt0`, and `/dev/pass0`;
- successful CAMGETPASSTHRU, Path Inquiry, and Get Device Type;
- SCSI TEST UNIT READY and INQUIRY completions with CAM status `0x2A`, no valid SCSI status/sense response, and no INQUIRY data.

The PS5 Payload SDK v0.50 CAM headers were checked against the CCB layout and opcode used by the diagnostic. No obvious CCB-size, `XPT_SCSI_IO` opcode, or field-offset mismatch was found. The SDK does not assign a symbolic CAM status name to `0x2A`; this project does not guess its meaning.

A successful Get Device Type result is not proof that a new SCSI command reached the physical drive. The returned identity may represent CAM's already-known device information.

## Official pairing requirements

Sony's setup documentation says an internet connection is required to pair the disc drive and PS5 during setup:

- [Sony: How to set up your disc drive for PS5 consoles](https://www.playstation.com/en-us/support/hardware/ps5-disc-drive-set-up/)

The PS5 Developer Wiki describes DDD pairing as per-console/per-drive, handled by the DDD Secure Module, and requiring internet plus current system software:

- [PS5 Developer Wiki: Detachable Disc Drive](https://www.psdevwiki.com/ps5/Detachable_Disc_Drive)

At the time of this research (2026-12-28), public firmware reporting identified PS5 system software `26.08-14.42.00` as the latest release; the test console reports `13.40`:

- [PS5 system software 26.08-14.42.00 (2026-12-16)](https://www.xtremeps3.com/2026/12/16/ps5-system-software-v26-08-14-42-00/)

The version difference is a material compatibility constraint. The documented official setup path cannot be assumed to work on the tested 13.40 system software. Updating to current official software may remove access to the user's existing jailbreak environment; weigh that trade-off before updating.

The repository's network preflight to `www.playstation.com:443` checks only general DNS/TCP reachability. It is not a test of the DDD registration service and does not prove that registration is available.

## Release and validation policy

A successful GitHub Actions build proves compilation and ELF packaging only. It does not prove physical drive communication, official registration, disc mounting, or game installation.

Do not label a build as a functional pairing release until all of the following are independently verified on the target console:

1. the supported official pairing flow completes;
2. DDD status reports `PAIRED`;
3. the drive remains paired after reboot and reconnect;
4. physical disc insertion, identification, mounting, and installation work.

Keep diagnostic, official-pairing, and any unrelated runtime-patch research separate. Do not treat a temporary runtime workaround as persistent device pairing.

## Build

GitHub Actions builds with PS5 Payload SDK v0.50. No local SDK installation is required.

## Safety and scope

This project currently provides read-only diagnostics. It does not implement undocumented registration responses, emulate Sony's service, bypass the pairing gate, or modify the console's persistent security state.
