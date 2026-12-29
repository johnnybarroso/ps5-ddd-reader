# DDD Reader v1.2.1-rc.1 — read-only drive activity diagnostics

## Purpose

This release candidate tests whether the detachable disc drive responds at the physical device and optical-media interfaces on PS5 firmware 13.40. It is a diagnostic payload only, not a pairing or activation utility.

## Commands submitted

| Layer | Probe | Command | Intended observation |
|---|---|---:|---|
| DDD | Pairing status | `0xC0284406` | Status before and after the test sequence |
| CAM | Pass-through discovery | `CAMGETPASSTHRU` | Resolve the CD peripheral to its pass device |
| CAM | Path Inquiry | `XPT_PATH_INQ` | Protocol, transport, route, SIM/HBA, maximum I/O |
| CAM | Get Device Type | `XPT_GDEV_TYPE` | CAM's known device identity |
| ATA | IDENTIFY PACKET DEVICE | `0xA1` | Whether the ATAPI device answers an ATA/SATA identify request |
| SCSI | INQUIRY | `0x12` | Device identity through the optical SCSI interface |
| SCSI | TEST UNIT READY | `0x00` | Whether the logical unit reports ready |
| SCSI | READ TOC | `0x43` | Whether table-of-contents metadata can be read |

No SCSI user-data sectors are read. No ATA write, firmware-download, security, power-mode, or device-configuration command is submitted. No DDD nonce or certificate is collected.

## Interpreting the log

- **ATA IDENTIFY succeeds, SCSI fails:** the device responds at the ATA/SATA command layer, but the optical command path did not complete. This is evidence of a lower-level response, not proof that media is readable.
- **ATA IDENTIFY and SCSI INQUIRY both succeed:** the device answers both identification paths. Use TEST UNIT READY and READ TOC to assess media readiness.
- **TEST UNIT READY succeeds, READ TOC fails:** the logical unit is ready but the TOC query failed; inspect the CAM status and sense key/ASC/ASCQ.
- **TEST UNIT READY/READ TOC report no medium:** the drive is communicating, but no readable disc was reported at the time of the test.
- **All device commands fail while Path Inquiry/Get Device Type succeeds:** CAM can expose already-known topology/identity, but the actual command path is still unverified.
- **Pairing status remains NOT_PAIRED:** this diagnostic has not paired the device. It does not create or emulate a pairing state.

A `CAM_REQ_CMP` status is required for a successful CAM completion. A successful `ioctl()` return alone is not sufficient.

## Logging and execution

The payload writes a persistent log to:

`/data/ddd_drive/logs/ddd_reader_v1.2.1-rc1_<timestamp>_<pid>.log`

It also prints the same events to the payload console and sends start/end notifications. If the log directory cannot be created, the notification reports the logging failure; the console output remains available.

For a media-path test, insert a known-good PS4 or PS5 game disc before launching the payload. If no disc is present, READ TOC/TEST UNIT READY may report no media; that outcome is still useful and must not be misclassified as a transport failure.

## Safety boundary

The payload does not:
- register or delete a drive;
- change persistent pairing state or report a fabricated state;
- patch kernel text, ShellCore, or other processes;
- bypass the DDD authorization gate or AACS authentication;
- issue packet commands that write to the disc or drive;
- modify firmware, NVS, system settings, or drive configuration.

## Acceptance boundary

Compilation and ELF packaging validate only the build. Actual drive response and media behavior require running the payload on the target PS5 and reviewing the resulting log. A successful ATA IDENTIFY response does not prove the drive can authenticate or mount a protected game disc.