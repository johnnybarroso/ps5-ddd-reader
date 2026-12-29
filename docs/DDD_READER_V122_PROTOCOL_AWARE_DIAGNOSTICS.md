# DDD Reader v1.2.2-rc.1 — protocol-aware read-only diagnostics

## Purpose

This release candidate improves hardware-path diagnostics for the detachable PS5 disc drive. It does not pair or activate the drive. It is designed to distinguish target-protocol selection, CAM command completion, SCSI target responses, and the native CD device interface.

## Finding that motivated the change

The v1.2.1-rc.1 PS5 log reported:

- Path Inquiry protocol `3 (PROTO_ATA)` and transport `XPORT_SATA`;
- Get Device Type protocol `2`;
- CAM completion status `0x2A` for ATA IDENTIFY and each SCSI command.

In PS5 Payload SDK v0.50, the `cam_proto` enum assigns `2` to `PROTO_SCSI`, `3` to `PROTO_ATA`, and `4` to `PROTO_ATAPI`. Path Inquiry describes the SIM/controller path; Get Device Type reports the target device protocol. The earlier implementation used the controller's ATA/SATA path to decide to send ATA IDENTIFY even though Get Device Type reported a SCSI target.

v1.2.2 selects ATA versus SCSI commands from Get Device Type's target protocol.

## Commands

| Layer | Probe | Operation | Writes or changes state? |
|---|---|---|---|
| DDD | Pairing status | Read-only status query before and after | No |
| CAM | Pass-through discovery | Resolve the `cd` peripheral to `pass` | No |
| CAM | Path Inquiry | Read controller protocol, transport, route, and HBA data | No |
| CAM | Get Device Type | Read the target's protocol and cached device identity | No |
| ATA | IDENTIFY PACKET DEVICE | Sent only for target protocol `PROTO_ATA` | No |
| SCSI | INQUIRY | Sent only for `PROTO_SCSI` or `PROTO_ATAPI` | No |
| SCSI | TEST UNIT READY | Read optical logical-unit readiness | No |
| SCSI | READ TOC | Read optical table-of-contents metadata | No |
| CDIO | CDIOCCAPABILITY | Query supported optical-drive capabilities through `/dev/cd0` | No |
| CDIO | CDIOREADTOCHEADER | Query TOC header through `/dev/cd0` | No |

No user-data sectors are read. There are no packet writes, firmware operations, tray operations, registration/deletion requests, nonce/certificate collection, kernel patches, or AACS/pairing bypasses.

## SCSI result classification

A SCSI command is considered to have elicited a target response when either:

- CAM completes the command with `CAM_REQ_CMP` and SCSI status `GOOD`; or
- CAM reports `CAM_SCSI_STATUS_ERROR`, SCSI status is `CHECK CONDITION`, and valid autosense data is present.

Sense data is decoded in both fixed (`0x70`/`0x71`) and descriptor (`0x72`/`0x73`) formats. Sense key `NOT READY` with ASC `0x3A` is classified as `NO_MEDIUM_TARGET_RESPONDED`. This demonstrates a target response, not a readable disc or successful authentication.

If a CCB still returns CAM status `0x2A` without valid SCSI status or sense, the payload records `CAM_STATUS_0x2A_UNMAPPED`. The public SDK v0.50 headers do not assign a symbolic FreeBSD CAM status to that value. Its PS5-specific meaning remains unknown; the diagnostic must not guess that it means no media or physical drive failure.

## Expected interpretation

- `GET_DEVICE_TYPE=PROTO_SCSI` or `PROTO_ATAPI`: SCSI optical commands are selected; ATA IDENTIFY is skipped.
- `GET_DEVICE_TYPE=PROTO_ATA`: ATA IDENTIFY is selected; SCSI CDBs are skipped.
- SCSI CHECK CONDITION with valid sense: the target responded, and the sense key/ASC/ASCQ describe the condition.
- `CDIOREADTOCHEADER=PASS`: the native CD interface returned TOC header metadata. This is stronger evidence of optical-drive communication than a cached CAM device identity, but does not establish DDD pairing or AACS authorization.
- `CAM_STATUS_0x2A_UNMAPPED` without valid target status/sense: no successful target response has been established through that CCB path.
- DDD pairing status is expected to remain unchanged because this payload never attempts pairing.

## Logging

Persistent log path:

`/data/ddd_drive/logs/ddd_reader_v1.2.2-rc1_<timestamp>_<pid>.log`

The log includes protocol selection, each ioctl result and errno, CAM completion status, SCSI status, decoded sense data, direct CDIO results, and DDD status before/after testing.

## Validation boundary

GitHub Actions compilation and ELF inspection establish build integrity only. The payload still requires a new run on the PS5 Slim with firmware 13.40. The physical drive's response cannot be confirmed from compilation or prior logs. No claim of 100% hardware operation is made until the new v1.2.2 log demonstrates actual responses.
