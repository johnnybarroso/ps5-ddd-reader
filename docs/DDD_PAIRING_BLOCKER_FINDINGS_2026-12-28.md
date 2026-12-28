# DDD Reader — pairing blocker and technical findings

**Research date:** 2026-12-28  
**Target tested:** PS5 Slim, system software 13.40 (kernel code `0x13400002`)  
**Evidence:** DDD Reader v1.2.0-rc.1 console log supplied by the tester; PS5 Payload SDK v0.50 headers; public Sony and PS5 developer documentation.

## Executive conclusion

The v1.2.0-rc.1 log does not demonstrate a simple CAM CCB layout or SCSI opcode defect. CAM discovery succeeds, but the device reports `NOT_PAIRED`, and both tested SCSI command classes complete with CAM status `0x2A`.

The most important blocker is the pairing prerequisite. Sony's setup instructions require an internet connection to pair the detachable disc drive and PS5. The PS5 Developer Wiki further documents that pairing is per-console/per-drive, is managed by the DDD Secure Module, and requires the current system software. The tested console is on 13.40, while public reporting on the research date identifies 26.08-14.42.00 as the latest PS5 system software.

Consequently, the present read-only payload cannot make this drive operational by changing CAM offsets. The official pairing path and the user's decision about updating the console are outside the scope of this diagnostic ELF.

## Evidence from the console log

| Observation | Result | Interpretation |
|---|---|---|
| Firmware | `0x13400002` | Console reports 13.40 |
| DDD nonce query | IOCTL succeeds; 16 bytes returned | DDD status interface is reachable |
| Pairing status | `NOT_PAIRED` before and after | Drive is not paired according to the DDD status query |
| CAMGETPASSTHRU | `CAM_REQ_CMP`, `pass0` returned | CAM can resolve the CD pass peripheral |
| Path Inquiry | `CAM_REQ_CMP` | CAM path/adapter metadata is available |
| Get Device Type | `CAM_REQ_CMP`, Sony CD/DVD identity | CAM returns known device identity |
| TEST UNIT READY | CAM `0x2A` with recovery off and on | No successful SCSI command completion |
| SCSI INQUIRY | CAM `0x2A`; zero response data and zero sense bytes | No valid INQUIRY response |
| Memory guards | Intact | No detected buffer overwrite in the diagnostic |
| Final pairing state | `NOT_PAIRED` | Diagnostics did not modify pairing state |

The distinction between ioctl and CAM completion is essential: `ioctl rc=0` only means the system call itself returned successfully. The CCB status is the operation's completion result.

## CAM ABI audit

The source was compared with the PS5 Payload SDK v0.50 FreeBSD CAM headers:

- `XPT_SCSI_IO` is composed from `0x01 | XPT_FC_DEV_QUEUED`, yielding `0x901`.
- `CAMIOCOMMAND` and `CAMGETPASSTHRU` are the CAM v0x19 pass-through ioctls.
- The diagnostic's CCB frame size is `0x4E0`.
- The CCB SCSI I/O layout used by the diagnostic is consistent with the SDK definitions for the data pointer, transfer length, sense data, CDB length, SCSI status, residual, and CDB storage.
- `CAM_PASS_ERR_RECOVER` is `0x00010000`; the diagnostic correctly compares it enabled and disabled.
- The SDK headers do not give status `0x2A` a symbolic CAM name.

This audit reduces the likelihood of a basic ABI construction error. It does not prove that Sony's modified kernel implements every public FreeBSD CAM path identically, nor does it identify the producer or semantic meaning of CAM status `0x2A`.

Reference headers (SDK source commit):  
[cam_ccb.h](https://github.com/ps5-payload-dev/sdk/blob/ca939c8d983adfce23df9d58d803695452424e3b/include/freebsd/cam/cam_ccb.h)  
[scsi_pass.h](https://github.com/ps5-payload-dev/sdk/blob/ca939c8d983adfce23df9d58d803695452424e3b/include/freebsd/cam/scsi/scsi_pass.h)

## Pairing requirement and firmware constraint

Sony's official setup page for the CFI-2000/7000 model groups explicitly says an internet connection is required to pair the disc drive and console during setup:

https://www.playstation.com/en-us/support/hardware/ps5-disc-drive-set-up/

The PS5 Developer Wiki additionally describes the pairing as per-console/per-drive and says it is handled by the DDD Secure Module and requires internet plus current system software:

https://www.psdevwiki.com/ps5/Detachable_Disc_Drive

Public reporting dated 2026-12-15/16 identifies PS5 system software `26.08-14.42.00` as the latest release found during this research:

https://www.xtremeps3.com/2026/12/16/ps5-system-software-v26-08-14-42-00/

The tested firmware 13.40 is older. Sony's support page provides the official update path, but updating may remove compatibility with the user's current jailbreak. That is a user decision; this project must not silently update firmware or encourage an irreversible update without the trade-off being understood.

## What the existing network preflight proves

The v0.1.0/v0.2.0 network preflight resolves `www.playstation.com` and opens TCP port 443. That proves only that a public PlayStation web host is reachable from the console. It does not identify, reach, or authenticate to the DDD registration service. A green result from that preflight must not be reported as pairing readiness.

## What this project can safely validate next

1. Keep v1.2.0-rc.1 as a read-only diagnostic reference.
2. Do not repeat SCSI test matrices while the DDD continues to report `NOT_PAIRED`; the current evidence shows no additional information from recovery-on/off retries.
3. If the owner chooses the official path, perform the documented Sony pairing procedure on supported current system software and an internet connection, then capture a fresh read-only status/CAM log.
4. After official pairing reports `PAIRED`, independently verify disc insertion, physical disc recognition, mounting, and installation. This is the only way to determine whether SCSI I/O succeeds after the pairing gate is satisfied.
5. If official pairing cannot be performed on the retained firmware, keep that as an explicit blocker. Do not relabel a diagnostic or temporary workaround as permanent pairing.

## Release gate

The project must not call itself 100% functional until it has runtime evidence for:

- successful official pairing on the target console;
- persistent `PAIRED` status after reboot and drive reconnection;
- successful SCSI commands after pairing;
- physical disc recognition and mounting;
- successful installation from a physical disc.

A successful Actions run is build validation, not hardware acceptance.
