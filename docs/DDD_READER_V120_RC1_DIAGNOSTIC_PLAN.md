# DDD Reader v1.2.0-rc.1 — robust diagnostic candidate

## Purpose

This is a read-only diagnostic candidate for PS5 firmware 13.40. Its purpose is to separate DDD status-query behavior, CAM device discovery, Path Inquiry/Get Device Type, SCSI command submission, and CAM recovery-policy effects.

It is not a pairing or activation release. It does not submit DDD registration or deletion IOCTLs, does not issue the drive-specific certificate exchange commands, does not modify persistent drive state, and does not write firmware.

## Diagnostic sequence

1. Record firmware, process, node metadata, ABI sizes, and a persistent log sequence number.
2. Query the DDD nonce, but redact its bytes from the log.
3. Query pairing status before the CAM tests.
4. Resolve the `cd` peripheral through `CAMGETPASSTHRU`, then log both ioctl return and CCB/GDEVLIST completion statuses.
5. Run Path Inquiry and record the actual CAM path tuple, protocol, transport, device name, unit, bus, maximum I/O size, and HBA metadata.
6. Run Get Device Type and log only the standard inquiry identity fields. Extended identity/serial data is deliberately not emitted.
7. Run a paired SCSI matrix:
   - TEST UNIT READY with recovery disabled;
   - TEST UNIT READY with `CAM_PASS_ERR_RECOVER` enabled and retry_count 3;
   - six-byte INQUIRY with recovery disabled;
   - six-byte INQUIRY with `CAM_PASS_ERR_RECOVER` enabled and retry_count 3.
8. For every CAM submission, record the request and completion header fields, ioctl rc/errno, CCB completion status, scalar CCB changes, SCSI status, sense validity/length/hash, residual, CDB, data-buffer hash and guard status.
9. Query DDD pairing status again to verify the diagnostic sequence did not change the reported state.

## Why the matrix is useful

The v1.1.8 console log showed that setting retry_count to 3 did not change CAM status 0x2A. This candidate compares recovery enabled and disabled for both a no-data command and a data-in command. That isolates whether the observed failure tracks the recovery policy, the data-buffer path, or both.

The code distinguishes ioctl success from CAM CCB completion. A non-negative ioctl return is not reported as a successful SCSI command unless the CCB status is CAM_REQ_CMP.

## Interpretation boundary

- TEST UNIT READY success with INQUIRY failure points toward a command-specific or data-in path issue.
- Both TEST UNIT READY and INQUIRY failing identically points toward a broader SCSI I/O submission/transport issue.
- Different results with recovery on/off show that pass(4) recovery policy affects the observed completion.
- A CAM status of 0x2A is labelled unassigned in PS5 Payload SDK v0.50. The log does not invent a symbolic meaning for it.
- A valid Get Device Type result proves the CAM inquiry data returned by that operation; it does not prove that a separate XPT_SCSI_IO request works.

## Log location

`/data/ddd_drive/logs/ddd_reader_v1.2.0-rc1_<timestamp>_<pid>.log`

The nonce bytes and extended device identity are not logged. SCSI INQUIRY identity fields are logged because they are standard device-identification data.

## Pre-release gate

Compile and static ELF checks can pass on GitHub Actions. Runtime acceptance still requires the user's PS5 log. Do not mark this as a functional pairing release until the actual certificate path and the supported DDD registration/validation flow have been independently verified on hardware. This diagnostic candidate does not attempt registration or deletion.
