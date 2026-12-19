> **Status: superseded.** This review is retained as a historical record. Use `DDD_CAM_CCB_ABI_REVIEW_V2.md` for the current CAM/CCB findings and gate decision.

# DDD Reader — CAM path and CCB review (stage 2)

Date: 2026-12-19
Branch: `work/ddd-reader-v1.1.1-cam-inquiry`
Scope: static source/header review only. No payload or IOCTL was executed.

## Evidence used

- Current `src/ddd_reader_v112.c`.
- PS5 Payload SDK v0.50 CAM headers: `cam_ccb.h`, `cam.h`, `scsi_pass.h`.
- ShellCore static Ghidra export `DDD_CAM_PATH_V2.txt`, especially `FUN_0159b530`, `FUN_0159b2c0`, `FUN_00a8e770`, `FUN_00a8de80`, and `FUN_0159b240/FUN_0159b220`.
- Existing `docs/DDD_STATUS_FLOW_FINDINGS.md`.

## Confirmed CAM structures

The SDK declares CAM_VERSION 0x19, CAMIOCOMMAND 0xC4E01902 and CAMGETPASSTHRU 0xC4E01903. Relevant CCB header fields are func_code +0x50, status +0x54, path pointer +0x58, path_id +0x60, target_id +0x64, target_lun +0x68, flags +0x70, timeout +0xB0. The CCB header is followed by operation-specific structures.

For `ccb_getdevlist`, fields are:
- periph_name +0xC8 (16 bytes)
- unit_number +0xD8
- generation +0xDC
- index +0xE0
- status +0xE4

This matches the ShellCore path resolver `FUN_0159b530`: it opens `/dev/xpt0`, prepares function code 3, copies the requested peripheral name into a 16-byte field, supplies the unit number, and submits CAMGETPASSTHRU. A status value of 3 is treated as CAM_GDEVLIST_ERROR. Otherwise ShellCore formats `/dev/<periph_name><unit_number>` and passes that path to `FUN_0159bb10`.

## Current source findings

### 1. CAMGETPASSTHRU request

The current payload writes function code 3, peripheral name `cd`, and unit 0. The offsets match `ccb_getdevlist`. However, this is a hard-coded lookup rather than the general path-parameter flow in ShellCore. The code must validate the returned name and unit, and report the actual lookup result distinctly from later CAM operations.

### 2. Path Inquiry response interpretation

The SDK's `ccb_pathinq` layout places:
- `dev_name[16]` at +0x114
- `unit_number` at +0x124
- `bus_id` at +0x128
- `protocol` at +0x130
- `transport` at +0x138

The current payload reads 64-bit values at +0x114 and +0x124 and labels them generic “PI data”. Those values are not path identifiers: +0x114 begins the device-name string, while +0x124 is the unit number followed by the bus ID. The diagnostic label is therefore misleading. This is a source-level interpretation defect, not a CI compile defect.

### 3. Get Device Type request is incomplete

The CAM header contains the device address tuple in `ccb_hdr`: `path_id` +0x60, `target_id` +0x64 and `target_lun` +0x68. The current payload zeroes the entire CCB and sets only `func_code=2` before submitting XPT_GDEV_TYPE. It does not populate the address tuple.

The corresponding output layout is `ccb_getdev`: protocol at +0xC8 and SCSI inquiry data beginning at +0xCC. The current read of peripheral type at +0xCC is consistent with that output layout, but the request's target tuple is not established. Therefore the Get Device Type result cannot currently be treated as a valid device identity.

### 4. Missing ShellCore caller details

The available Ghidra export covers `FUN_0159b530` and shows that it calls `FUN_0159bb10` after CAMGETPASSTHRU. It does not include the body of `FUN_0159bb10`. The existing export script `Export_DDD_CAM_Path_V2.java` also does not list `0159bb10` as a target.

That function is the next required static-analysis target. Export its decompilation, variable storage, and instruction listing, plus any direct helper that constructs the Path Inquiry and Get Device Type CCBs. The goal is to establish exactly how ShellCore populates path_id, target_id, target_lun, and any related path state before sending XPT_GDEV_TYPE.

## Gate decision

**CAM/CCB stage remains blocked for console execution.**

- CCB header and operation-specific offsets are now mapped against SDK v0.50.
- CAMGETPASSTHRU field offsets align with the ShellCore path resolver.
- The current Path Inquiry diagnostic mislabels fields.
- The current Get Device Type request omits the target address tuple.
- ShellCore's `FUN_0159bb10` setup path is not yet exported.
- No runtime or physical drive behavior has been validated.

## Next action

Obtain a Ghidra export for `FUN_0159bb10` and its direct CAM CCB setup helpers. Until that export is reviewed, do not send the CAM v1.1.2 ELF to the console. Do not infer or guess target IDs or LUN values.
