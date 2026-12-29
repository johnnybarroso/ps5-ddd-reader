# DDD Reader v1.1.2 — CAM/CCB ABI Review V2

Date: 2026-12-19
Branch: `work/ddd-reader-v1.1.1-cam-inquiry`
Reviewed source: `src/ddd_reader_v112.c`
Reviewed source blob: `7f99ce78f09257fb82328b675dc4b2889913c6a2`
Base implementation commit: `72833e71200396820dd6aebcfb9115a062bcb41b`

## Scope

Static source review of the CAM request sequence and CCB field use, cross-checked against the repository's prior SDK v0.50 structure review and ShellCore Path Inquiry/Get Device Type dataflow audit. No payload was executed and no console test was performed.

## Confirmed layout used by the source

The source uses CAM v0x19 and the following offsets, consistent with the prior SDK v0.50 header review in `DDD_CAM_PATH_CCB_REVIEW_V1.md`:

| CCB field | Offset | Current use |
|---|---:|---|
| func_code | +0x50 | Path Inquiry 4; Get Device Type 2; SCSI I/O 0x901 |
| status | +0x54 | completion status read |
| path pointer | +0x58 | zero after CCB memset |
| path_id / target_id | +0x60 / +0x64 | restored as qword with ShellCore lane transformation |
| target_lun | +0x68 | restored unchanged |
| flags | +0x70 | SCSI flags |
| timeout | +0xB0 | 10,000 ms |
| Get Device Type response | +0xC8 onward | protocol and inquiry response area |
| SCSI data_ptr | +0xD8 | 96-byte aligned buffer |
| SCSI dxfer_len | +0xE0 | 96 |
| SCSI cdb_len | +0xF7 | 6 |
| embedded CDB | +0x100 | INQUIRY opcode 0x12; allocation length 0x60 |

The Path Inquiry/Get Device Type tuple handling now follows the observed ShellCore dataflow: save qwords +0x60/+0x68 after Path Inquiry, lane-swap the +0x60 qword when restoring it, and restore +0x68 unchanged.

## Findings

### F1 — Get Device Type completion status is not used as a gate

**Severity: medium; correctness/diagnostic control-flow issue.**

The code stores:
`device_type_status=*(uint32_t*)(frame+0x54)`

It then prints that status and proceeds to SCSI INQUIRY regardless of whether the low six status bits equal `CAM_REQ_CMP (1)`.

The diagnostic text says “Get Device Type ioctl accepted”. This wording only reflects that the system call did not return a negative value; it does not establish that the CAM CCB completed successfully.

Consequences:
- a successful ioctl return with a failed CAM CCB is not distinguished from a successful Get Device Type operation;
- response bytes at +0xC4 may be stale, undefined, or otherwise not valid as a completed Get Device Type response;
- the later SCSI INQUIRY may still be independently meaningful because it uses the saved Path Inquiry tuple, but the log currently blurs the preceding Get Device Type result.

Recommended correction:
- report ioctl return and CAM CCB status as separate outcomes;
- only parse/report the Get Device Type response area when `(device_type_status & 0x3fU) == 1U`;
- decide explicitly whether SCSI INQUIRY should be skipped on Get Device Type CAM failure or attempted as an independent diagnostic. If attempted, label it as such and preserve the failure in the final detail string.

### F2 — CAMGETPASSTHRU status validation is minimal but bounded

The source rejects status 3 and an empty peripheral name. It copies the 16-byte name into a 17-byte zero-initialized local buffer, then formats the path with a 16-character precision limit. This prevents an unterminated 16-byte name from reading beyond the local buffer during path formatting.

The source still hard-codes requested peripheral name `cd` and unit 0. This is a known scope limitation, not an ABI offset error.

### F3 — CCB buffer allocation and field alignment

The 0x4E0-byte CCB is allocated using `posix_memalign(..., 32, ...)`. All current 32-bit and 64-bit field offsets used by the source are multiples of their natural alignment. The embedded CDB length is a byte field at +0xF7. The data buffer is separately allocated with 32-byte alignment.

No obvious unaligned access is introduced by the current offset map. The source uses typed pointer casts into allocated byte storage; a future cleanup could use `memcpy` for explicit byte-level access, but this review does not establish a current alignment fault.

### F4 — System-call success and CAM completion are distinct

Path Inquiry checks both the ioctl return and CAM completion status before continuing to Get Device Type. SCSI INQUIRY checks both the ioctl return and CAM completion status before returning success. Get Device Type is the exception described in F1.

### F5 — Resource cleanup paths

The current error exits in `cam_discovery` close the opened pass/xpt descriptors and free allocated buffers for the reviewed branches. The return values from `close()` and `free()` are not diagnostically reported. No obvious missing cleanup branch was identified in this source pass.

## Gate decision

**ABI review: partial pass; console execution remains blocked.**

Confirmed:
- CCB offsets used by the source align with the previously reviewed SDK v0.50 map.
- The CCB allocation and data buffer alignment are consistent with the fields used.
- Path Inquiry tuple restoration matches the static ShellCore dataflow.
- Path Inquiry and SCSI INQUIRY both inspect CAM completion status.

Open:
- Get Device Type CAM completion is not used to qualify its response or the subsequent diagnostic narrative.
- Hard-coded `cd` / unit 0 limits device discovery.
- This review does not prove runtime acceptance of the CCB by the PS5 kernel or physical drive behavior.

## Implemented source correction

Commit `89435db1412fa300a76481c751baf39c97fa9b88` updates `src/ddd_reader_v112.c`:

- after a non-negative Get Device Type ioctl return, it now checks `(device_type_status & 0x3fU) == CAM_REQ_CMP`;
- if CAM completion failed, it reports ioctl success separately from the CAM status, skips parsing the Get Device Type response, skips SCSI INQUIRY, and releases the open descriptors and CCB buffer;
- on CAM completion success, the diagnostic wording now says `Get Device Type CAM_REQ_CMP`, not merely “ioctl accepted”.

This is a conservative gate: SCSI INQUIRY is not attempted unless Get Device Type completed successfully. The change does not establish runtime behavior.

## Validation status after correction

- Source was re-fetched from commit `89435db` and the new status gate was confirmed in the committed file.
- GitHub Actions run #177 for source commit `89435db1412fa300a76481c751baf39c97fa9b88`: completed successfully. Build job and all steps passed.
- GitHub Actions run #178 for latest branch HEAD `1492dc42749f662f9306927b65e0ed4e736f5343` (documentation-only commit after the source correction): completed successfully. Build job and all steps passed.
- Artifact from run #178: `DDD_Reader_v1.1.2-R_Stability_Bundle`, ID `17307861199`, SHA-256 `c0166ea337c98bf4b0cadda5f2287432820d44f383d78e226bb98169c346aef6`.
- Extracted `DDD_Reader_v1.1.2.elf`: 111,632 bytes, SHA-256 `e3caf771d446ce7754c2047d6158d75de9823d3918d9ad2666785a8ae5fcbf74`.
- ELF inspection: ELF64, little-endian, ET_DYN/PIE, x86-64, not stripped.

### Static disassembly verification of the new gate

The extracted ELF was disassembled with `objdump -d -Mintel`. The Get Device Type sequence:

- reads CCB status from `+0x54`;
- masks the low six status bits and compares them with `1` (`CAM_REQ_CMP`);
- branches to the failure path when the comparison is not equal;
- only on success continues to parse the Get Device Type response.

The failure-path diagnostic string is present in the binary:
`Get Device Type ioctl returned rc=0 but CAM CCB status=... (not CAM_REQ_CMP); SCSI INQUIRY skipped`.

The successful path's diagnostic string now says `Get Device Type CAM_REQ_CMP`.

This confirms the source correction was compiled into the downloaded ELF. It does not prove that the kernel accepts the CCB or that the drive responds correctly.

**Validation result:** compile and static binary gate verification PASS. Runtime and physical-drive behavior remain unverified. Do not treat this as console-test clearance.


## CAMGETPASSTHRU validation correction — commit 300217b

A second review of the path-resolution request identified that the payload checked the operation-specific GDEVLIST status at `+0xE4` but did not independently check the common CCB header status at `+0x54`.

The source now captures both fields after a non-negative `CAMGETPASSTHRU` ioctl return:

- CCB header status at `+0x54` must satisfy `(status & 0x3fU) == CAM_REQ_CMP`;
- GDEVLIST operation status at `+0xE4` must not equal the ShellCore-observed `CAM_GDEVLIST_ERROR` value 3;
- the returned peripheral name must not be empty.

If any condition fails, the payload reports the ioctl result, both CAM statuses, returned name and unit, then exits before constructing/opening the pass device path.

The path remains derived from the returned peripheral name and unit (`/dev/<name><unit>`). The initial lookup request is still intentionally `cd`, unit 0; this change validates that lookup rather than attempting speculative enumeration of all CAM peripherals.

### External CAM semantics cross-check

The FreeBSD CAM `camcontrol` implementation checks the common CCB header status after `CAMGETPASSTHRU` and requires `CAM_REQ_CMP`; the `xpt(4)` interface documents that `CAMGETPASSTHRU` accepts an `XPT_GDEVLIST` CCB and returns its corresponding pass-through device. These are corroborating CAM semantics, not proof of undocumented PS5-specific behavior.

### Validation status

- Source correction committed as `300217bad652bd120c46ecceb11b34e8e111b008`.
- Source re-fetch/build validation and ELF disassembly are pending for this commit.
- No console test is authorized by this review.


## Commit 300217b — downloaded ELF static audit

Audit date: 2026-12-19
Source commit: `300217bad652bd120c46ecceb11b34e8e111b008`
Source file: `src/ddd_reader_v112.c`
Source blob: `2f83910acdd6c897cd7b3d08a79a14e82acea7de`
GitHub Actions run: #180 (run ID `50482824611`), conclusion `success`
Build job: `155768408241`, all steps completed successfully.
Artifact: `DDD_Reader_v1.1.2-R_Stability_Bundle`, ID `17307821637`
Artifact SHA-256: `fdd59abd86fe0d44f69065027c7cb621c26f5ed6f3c85263d84f9a43f319dad7`
Extracted ELF: `DDD_Reader_v1.1.2.elf`, 111,632 bytes.
ELF SHA-256: `0a5117cbca63d87bdd8f7c0031fd499e68cc4ec9857a2a98267804cc0f252f4a`

### Binary-level findings

The downloaded artifact ZIP digest matches the digest reported by GitHub. The extracted reader is ELF64, little-endian, x86-64, ET_DYN/PIE, and not stripped.

The disassembly (`objdump -d -Mintel`) confirms the following machine-code paths:

1. After a non-negative CAMGETPASSTHRU ioctl, the code reads CCB status from `+0x54`, GDEVLIST status from `+0xE4`, peripheral name from `+0xC8`, and unit from `+0xD8`.
2. It masks CCB status with `0x3f`, compares against `1`, rejects GDEVLIST status `3`, and rejects an empty name. Each failed condition branches to the rejection path before path formatting and `open()`.
3. After Path Inquiry, it reads status `+0x54`, masks with `0x3f`, and branches away from Get Device Type if the result is not `1`.
4. On Path Inquiry success, it saves qwords `+0x60` and `+0x68`. Before Get Device Type, it clears the CCB, rotates the saved `+0x60` qword by 32 bits (the expected lane swap), restores `+0x68` unchanged, and sets func_code `2`.
5. Get Device Type status `+0x54` is checked with the same low-six-bit mask and comparison against `1`. The failure branch skips parsing the response and skips SCSI INQUIRY.
6. Before SCSI INQUIRY, the code restores the saved path tuple again, sets func_code `0x901`, timeout `10000`, data pointer `+0xD8`, transfer length `96` at `+0xE0`, CDB length `6` at `+0xF7`, embedded opcode `0x12` at `+0x100`, allocation length `0x60` at `+0x104`, and flags `0x10440` at `+0x70`.
7. After SCSI ioctl, it separately checks ioctl failure and CAM CCB completion status before reporting success.

### Audit decision

**Static source-to-ELF audit: PASS for the reviewed control-flow and field writes.** The two CAMGETPASSTHRU status checks, early rejection branches, Path Inquiry/Get Device Type status gates, tuple restoration, and SCSI INQUIRY field offsets are present in the compiled ELF.

**Console/runtime gate: STILL BLOCKED.** This audit does not establish that the PS5 kernel accepts the CCB, that `/dev/cd0` exists or is the intended drive, that SCSI INQUIRY returns valid data, or that physical disc reading works. The lookup remains hard-coded to peripheral `cd`, unit `0`; it is not a general CAM-device enumerator. Do not treat this static audit as proof of reader operation or as physical-test clearance.

The earlier F1 finding and the earlier “pending” validation sentence above are historical snapshots from before commits `89435db` and `300217b`; the later implementation and validation sections supersede those historical states.


## Commit 3778953 — Path Inquiry failure exit semantics

Review date: 2026-12-19  
Source commit: `377895333272ff747bc1edb488cab13c15d9e983`  
Source blob: `1e91b8330fd6a8a433999402534195d1ca5367be`

A source review found that the Path Inquiry CAM-status failure branch emitted a diagnostic saying Get Device Type was skipped, but returned `0`. Since `main()` maps a zero return from `cam_discovery()` to process exit success, this could report a successful process exit even though the CAM diagnostic sequence had stopped before Get Device Type and SCSI INQUIRY.

Correction: that branch now returns `-10`. This preserves the diagnostic detail while making the process exit nonzero through the existing `return (rc == 0) ? 0 : 1` mapping.

Validation state at documentation time:
- Source change committed to the working branch.
- GitHub Actions for this commit and downloaded-artifact verification: pending.
- No console execution is authorized by this source correction.
- This change does not resolve the fixed `cd` / unit `0` lookup limitation and does not prove runtime CAM acceptance or physical disc reading.


## Full ccb_scsiio layout audit — commit b7acb0e

Audit date: 2026-12-19
Source commit: `b7acb0eb7c7c805b82cbbdbb0e3c6392144744a8`
SDK reference: PS5 Payload SDK v0.50, `include/freebsd/cam/cam_ccb.h`

### Corrected structure offsets

The earlier diagnostic implementation incorrectly treated the embedded CDB as residing at `+0x100` and read the SCSI completion tail at `+0xF6..+0xFC`. The SDK's `struct ccb_scsiio` shows that these offsets were wrong: `+0xE4` begins the 252-byte `sense_data` field, while `sense_len`, `cdb_len`, `scsi_status`, `sense_resid`, `resid`, and `cdb_io` follow that full sense-data area.

The source now uses:
- `sense_data`: `+0xE4` (252 bytes; preview reads first 18 bytes)
- `sense_len`: `+0x1E0` (set to 18 to request SSD_MIN_SIZE autosense)
- `cdb_len`: `+0x1E1` (6)
- `scsi_status`: `+0x1E4`
- `sense_resid`: `+0x1E5`
- `resid`: `+0x1E8`
- embedded `cdb_io.cdb_bytes`: `+0x1F0` (INQUIRY opcode `0x12`, allocation length `0x60` at `+0x1F4`)

The old offsets are no longer referenced by the SCSI diagnostic code. The CCB is zeroed before setup, the 96-byte data buffer is 32-byte aligned, the saved CAM path tuple is restored, and `CAM_CDB_POINTER` remains clear so the embedded CDB is selected.

### Header and request review

- Header fields used by the request remain at the previously mapped offsets: func_code `+0x50`, status `+0x54`, path tuple `+0x60/+0x68`, flags `+0x70`, timeout `+0xB0`, data pointer `+0xD8`, transfer length `+0xE0`.
- INQUIRY is configured as a 96-byte device-to-host transfer with a 6-byte embedded CDB and 10-second timeout.
- Autosense request length is 18 bytes; the backing sense_data field is the full 252-byte SDK structure.
- The source does not set the pointer-CDB flag.

### Validation status

- GitHub Actions run #188 (run ID `50486644860`) for commit `b7acb0eb7c7c805b82cbbdbb0e3c6392144744a8`: completed successfully; build and artifact upload passed.
- Downloaded artifact ZIP digest reported by GitHub: `9e5011ad42cf389e499d70d44ed40c99b0f34834b37f7cf37e3b7e1cef466c7d`.
- Extracted reader ELF SHA-256: `2b43fe18d062056fc17f200a11f9047389d54db08af2bab06d3e062e97f1bc7c`.
- Static inspection confirmed the corrected offsets and embedded CDB location in the source-built ELF.

### Gate decision

**SDK-layout/source-to-build review: PASS for the corrected ccb_scsiio field offsets.**

**Runtime/console test gate: NOT CLEARED.** This review does not establish that the PS5 kernel accepts this CCB, that the CAM path tuple is accepted at runtime, that autosense is populated, or that the drive responds to INQUIRY. Because prior console tests included an abrupt shutdown, do not execute another build until a separate safety review of the complete CCB initialization and ShellCore comparison is recorded. No physical disc-read capability is claimed.


## Follow-up: complete request-header and flags comparison — 2026-12-19

Compared the current source request construction against SDK v0.50 `cam_ccb.h` and `cam.h`, plus the previously recorded ShellCore tuple dataflow.

### Header layout and initialization

- The CCB is cleared before each CAM request.
- Path Inquiry uses func_code `4`; Get Device Type uses func_code `2`; SCSI I/O uses `0x901`.
- The Path Inquiry result qwords at `+0x60` and `+0x68` are saved only for the successful path and restored before Get Device Type and SCSI I/O.
- The SDK `ccb_hdr` places the path pointer at `+0x58`, path ID at `+0x60`, target ID at `+0x64`, target LUN at `+0x68`, and flags at `+0x70`. The code restores the two qwords at `+0x60` and `+0x68` following the ShellCore lane-swap dataflow; it does not attempt to restore the transient path pointer at `+0x58`.
- Timeout is set to 10,000 ms; data pointer and transfer length are set at `+0xD8` and `+0xE0`.

### Flags comparison

SDK v0.50 definitions confirm:
- `CAM_DIR_IN = 0x00000040`
- `CAM_DEV_QFRZDIS = 0x00000400`
- `CAM_PASS_ERR_RECOVER = 0x00010000`
- `CAM_CDB_POINTER = 0x00000001`

The request's flags expression therefore evaluates to `0x00010440`, matching the observed pre-submit value. `CAM_CDB_POINTER` is clear, so the embedded CDB at `+0x1F0` is selected. The previously observed post-submit `0x02010440` contains an additional `0x02000000` bit; the source records it but does not interpret it as a failure without a platform-specific definition.

### Review conclusion

No further source-level mismatch was identified in the reviewed CCB header fields, request flags, path tuple restoration sequence, transfer buffer alignment, or corrected `ccb_scsiio` offsets against the SDK reference and static ShellCore dataflow.

**Static ABI review: PASS within the reviewed SDK v0.50 layout.**

**Runtime safety and console execution: NOT CLEARED.** Static comparison cannot establish kernel acceptance, actual CAM status semantics on the target firmware, or that the previous hard shutdown is resolved. No new PS5 execution is authorized by this review. The current source remains a read-only diagnostic; no physical disc-read claim is made.


## CAM status 0x2A and returned flag 0x02000000 — SDK v0.50 lookup

Review date: 2026-12-19.

The SDK v0.50 `cam.h` defines `CAM_STATUS_MASK = 0x3F` and explicitly leaves status values `0x20..0x32` unassigned. Therefore the previously observed masked CAM status `0x2A` is **not assigned a symbolic meaning by this SDK version**. It must not be relabelled as a timeout, invalid CCB, transport failure, or any other specific cause based on this header. The raw status is retained for target-firmware investigation.

The SDK v0.50 `cam_ccb.h` identifies flag `0x02000000` as `CAM_DIS_AUTODISC` (“Disable auto disconnect”). The previously observed post-ioctl flags value `0x02010440` therefore contains the request flags `0x00010440` plus this named bit. This is a CCB flag, not part of the CAM status field. Its presence alone is not evidence of an error and does not explain status `0x2A`.

### Diagnostic source update

Commit `e2c5487b7971b4a01fd15011c68d7c812e3c9378` updates the INQUIRY diagnostic output:
- explicitly labels masked CAM status `0x2A` as unassigned in SDK v0.50;
- separately reports whether `CAM_DIS_AUTODISC` is set in the returned flags.

This is a reporting clarification only; it does not change the CCB request, retry behavior, or hardware interaction.

### Gate

The SDK lookup resolves the symbolic interpretation of the returned flag and establishes that `0x2A` is unassigned in the SDK's CAM status table. It does **not** establish what the PS5 firmware or its CAM/SIM implementation does with that status. Runtime gate remains blocked; no console test is authorized by this change.


## CAM_PASS_ERR_RECOVER / retry_count consistency review

Review date: 2026-12-19.

The SDK v0.50 `struct ccb_hdr` places `retry_count` at the beginning of the CCB header (before `func_code`). The current INQUIRY request clears the entire CCB before populating its fields, so `retry_count` remains zero.

The FreeBSD `pass(4)` documentation states that when `CAM_PASS_ERR_RECOVER` is set, `retry_count` must be set to the number of retries. The previous request enabled `CAM_PASS_ERR_RECOVER` but did not explicitly configure a retry budget. Although zero-initialization makes the field deterministic, retaining the flag without an explicit recovery policy is unnecessary for this one-shot, read-only INQUIRY diagnostic and makes the request semantics less clear.

### Source correction — commit 1d805e1

- Removed `CAM_PASS_ERR_RECOVER` from the INQUIRY request flags.
- Request flags are now `CAM_DIR_IN | CAM_DEV_QFRZDIS = 0x00000440`.
- No retry policy is requested; the CCB remains zero-initialized.
- The diagnostic output separately labels the returned `CAM_DIS_AUTODISC` bit if present.
- This does not change the CDB, data direction, transfer length, timeout, path tuple, or autosense layout.

This is a conservative request simplification, not a claim that it resolves CAM status `0x2A` or the previous console shutdown. It requires a fresh build and static artifact review before any further decision. Console execution remains blocked.


## Run #196 — revisão do artefato e CAM_DIS_AUTODISC — 2026-12-19

Source commit: `ec1adcb51a31443bf9b929d27149646d7c9a0bb7`
Source file: `src/ddd_reader_v112.c`
GitHub Actions run #196: `50487588076`, conclusion `success`
Build job: `155782921024`, all build and artifact-upload steps passed.
Artifact: `DDD_Reader_v1.1.2-R_Stability_Bundle`, ID `17309123351`
Artifact SHA-256: `517bd72c6a6d1f33a7ad34c95e23adc98e676145a75b5a27d988f3998e54a1de`
Extracted reader ELF: 111,632 bytes.
ELF SHA-256: `d43538e2de52f1e9d1e9af8b5316094babd6f5c39bc00f69669b8e1a8ab39397`

### SDK flag verification

The PS5 Payload SDK v0.50 `include/freebsd/cam/cam_ccb.h` defines:
- `CAM_DIR_IN = 0x00000040`
- `CAM_DEV_QFRZDIS = 0x00000400`
- `CAM_PASS_ERR_RECOVER = 0x00010000`
- `CAM_DIS_AUTODISC = 0x02000000`

The source's request expression is `CAM_DIR_IN | CAM_DEV_QFRZDIS`, which is `0x00000440`. It does not set `CAM_PASS_ERR_RECOVER` or `CAM_DIS_AUTODISC`. The diagnostic checks the returned flags word for `0x02000000) and labels that returned bit as `CAM_DIS_AUTODISC`; it does not request the bit. The SDK describes it as “Disable auto disconnect”. Its presence in a returned flags word is separate from the CAM status field and is not itself a failure code.

### Source-to-ELF checks

The downloaded artifact ZIP was extracted and the exact ELF was hashed. ELF inspection confirms:
- `sense_len=18` and `cdb_len=6` are written together at `+0x1E0) (little-endian bytes `12 06`);
- embedded INQUIRY opcode `0x12` is written at `+0x1F0);
- flags `0x440` are written at `+0x70);
- completion fields are read at `+0x1E0), `+0x1E4), `+0x1E5), and `+0x1E8);
- the binary contains the INQUIRY and CAM status diagnostic strings.

The source also contained three diagnostic format strings with a double-escaped newline, causing literal backslash-n text instead of line breaks. Commit `a91bbd691a9b2b012e653d62666220cbd979d377` corrects those three format strings only. This is output formatting; it does not alter CCB construction or hardware interaction. A fresh build and artifact audit are required for that follow-up commit.

### Gate decision

**Run #196 build and source-to-artifact checks: PASS for the listed fields and flag interpretation.**

**Current branch HEAD after the formatting-only follow-up: build pending.** The inspected ELF belongs to `ec1adcb`, not to `a91bbd6`. Do not substitute the previous ELF for the next commit's artifact.

**Runtime/console gate: NOT CLEARED.** No PS5 execution or physical disc-read result is established by this static review. The prior abrupt console shutdown remains unresolved.


## Follow-up commit a91bbd6 — formatting fix build and artifact audit

Source commit: `a91bbd691a9b2b012e653d62666220cbd979d377`
Source blob: `827ca49b75126d3546af6e8c9da141fbe01c8207`
GitHub Actions run #197: `50487777523`, conclusion `success`
Build job: `155783519395`, all steps including ELF build and artifact upload passed.
Artifact ID: `17310280136`
Artifact ZIP SHA-256: `007ba271fb2a4aed89720dc75a71534322d742ca260a8b25fbd4f025adf38504`
Extracted `DDD_Reader_v1.1.2.elf`: 111,632 bytes.
ELF SHA-256: `e13704e64b983ff5501bfca05a9894ad95673b25575105eb74ca53ed8156f835`

### Binary verification

- ELF is 64-bit, little-endian, x86-64, ET_DYN/PIE, dynamically linked, and not stripped.
- The three diagnostic format strings now contain proper newline escapes in C source, compiled to newline characters at runtime; no literal backslash-n sequences remain in those three messages.
- Disassembly confirms the CCB writes:
  - `sense_len=18` and `cdb_len=6` at `+0x1E0`;
  - INQUIRY opcode `0x12` at `+0x1F0`;
  - request flags `0x440` at `+0x70`.
- Disassembly confirms reads of `sense_len +0x1E0`, `scsi_status +0x1E4`, and `resid +0x1E8`; the diagnostic format strings for CAM status, SCSI status, and returned `CAM_DIS_AUTODISC) are present.

### Gate

**Run #197 build and static artifact verification: PASS** for the formatting fix and the listed CCB field writes/reads.

This audit does not prove runtime CAM acceptance, a successful SCSI INQUIRY response, or physical disc reading. The previous abrupt console shutdown remains unresolved; console execution gate stays blocked.


## First reported PS5 runtime observation — ELF from Run #197

Date reported: 2026-12-19  
Binary: `DDD_Reader_v1.1.2.elf` built from source commit `a91bbd691a9b2b012e653d62666220cbd979d377`  
Evidence: user-provided photograph of the PS5 notification.

### Values visible in the notification

- DDD pairing status: `2 (NOT_PAIRED)`.
- CAM pass device: `/dev/pass0`.
- ioctl return: `0`; errno: `0`.
- CCB status at `+0x54`: `0x0000002A`; masked status: `0x2A`.
- Request flags: `0x00000440`; returned flags: `0x02000440`.
- Embedded CDB at `+0x1F0`, length 6: `12 00 00 00 60 00`.
- Data buffer length: 96 bytes; displayed preview is all zero.
- SCSI status byte: `0x00`.
- sense length: 18; sense residual: 0; transfer residual: 0.
- Displayed 18-byte sense preview is all zero.

### Interpretation boundaries

1. The system call returned non-negative (`ioctl=0`), but the CAM CCB status is `0x2A), not `CAM_REQ_CMP (0x01)`. The CAM operation therefore cannot be recorded as a successful completion.
2. SDK v0.50 leaves CAM status values `0x20..0x32` unassigned. `0x2A` must remain an unresolved target-firmware status; this observation alone does not identify its cause.
3. The returned flags contain `0x02000000`, which SDK v0.50 names `CAM_DIS_AUTODISC`. This is distinct from the CAM status and is not, by itself, proof of failure cause.
4. The embedded INQUIRY CDB is visibly configured as expected. This supports that the diagnostic constructed the six-byte INQUIRY command in the CCB; it does not prove that the target executed or completed it.
5. The all-zero data preview, together with a non-success CAM status, does not establish a valid INQUIRY response. The zero SCSI status, zero residual, and zero sense bytes must not be interpreted as a successful device response when CAM completion failed.
6. Pairing status `NOT_PAIRED` is a separate DDD status observation; it does not explain the CAM status and does not demonstrate a reader fault.

### Runtime gate

**Observed runtime result: CAM CCB completion remains unsuccessful/unresolved; SCSI INQUIRY response not demonstrated. Physical disc reading is not demonstrated.**

Do not repeat the payload execution merely to collect another sample. Preserve this notification and any available full stdout/log output. Further work should remain offline: inspect the exact CCB construction and compare it against SDK/ShellCore evidence before considering another target execution. This observation does not authorize another console test.


## Ghidra ShellCore comparison — user export DDD_CAM_Context.txt

Source analyzed: user-provided Ghidra export of `SceShellCore.elf` (x86:LE:64, image base 0).
Relevant functions and observations:

### `FUN_0159b240` — CCB allocation/path restoration
- Allocates `0x4E0) bytes.
- Clears the first `0xC8) bytes (six 32-byte stores plus an 8-byte store at +0xC0).
- Restores path tuple qword at CCB +0x60 with lane swap and qword at +0x68 without swap.
- This is consistent with the path tuple restoration strategy already implemented in the project.

### `FUN_00a8e770` — generic SCSI helper
- Sets `func_code=0x901` at +0x50.
- Sets `timeout=10000) at +0xB0.
- Sets `data_ptr` at +0xD8 and transfer length at +0xE0.
- Sets flags to `param_5 | 0x10400` at +0x70.
- Writes CDB address at +0x1F0 and CDB length at +0x1F8.
- Clears a number of CCB regions beginning at +0xC8 through +0x200 before filling the request.
- Submits through `FUN_0159b220`.
- Tests CAM completion with `(status & 0x3f) == 1`.
- On non-success, only invokes sense parser `FUN_0159ea80` for a specific masked status `0x8c), SCSI status `0x02`, and when the relevant status flag bits are clear.

### `FUN_00a8de80` — actual helper callers
- Opens `/dev/cd0`.
- Allocates a 0x4000-byte buffer.
- First command CDB begins `A3 E0 14 2A 00 ...`, transfer length 0x14, flags argument 0x80.
- Second command CDB begins `A4 E0 2A E4 00 ...`, transfer length 0xE4, flags argument 0x40.
- These are certificate/nonce-related commands, not SCSI INQUIRY. Their pointer-CDB and direction/flag choices must not be copied blindly to INQUIRY.

### `FUN_00a8e460`
- Opens `/dev/ddd`, issues ioctl `0xC0284401` for nonce, calls `FUN_00a8de80`, and conditionally issues `0xC0284406`.
- This confirms the inspected helper is part of the DDD certificate path, not a general demonstration of how ShellCore issues INQUIRY.

### Comparison with DDD Reader runtime observation
The user's PS5 notification showed CAM status `0x2A), request flags `0x440), returned flags `0x02000440), embedded INQUIRY CDB `12 00 00 00 60 00`, and zeroed data/sense previews. The CCB status therefore fails the same low-six-bit success test used by ShellCore. The zero SCSI status and zero residual cannot be treated as a successful INQUIRY response.

### Important limits
- ShellCore's helper sets `0x10400 | param_5`; this includes `CAM_PASS_ERR_RECOVER` and `CAM_DEV_QFRZDIS` plus caller-supplied flags. The actual helper callers pass 0x80 and 0x40. This is a different command path and does not establish that the DDD Reader's one-shot INQUIRY should enable error recovery.
- The helper uses a CDB pointer, but its callers are A3/A4 certificate commands. This is not evidence that INQUIRY must use pointer mode.
- No specific cause for CAM status `0x2A` is identified by this export.

### Next offline Ghidra targets
Inspect `FUN_0159b220` (CAMIOCOMMAND ioctl wrapper), `tIhsqj0qsFE_k_g` / address `0x0159b2b0` (CCB release/cleanup), and `FUN_0159ea80` (sense parser), including their callers and any status/flag handling. Also inspect the full function `FUN_0159b220` and the allocation/zeroing path to verify the exact CCB frame passed to ioctl.

**Runtime gate remains NOT CLEARED.** No additional console execution is authorized by this static comparison.
