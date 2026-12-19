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
