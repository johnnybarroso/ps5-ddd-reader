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
