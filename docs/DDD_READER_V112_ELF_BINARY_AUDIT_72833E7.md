# DDD Reader v1.1.2 ELF Binary Audit — commit 72833e7

Date: 2026-12-19

## Artifact provenance

- Repository: `johnnybarroso/ps5-ddd-reader`
- Source commit used by GitHub Actions: `72833e71200396820dd6aebcfb9115a062bcb41b`
- Workflow run: [50481846493](https://github.com/johnnybarroso/ps5-ddd-reader/actions/runs/50481846493)
- Workflow conclusion: success
- Artifact: `DDD_Reader_v1.1.2-R_Stability_Bundle`
- Artifact ID: `17306678430`
- Artifact SHA-256: `6efb0fd4fa4d3b4784c797bca6c18787ba4c9dbfdaf10ce2c6ae4b7892cc56ff`
- Extracted ELF: `DDD_Reader_v1.1.2.elf`
- ELF size: 111,632 bytes
- ELF SHA-256: `a08b79ea97a02680760f1ba5816be9598dce1696b9131268ede1705a0174318c`

## ELF format

Independent `file`, `readelf -h`, and `readelf -S` inspection reported:

- ELF64, little-endian
- Type: `ET_DYN` (position-independent executable)
- Machine: AMD x86-64
- Entry point: `0xf48`
- 4 program headers and 21 section headers
- The file is not stripped.

This establishes file format and architecture, not successful execution on the console.

## Disassembly findings

The following instructions were observed in the extracted ELF using `objdump -d -Mintel`.

### Path Inquiry and Get Device Type

At disassembly offsets around `0x456–0x4c1`:

- Reads Path Inquiry completion status from CCB `+0x54`.
- Reads qword `+0x60` and qword `+0x68` from the returned CCB.
- Tests the low six status bits against `CAM_REQ_CMP (1)`.
- Applies a 32-bit lane rotation to the qword from `+0x60` (`rorx ..., 0x20`) before storing it back at CCB `+0x60`.
- Copies the qword from `+0x68` unchanged.
- Sets `func_code=2` and submits `CAMIOCOMMAND`.

### SCSI INQUIRY tuple restoration

At disassembly offsets around `0x82a–0x8c9`:

- Clears the CCB buffer.
- Reloads the already lane-swapped qword saved from the Path Inquiry / Get Device Type sequence and writes it to CCB `+0x60`.
- Reloads the unchanged qword and writes it to CCB `+0x68`.
- Sets `func_code=0x901` (`XPT_SCSI_IO`).
- Sets timeout to 10,000 ms.
- Sets data pointer at `+0xD8` and transfer length 96 at `+0xE0`.
- Sets CDB length 6 at `+0xF7`.
- Writes SCSI INQUIRY opcode `0x12` at `+0x100` and allocation length `0x60` at `+0x104`.
- Writes flags `0x10440` (`CAM_DIR_IN | CAM_DEV_QFRZDIS | CAM_PASS_ERR_RECOVER`).
- Submits `CAMIOCOMMAND`.

The machine code therefore contains the path tuple restoration introduced in source commit `72833e7`. The tuple's byte-lane handling is visible in the generated instructions and is not inferred solely from source text.

## Scope and limitations

This is a static binary audit plus successful CI compilation. It does not establish:

- that the PS5 kernel accepts this CCB layout at runtime;
- that CAM resolves the intended device path on the target console;
- that the optical drive returns a valid SCSI INQUIRY response;
- that disc reading works;
- that the payload is stable under physical execution.

Given the earlier hard power-off during console testing, this artifact should remain out of console testing until the remaining CCB/ABI review and a deliberate low-risk test plan are completed.

## Result

**PASS:** artifact provenance tied to source commit `72833e7`; ELF format inspected; generated machine code contains the expected tuple restoration and SCSI INQUIRY fields.

**NOT CLAIMED:** runtime success, drive identity confirmation, physical disc reading, or console stability.
