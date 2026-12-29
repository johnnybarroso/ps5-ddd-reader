# CAM Path Tuple Dataflow Audit V1

Date: 2026-12-19  
Target: PS5 ShellCore `SceShellCore.elf`, static Ghidra export  
Scope: `FUN_0159bb10`, `FUN_0159b530`, `FUN_0159b240`, CAM v0x19 CCB header

## Executive finding

The new `DDD_CAM_OPEN_V1.txt` export closes the previously open question about how ShellCore prepares the CCB address tuple for `XPT_GDEV_TYPE`.

ShellCore does not use a hard-coded path/target/LUN tuple. Its device-open helper performs Path Inquiry, preserves two qwords from the returned CCB header, and restores them into the next CCB before submitting Get Device Type.

This is a static dataflow finding. It does not establish that the same sequence is safe to execute from a user payload, nor does it establish runtime or physical drive behavior.

## Evidence chain

### 1. Device discovery and open

`FUN_0159b530` opens `/dev/xpt0`, submits `CAMGETPASSTHRU` (`0xC4E01903`) with function code 3, reads the returned peripheral name and unit, formats `/dev/<name><unit>`, and calls `FUN_0159bb10`.

### 2. Path Inquiry in FUN_0159bb10

After opening the pass-through device, `FUN_0159bb10` clears a 0x4E0-byte CCB, sets function code 4, and submits `CAMIOCOMMAND` (`0xC4E01902`).

On successful ioctl return, the decompilation copies:
- qword at CCB offset `+0x60` (stack local `local_4b8`) into the persistent device object at `+0x458`;
- qword at CCB offset `+0x68` (stack local `local_4b0`) into the persistent device object at `+0x450`.

The relevant stores are visible in the decompilation and instructions around `0159bd08`–`0159bd18`.

### 3. Restoration by FUN_0159b240

The CCB allocator/initializer clears a 0x4E0-byte CCB and restores the saved tuple:
- it loads the qword from device object `+0x458`, swaps its two 32-bit lanes using `VSHUFPS ... 0xe1`, and writes the qword to CCB `+0x60`;
- it copies the qword from device object `+0x450` unchanged to CCB `+0x68`.

This establishes the dataflow and the lane swap. It does not, by itself, label each 32-bit subfield as path ID versus target ID in every SDK/platform variant. The SDK CCB header layout remains the authoritative field map.

### 4. Get Device Type

After Path Inquiry, `FUN_0159bb10` clears the next CCB, sets function code 2, and submits `CAMIOCOMMAND`. The saved tuple is therefore present in the request header before `XPT_GDEV_TYPE` is dispatched.

The result is copied from the CCB response area into the persistent device structure. The SDK layout places `ccb_getdev.protocol` at `+0xC8` and inquiry data at `+0xCC`.

## Payload correction

Commit `7018c782e1686961712459b3207dc72e93b11303` updates `src/ddd_reader_v112.c`:

- removes the duplicate `CAMIOCOMMAND` macro definition;
- stops labelling Path Inquiry offsets `+0x114` and `+0x124` as generic PI values;
- captures the returned CCB header qwords at `+0x60` and `+0x68`;
- applies the same 32-bit-lane swap to the `+0x60` qword when preparing Get Device Type;
- copies the `+0x68` qword unchanged;
- retains the completion-status gate before issuing Get Device Type.

The payload now follows the observed ShellCore dataflow rather than submitting Get Device Type with a zeroed address tuple.

## Remaining limitations and gates

1. The report is a static disassembly/decompilation of ShellCore, not a runtime trace.
2. The qword dataflow and lane swap are confirmed; semantic labelling of the individual tuple subfields should still be checked against the exact SDK header definitions and any relevant packing/alignment details.
3. `CAMGETPASSTHRU` still starts from the peripheral name `cd` and unit 0 in the current payload. The ShellCore code accepts a supplied name/unit, so generalized discovery remains a separate improvement.
4. The current diagnostic payload has previously been associated with a hard console shutdown during an earlier test. Do not treat this source correction as clearance to run it on the console.
5. No new CI run has yet been confirmed for this commit. Compilation, runtime behavior, and physical drive operation remain unverified.

## Next technical step

Perform a source-to-SDK byte-level comparison for the Path Inquiry CCB header and the exact `ccb_hdr` field offsets, then review the complete diff and obtain a build through an explicitly triggered/observable workflow. Keep console execution blocked until that review is complete.
