# External DDD Bypass Integration Review

Date: 2026-12-28
Target console: PS5 Slim, system software 13.40
Status: research-only; no bypass code imported; no hardware validation

## Executive conclusion

The external `dn3305/ps4-ps5-disc-patch` project is relevant to DDD research, but it is not a drop-in extension of this repository's reader. The two projects address different layers:

- This repository diagnoses the DDD service, pairing state, CAM path discovery, and read-only SCSI INQUIRY.
- The external project reports runtime changes to kernel/SceShellCore behavior intended to permit mounting and installing game discs with an unpaired DDD.

A successful compile or static offset match does not establish that the combined boot chain works on a specific console.

## Firmware evidence

The external project's README lists offsets for PS5 13.40, but explicitly classifies all rows other than its hardware-tested 13.60 row and Gl0ttis's separately tested 13.20 row as statically derived and untested on hardware. Therefore:

- 13.40 is listed as statically derived.
- 13.40 is not reported as hardware-tested by the external project.
- This repository has no verified 13.40 runtime result for that external patch.
- Do not label 13.40 support as verified or production-ready.

The external project describes a multi-stage environment involving a separate DDD power/prompt bypass and a hypervisor/XOM-related step. Those dependencies are not implemented by this reader and must not be represented as part of its current functionality.

## Functional boundary

The external project's own documentation reports that physical game discs can be mounted and installed in its tested configuration, but installed games do not launch because license verification remains unresolved. This is a hard functional boundary, not a reader/CAM defect.

This repository will not claim end-to-end physical-game functionality based on disc mounting or installation alone. License verification is a separate platform authorization mechanism and is outside this project's diagnostic scope.

## Architecture recommendation

Keep the components separate and communicate through documented status/output contracts:

1. DDD Reader: read-only nonce and pairing-state diagnostics.
2. CAM Diagnostics: CAM path discovery and read-only SCSI INQUIRY diagnostics.
3. Compatibility Report: firmware/build identification and evidence classification.
4. External Integration Notes: dependency inventory, attribution, license notices, and test matrix.

Do not combine diagnostic code with undocumented kernel/SceShellCore patching. Do not add firmware offsets without source provenance, signature checks, static review, and target-hardware validation.

## Licensing and attribution

The external repository declares GPL-3.0. Before copying or adapting source or binaries, preserve the upstream LICENSE and NOTICE, provide prominent attribution to the original authors/contributors, and satisfy GPL-3.0 obligations for any derivative distribution. Prefer a documented dependency or separately maintained upstream fork over copying files without their history.

Upstream:
- https://github.com/dn3305/ps4-ps5-disc-patch
- https://github.com/knutwurst/ps5-ddd-research

## Required validation gates for any future integration

- [ ] Confirm exact console model and firmware build at runtime.
- [ ] Verify every firmware-specific signature and expected original byte sequence against the matching retail firmware image.
- [ ] Review dependency ordering and recovery behavior independently.
- [ ] Build with the intended PS5 Payload SDK and archive reproducible build logs.
- [ ] Inspect the resulting ELF and compare it with the reviewed source.
- [ ] Test on the exact target hardware, recording drive power, CAM discovery, disc mount, full installation, and launch as separate outcomes.
- [ ] Do not mark the project fully functional unless each advertised outcome passes on target hardware.

## Current decision

No external bypass ELF or patch table has been imported into the reader. The existing CAM/DDD diagnostic PR remains separate. The external research is documented as a candidate integration path, with 13.40 explicitly classified as statically derived and unverified on hardware, and game launch/license verification explicitly unresolved.
