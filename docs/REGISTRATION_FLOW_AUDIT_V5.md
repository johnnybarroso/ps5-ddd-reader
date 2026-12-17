# DDD registration-flow audit V5

## Objective

Export the local ShellCore call graph around the DDD registration and response-validation path so that the project can distinguish:
- locally generated drive/request data;
- service-provided response data;
- local result checks and state transitions;
- calls that affect pairing state versus calls used only for diagnostics.

This is a read-only Ghidra static-analysis task. It is not a payload and does not perform pairing.

## Targets

| Function | Audit purpose |
|---|---|
| `FUN_00a8dd30` | Nonce acquisition and certificate/request orchestration |
| `FUN_00a8e130` | Registration-request construction wrapper |
| `FUN_00a8e1c0` | Registration-response validation wrapper |
| `FUN_00a8e2a0` | Delete/unpair wrapper, included only for static comparison |
| `FUN_003c8bd0` | Authenticated service-request flow |
| `FUN_003c6e90` | Higher-level pairing state machine |
| `FUN_003bea10` | Pairing synchronization/orchestration |
| `FUN_003bad80` | Status getter for comparison |
| `FUN_00a8e460` | Status ioctl wrapper for comparison |

The script exports decompilation, Ghidra variable-storage metadata, incoming references, outgoing call references, and instruction listings.

## Run in Ghidra 12.x

1. Download `tools/Export_DDD_REGISTRATION_AUDIT_V5.java` from this repository.
2. Copy it into the Ghidra user script directory configured in Script Manager.
3. Refresh Script Manager.
4. Open the existing analyzed `SceShellCore.elf` project.
5. Run `Export_DDD_REGISTRATION_AUDIT_V5.java`.
6. Retrieve `DDD_REGISTRATION_AUDIT_V5.txt` from the Desktop (or the user's home directory if Desktop does not exist).
7. Upload the complete TXT report to the project conversation.

## Scope and safeguards

- The script does not call any target functions.
- The script does not issue IOCTLs.
- The script does not send network requests.
- The script does not modify program bytes or target-console state.
- The delete/unpair function is exported only as static context; no operation is invoked.

## What the report can establish

The export can help document the local control flow and the boundary between local processing and service interaction. Static decompilation alone cannot prove that an offline registration route exists, cannot validate cryptographic credentials, and cannot establish that modifying local state would result in a functioning optical drive.

No offline authorization bypass, forged certificate/token, forged server response, or persistent pairing-state modification is part of this audit.
