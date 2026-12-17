# Runtime validation — DDD_Status_v0.2.0

Date: 2026-12-17  
Target: user's PS5 Slim Digital (reported firmware family 13.40)  
Payload: `DDD_Status_v0.2.0.elf`  
Loader visible in screenshot: ProsperoMgr

## Captured result

The console displayed:

```
DDD status: 2 (NOT_PAIRED) | FW code: 0x13400002
```

## What this validates

The notification is emitted only after all of these conditions pass in the v0.2.0 source:

1. Payload credential preparation returns success.
2. `open("/dev/ddd", O_RDWR)` succeeds.
3. `ioctl(fd, 0xC0284406, &arg)` returns success.
4. The driver's result field at offset `0x20` is zero.
5. The 32-bit output status is in the range 0–6.

Therefore, on this tested console environment, the zero-initialized 0x28-byte argument envelope is accepted and the status IOCTL returned the valid value `2` (`NOT_PAIRED`). This is the first confirmed runtime execution of the DDD status IOCTL by this repository's standalone payload.

The SDK's `kernel_get_fw_version()` reads the `sdk_ps5_ver` field from `Sce_Proc_Param`. Its kernel mapping table contains the `0x13400000` family, consistent with the displayed value `0x13400002` belonging to the 13.40 family. This identifier should not be presented as a full retail firmware build string without separate verification.

## What this does not prove

- It does not independently prove the external drive is physically attached; ShellCore also checks `sceKernelIccIsExtBDDriveAttached()` as a separate condition.
- `NOT_PAIRED` does not mean a pairing operation was attempted.
- It does not establish that the drive can read game discs or movie media.
- It does not pair/unpair, register, alter persistent state, or bypass authorization.

## Operational constraint supplied by the user

The console is intentionally kept on its current jailbreak-compatible firmware family (reported 13.40). The user uses a DNS configuration referred to as "DNS do Sonic" to prevent an accidental system update and does not want the console to contact Sony's pairing/update infrastructure during this project. Do not instruct the user to disable this protection, initiate online pairing, or accept a system update.

Sony's standard setup documentation states that Internet access is required for the initial official pairing of the detachable drive. This means the project's requested offline objective is separate from the standard supported setup path.

## Next engineering work

Continue with static analysis and read-only diagnostics of the local registration flow:
- Trace how `FUN_00a8dd30` obtains the nonce and drive certificate.
- Trace the request/response structures around `FUN_00a8e130` and `FUN_00a8e1c0`.
- Map which state is generated locally, which state is provided by the service, and which state is persisted by the console.
- Do not modify pairing storage or synthesize authentication material during this analysis.

The next hardware test should remain offline and limited to diagnostics until a safe, legitimate authorization route is established.

Official setup documentation (reference only; not the selected test path): https://www.playstation.com/en-us/support/hardware/ps5-disc-drive-set-up/
