# V5 findings — registration path and offline feasibility

Date: 2026-12-17  
Input: user-generated `DDD_REGISTRATION_AUDIT_V5.txt` from Ghidra 12.2  
Target binary: `SceShellCore.elf`  
Analysis mode: read-only static analysis

## Executive conclusion

The V5 export confirms that the observed ShellCore flow for a drive reporting `NOT_PAIRED` is not a local-only activation sequence. It performs a network-state check and then calls an authenticated HTTP registration path. The service response is subsequently passed to the local DDD response-validation IOCTL.

No local-only registration or offline recovery branch was demonstrated by these exported functions. This is a bounded conclusion about the audited flow, not proof that no supported recovery procedure exists anywhere in the platform.

## Confirmed sequence

### 1. Local device material and request generation

- `FUN_00a8dd30` opens `/dev/ddd`, obtains a 16-byte nonce with IOCTL `0xC0284401`, retrieves the drive certificate through `FUN_00a8de80`, then calls `FUN_00a8e130`.
- `FUN_00a8e130` calls IOCTL `0xC0284402`, passing a 0xE0-byte certificate and a request output capacity of 400 bytes.
- These operations are local device interactions and local request construction. They do not themselves complete authorization.

### 2. Network and authentication path

In `FUN_003c8bd0`:

- The request URL is supplied by the higher-level pairing configuration.
- An Access Token is obtained through the authorization helper using the configured `CLIENT_SECRET`.
- A Console Token is obtained separately.
- The HTTP request adds `Authorization`, `X-Psn-Console-Token`, and `Content-Type: application/octet-stream`.
- For the registration branch (`param_6 != 0`), the function invokes `FUN_00a8dd30` to create the request body.
- It sends the request, checks the HTTP status, and reads a 0x160-byte response for registration (the delete branch reads 0x40 bytes).

### 3. Local response validation

The raw callsite window confirms a call to `FUN_00a8e1c0` at `0x003C7AFC`. That wrapper opens `/dev/ddd` and submits the supplied 0x160-byte response with IOCTL `0xC0284403`.

The division of responsibilities is therefore clear in this flow:
- request material is generated locally from actual drive data;
- the authorization tokens are obtained by the authorization helper path;
- the registration response is read from the HTTP service;
- the DDD driver performs a separate local validation of that response.

## Pairing behavior for the reported state

The decompiled Pairing routine first queries the status with `FUN_00a8e460`.

- Status 0 is treated as already paired.
- A bitmask branch handles statuses 1, 3, and 4 through an unpair/recovery-related path.
- Other statuses proceed through `FUN_003c8410`, logged as `CheckNetworkState(consumedRetryTime)`.
- On successful network check, the routine invokes `FUN_003c8bd0` with the registration branch selected.
- The report does not show a successful local-only alternative when that network path is unavailable.

The user's observed value was `2 — NOT_PAIRED`, so the network-gated registration branch is the relevant path to investigate.

## Offline feasibility assessment

What is established:
- The basic status IOCTL is local and was successfully executed by the user's payload.
- The registration request is generated locally from the drive nonce/certificate.
- The observed ShellCore registration flow obtains tokens and an HTTP response before local response validation.

What is not established:
- Whether Sony has a documented, supported local/offline recovery mechanism for a drive that has never been paired.
- Whether a previously provisioned pairing can be restored from a legitimate local backup.
- The precise internal field semantics of the 0x160-byte validation response.
- The full implementation of the network-state and token helpers.

The evidence does not justify claiming that an offline activation payload can be built from the current findings. It also does not justify declaring all possible recovery methods impossible.

## Next read-only audit

The next script, `Export_DDD_NETWORK_GATE_AUDIT_V6.java`, targets:
- `FUN_003c8410`: network-state check;
- `FUN_003aebf0`: Access Token helper;
- `FUN_003aefc0`: Console Token helper;
- `FUN_003be720`: DDD-emulation gate;
- `FUN_003c60d0` and `FUN_003c6700`: pairing-client initialization/configuration;
- the code neighborhood around `0x003C7AFC`, where the response validator is called.

The audit remains static. It does not issue IOCTLs, authenticate, make network requests, alter firmware, or change pairing state.

## Safety and preservation constraints

Keep the user's update-blocking DNS and current firmware-preservation setup unchanged during this analysis. Do not attempt registration, deletion, synthetic response submission, forged credentials, or writes to persistent pairing state. If an official supported pairing/recovery route is ultimately required, assess whether network access can be narrowly limited to the documented pairing service without enabling system-update endpoints; do not test this by changing the console's DNS until the exact service requirements are known.
