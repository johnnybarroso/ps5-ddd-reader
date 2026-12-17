# Offline pairing feasibility — current static findings

Date: 2026-12-17  
Target analysis: supplied `SceShellCore.elf` and read-only Ghidra exports  
Target console constraint: preserve reported firmware family 13.40 and keep Sony update/pairing endpoints blocked.

## Executive finding

The currently reconstructed ShellCore registration path is not a self-contained local pairing operation. The observed registration path assembles a request from drive-side data, obtains authentication tokens, submits an HTTP request to a configured service URL, reads a server response, and passes the response to a local DDD validation IOCTL.

The available static evidence does not establish an offline-only authorization path. It would be inaccurate to claim that the current findings are enough to build a working offline pairing/activation payload.

## Reconstructed registration sequence

1. `FUN_00a8dd30` opens `/dev/ddd`, obtains a nonce using `0xC0284401`, and calls `FUN_00a8de80` to retrieve a 0xE0-byte drive certificate.
2. `FUN_00a8e130` submits `0xC0284402`, passing the certificate length (0xE0) and a 400-byte request-output capacity. It returns a generated request body to the caller.
3. `FUN_003c8bd0` creates an HTTP connection using the configured URL supplied by the higher-level object. It obtains an Access Token using the configured client secret and obtains a Console Token.
4. The request adds `Authorization`, `X-Psn-Console-Token`, and `Content-Type: application/octet-stream` headers, sends the generated request body, obtains the HTTP status, and reads a response body. In the registration branch, the response read is 0x160 bytes.
5. The exported reference list identifies a call to `FUN_00a8e1c0` from address `0x003C7AFC`. That wrapper submits the 0x160-byte response to `/dev/ddd` using `0xC0284403` for local driver-side validation.

## What the evidence means

- Drive-side nonce/certificate acquisition and request generation are performed locally.
- Authentication material is obtained by the ShellCore authorization helper path.
- The registration response is supplied by the HTTP service path.
- The kernel DDD driver has a separate response-validation IOCTL.
- The status query succeeding offline does not imply registration can succeed offline.

## What remains unknown

- Whether the configured service has a documented, supported local recovery path.
- Whether Sony exposes an authorized service workflow for transferring/recovering a detached-drive pairing.
- The exact semantic fields inside the 0x160-byte response. This requires safe structure/type analysis, not synthesizing a response.
- Whether a previously paired drive can be restored through an official offline recovery procedure. The supplied static exports do not establish one.

## Project boundary

This project may continue read-only analysis of the request/response data structures, call graph, and diagnostic state. It will not generate forged certificates or tokens, fabricate server responses, bypass authentication, patch ShellCore/driver checks, or write an altered pairing record to persistent storage.

The current console constraint remains: do not disable the user's update-blocking DNS or initiate a Sony pairing/update request during these tests.

## Next audit

Run `tools/Export_DDD_REGISTRATION_AUDIT_V5.java` in Ghidra 12.x and upload `DDD_REGISTRATION_AUDIT_V5.txt`. The new export includes the callsite window around `0x003C7AFC` so the higher-level response-validation context can be confirmed directly.
