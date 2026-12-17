# DDD URL Call-Site / Config Write-Provenance Audit V14

## Purpose

V13 established that the pairing and unpairing entry points construct a stack-local default configuration with `FUN_003c60d0`, then pass it to `FUN_003c6700`. The V13 export also showed that `FUN_003c8bd0` receives a separate second argument (`param_2)) and passes that string to HTTP connection/request creation. Its caller is at call-site `0x003c799c`, which Ghidra did not associate with a named function in the V13 export.

V14 narrows the next question: **what value is prepared as the URL argument immediately before the call at 0x003c799c?**

## Scope

- Resolve and decompile the function containing `0x003c799c`, if Ghidra has a function boundary there.
- Export a bounded instruction window around the call to `FUN_003c8bd0`.
- Export the DDD client lifecycle/configuration functions and references to the DDD singleton.
- Scan only the DDD code neighborhood for candidate memory offsets, avoiding V13's program-wide scan truncation problem.

## Argument tracing

At the call site, inspect the x86-64 System V argument registers immediately before `CALL 0x003c8bd0`:

| Register | Callee argument |
|---|---|
| RDI | param_1: DDD client |
| RSI | param_2: URL string |
| RDX | param_3 |
| RCX | param_4 |
| R8 | param_5 |
| R9 | param_6 |

The register setup must be confirmed in the exported call-site instructions. Track the provenance of RSI backward through moves, LEAs, string constructors, and loads. Do not assume the URL is the same as the first string in the copied DDD configuration.

## Safety and limitations

Read-only static analysis only. The script does not execute target code, IOCTLs, HTTP requests, or pairing operations, and does not patch firmware or change console state. Scalar matches are candidates, not proof of object-field access. Static analysis alone cannot establish runtime reachability, live configuration values, or server acceptance.

## Output

`DDD_URL_CALLSITE_PROVENANCE_AUDIT_V14.txt` in the user's Desktop (or home directory fallback).
