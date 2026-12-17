# DDD Client Object / SERVER_URL Origin Audit V15

## Why V15

V14 established the actual HTTP call-site argument setup at `0x003c799c`:

- `RDI = RBX`
- `RSI = RBX + 0x18`
- `CALL FUN_003c8bd0`

The callee treats its second argument as a C++ string object and passes its character data to HTTP connection/request creation. V14 also showed that `FUN_003c6700` allocates the DDD client object, copies the supplied configuration to offset `+0x18`, and publishes the object through `DAT_020a4d60`.

The remaining questions are:
1. Is `RBX` at the HTTP call site the singleton object from `DAT_020a4d60`?
2. What code supplies the configuration string copied into client offset `+0x18`?
3. Does the stack-local config remain empty, or is its first string populated before `FUN_003c6700`?

## Method

The script exports every decoded instruction from `0x003c6e90` through `0x003c7cc0`, even where Ghidra has not created a function boundary. It also exports lifecycle decompilations and XREFs to the DDD singleton and relevant functions/strings.

## Safety

Read-only static analysis. No target execution, IOCTLs, HTTP requests, firmware modifications, or console pairing-state access.

## Output

`DDD_CLIENT_OBJECT_URL_ORIGIN_AUDIT_V15.txt` on Desktop (or home directory fallback).
