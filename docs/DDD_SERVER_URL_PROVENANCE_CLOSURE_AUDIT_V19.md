# DDD SERVER_URL Provenance Closure Audit V19

## Objective

V19 continues the V14–V18 static investigation of the DDD detachable-disc-drive client configuration. It addresses unresolved code locations by address rather than relying only on decompiler-generated function names.

## Target addresses

- `0x00607F50`: prior XREF destination for HID-related `SERVER_URL` configuration/log references.
- `0x008460A0`: prior XREF destination for a condition involving `m_config.SERVER_URL` and `m_config.NET_FILE_PATH`.
- `0x003C79A0` and `0x003C79BD`: inspect the HTTP callsite/logging region and function-boundary classification independently.

The script also rechecks DDD core helpers and exact references to `SERVER_URL`, `NET_FILE_PATH`, `m_config.SERVER_URL`, `ServerRequest`, and the previously identified endpoint literals.

## Output

The script writes a timestamped TXT report to the user's Desktop (or home directory if Desktop is unavailable). It includes:

1. Address-to-function resolution and decompilation/disassembly where a function exists.
2. Raw instruction windows where no function boundary exists.
3. Data references and nearby instruction context for matching config strings.
4. XREFs to DDD configuration/client helpers.
5. Direct callers of address-resolved and core functions.
6. A bounded candidate scan for possible URL-field writes.
7. Explicit interpretation criteria and limitations.

## Run

1. Save `Export_DDD_SERVER_URL_PROVENANCE_CLOSURE_AUDIT_V19.java` in `C:\Users\<user>\ghidra_scripts`.
2. Open the same `SceShellCore.elf` Ghidra program used for V14–V18.
3. Open **Window → Script Manager**.
4. Refresh scripts, locate `Export_DDD_SERVER_URL_PROVENANCE_CLOSURE_AUDIT_V19.java`, and run it.
5. Send the complete generated `DDD_SERVER_URL_PROVENANCE_CLOSURE_AUDIT_V19_*.txt` report.

If compilation fails, capture the Ghidra Console from the first `error:` through the final `skipping` message. Do not send only the last error line.

## Safety and scope

Static/read-only only. The script does not execute the target binary, make network requests, issue IOCTLs, alter firmware, write target memory, change configuration, invoke pairing/unpairing, or attempt authentication or endpoint substitution.

## Interpretation limits

- A matching field name or log string does not prove that HID and DDD share the same structure or object.
- A displacement such as `+0x18` is not sufficient by itself to identify a write to the DDD URL string.
- Writes to a `std::string` object must be distinguished from writes to its internal representation, a stack-local source object, or another object's field.
- XREFs and direct caller scans do not constitute whole-program alias analysis or complete points-to analysis.
- A missing candidate in this bounded report is not proof that no writer exists elsewhere.
- Endpoint literals without a demonstrated reference/dataflow connection remain unassociated with the DDD HTTP request path.
