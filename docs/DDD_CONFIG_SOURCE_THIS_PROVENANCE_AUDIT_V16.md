# DDD Config Source / This-Pointer Provenance Audit V16

## Purpose
Close the two unresolved static-analysis questions from V15:

1. What exact configuration pointer and first `std::string` are passed by `FUN_003bea10` and `FUN_003bf810` to `FUN_003c6700`, and are there writes to that source string before the copy?
2. Which callers invoke `FUN_003c6e90`, what value do they pass in `RDI`, and can that value be proven to originate from `DAT_020a4d60`?

## Read-only scope
The Ghidra script only decompiles functions, enumerates instructions, and reads static references. It does not execute target code, invoke IOCTLs, issue network requests, patch firmware, write memory, or access/change console pairing or authentication state.

## Output
`DDD_CONFIG_SOURCE_THIS_PROVENANCE_AUDIT_V16.txt` on the Desktop (fallback: user home directory).

## Execution
1. Open the same PS5 program in Ghidra 12.2.
2. Download `tools/Export_DDD_CONFIG_SOURCE_THIS_PROVENANCE_AUDIT_V16.java` into `C:\Users\johnn\ghidra_scripts\`.
3. Run the script from Ghidra Script Manager.
4. Send the complete generated TXT report.

PowerShell download:

```powershell
$url = "https://raw.githubusercontent.com/johnnybarroso/ps5-ddd-reader/main/tools/Export_DDD_CONFIG_SOURCE_THIS_PROVENANCE_AUDIT_V16.java"
$dest = "C:\Users\johnn\ghidra_scripts\Export_DDD_CONFIG_SOURCE_THIS_PROVENANCE_AUDIT_V16.java"
Invoke-WebRequest -Uri $url -OutFile $dest
```

## Interpretation limits
The report is evidence collection, not a claim of complete whole-program dataflow. A zero-initialized string does not prove it remains empty. Missing direct XREFs do not exclude indirect calls, aliases, or runtime-populated state. Conclusions must cite the exact instructions and function bodies that establish each edge.
