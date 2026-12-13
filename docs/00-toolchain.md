# RE Toolchain & Headless Ghidra Environment

## 1. Host & Installed Tools

- **Host OS / Architecture**: Windows (`PROCESSOR_ARCHITECTURE=ARM64`, ~10.8 GB physical RAM).
- **Ghidra**: `12.2 PUBLIC` (`Ghidra_12.2_build`, build date `2026-Oct-16`), extracted from `C:\Users\Sunny\Tools\ghidra_12.2_PUBLIC_20261016.zip`.
  - **Install Path**: `C:\Users\Sunny\Tools\ghidra_12.2_PUBLIC`
  - **User Env Var**: `GHIDRA_INSTALL_DIR=C:\Users\Sunny\Tools\ghidra_12.2_PUBLIC`
  - **Headless Runner**: `C:\Users\Sunny\Tools\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat`
- **Java Runtime (JDK 25 Requirement)**:
  - Ghidra 12.2 requires **JDK 25** (`application.java.min=25` in `Ghidra\application.properties`, classfile major version `69`, VM flags `-XX:+UseCompactObjectHeaders`). System JDK 21 (`C:\Program Files\Microsoft\jdk-21.0.13.103-hotspot`) is rejected by `LaunchSupport`.
  - **Installed Portable JDK 25**: Azul Zulu OpenJDK `25.0.5.1` (Windows ARM64), extracted from `C:\Users\Sunny\Tools\zulu25-win_aarch64.zip` to:
    `C:\Users\Sunny\Tools\zulu25.38.201-ca-jdk25.0.5.1-win_aarch64`
  - **Wiring**: `C:\Users\Sunny\Tools\ghidra_12.2_PUBLIC\support\launch.properties` sets:
    ```properties
    JAVA_HOME_OVERRIDE=C:\Users\Sunny\Tools\zulu25.38.201-ca-jdk25.0.5.1-win_aarch64
    ```
  - **JVM Heap**: `C:\Users\Sunny\Tools\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat` sets `MAXMEM_DEFAULT=6G` (overridable via `GHIDRA_HEADLESS_MAXMEM`).
- **Native Decompiler on Windows ARM64**:
  - Ghidra 12.2 ships `Ghidra\Features\Decompiler\os\win_x86_64\decompile.exe` (no `win_arm_64` directory).
  - Ghidra's `ghidra.framework.Application.getOSFileInAnyModule` explicitly falls back from `Platform.WIN_ARM_64` to `Platform.WIN_X86_64`, and Windows ARM64 executes `win_x86_64\decompile.exe` via x64 emulation cleanly.

---

## 2. Ghidra Projects (`c:\Users\Sunny\Projects\RE\re_work\ghidra_proj\`)

Two separate local Ghidra projects are maintained under `c:\Users\Sunny\Projects\RE\re_work\ghidra_proj\` to avoid exclusive `.lock` contention between small-binary and main-binary workflows:

### Project 1: `fn_sync` (Companion Binaries)

- **Project Dir / Name**: `c:\Users\Sunny\Projects\RE\re_work\ghidra_proj` / `fn_sync` (`fn_sync.gpr`, `fn_sync.rep`)
- **Programs** (imported from `C:\Users\Sunny\AppData\Local\飞牛同步\`, language `x86:LE:64:default:windows`, full default analysis):
  - `/provider.exe` (273,280 bytes; analysis time: 43s)
  - `/trim_ext.dll` (285,696 bytes; analysis time: 22s)
  - `/trim_menu_ext.dll` (386,048 bytes; analysis time: 23s)

### Project 2: `fn_sync_main` (Main Client)

- **Project Dir / Name**: `c:\Users\Sunny\Projects\RE\re_work\ghidra_proj` / `fn_sync_main` (`fn_sync_main.gpr`, `fn_sync_main.rep`)
- **Program**:
  - `/fn-sync-client.exe` (59,955,824 bytes; language `x86:LE:64:default:windows`)
- **Analysis Tuning** (via `TuneLargePE.java`, total time: 463s with `MAXMEM_DEFAULT=6G`):
  - **Enabled / Kept**: `Windows x86 PE Exception Handling` (`.pdata` `RUNTIME_FUNCTION` boundaries), `Disassemble Entry Points`, `Create Function`, `ASCII Strings`, `Rust String Analyzer`, `Reference`, `Data Reference`, `Scalar Operand References`, `Subroutine References`, `Demangler Rust`, `Demangler Microsoft`, `Call Convention ID`, `Apply Data Archives`.
  - **Disabled** (to prevent `AddressTableAnalyzer` `OutOfMemoryError` and `VarnodeContext` / multi-hour decompiler passes on 57 MB Rust binaries): `Decompiler Parameter ID`, `Decompiler Switch Analysis`, `Decompiler Switch Analysis - One Time`, `Create Address Tables`, `Create Address Tables - One Time`, `x86 Constant Reference Analyzer`, `Stack`, `Embedded Media`, `WindowsResourceReference`, `Function Start Search`, `Function ID`, `Shared Return Calls`, `Variadic Function Signature Override`, `Non-Returning Functions - Discovered`, `Windows x86 PE RTTI Analyzer`, `DWARF`, `PDB Universal`.
  - **Decompiler Verification**: Tested `DecompileByStrings.java` against `/sync/comm++FnSyncContextMenu`; decompiled `FUN_1408abd00 @ 0x1408abd00` (`\\\\.\\pipe\\FnSyncContextMenu` `CreateNamedPipeW` handler) cleanly.

---

## 3. Reusable Headless Scripts (`c:\Users\Sunny\Projects\RE\scripts\`)

### Windows Command-Line Caveats

1. **Always use `-noanalysis -readOnly`** when querying/decompiling already-analyzed programs so the project database is not needlessly rewritten.
2. **Avoid unescaped commas (`,`), semicolons (`;`), or pipes (`|`) in PowerShell -> `.bat` arguments**: PowerShell omits quotes around arguments without spaces when invoking `.bat`, causing `cmd.exe` to split `,` and `;` into separate arguments and interpret `|` as a pipe. Use `++` or `~` as inline separators (or pass `@patterns.txt` / `@targets.txt`).
3. **Prevent `launch.bat` `pause` hang on error**: When invoked via `cmd /c`, `launch.bat` detects `/c` as `DOUBLE_CLICKED=y` and runs `pause` (`Press any key to continue . . .`) on non-zero exit codes. Pipe empty input in PowerShell (`"" | & "...\analyzeHeadless.bat" ...`) so failed runs never block waiting for a keypress.
4. **Exclusive project lock**: Local Ghidra projects allow only one process at a time (`<proj>.lock`). Do not run concurrent `analyzeHeadless` commands against the same project name.

### 3.1 `DecompileByStrings.java`

Searches both Ghidra defined strings and raw UTF-8 / UTF-16LE byte sequences across initialized memory blocks (catching Rust non-null-terminated `&str` slices and merged string tables via direct xrefs, containing data xrefs, and up to 128-byte backward slice-start xrefs), then decompiles matching functions to C pseudocode (with automatic `normalize` / `firstpass` fallback if full `decompile` fails).

**Arguments**:
1. `<pat1++pat2 | @patterns.txt>`: Case-insensitive substring patterns separated by `++` or `~`, or `@<file>` with one pattern per line (`#` comments ignored).
2. `<output_file>`: Output `.c` path (parent directories created automatically).
3. `[timeout_sec=60]`: Per-function decompiler timeout in seconds.
4. `[max_funcs=200]`: Maximum number of functions to decompile.

**Example (PowerShell)**:
```powershell
"" | & "C:\Users\Sunny\Tools\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat" `
  "c:\Users\Sunny\Projects\RE\re_work\ghidra_proj" fn_sync_main `
  -process fn-sync-client.exe -noanalysis -readOnly `
  -scriptPath "c:\Users\Sunny\Projects\RE\scripts" `
  -postScript DecompileByStrings.java "/sync/comm++x-checksum++CfRegisterSyncRoot" `
  "c:\Users\Sunny\Projects\RE\re_work\decompiled_sync.c" 60 50
```

### 3.2 `ExportFunctions.java`

Exports decompiled C pseudocode (or a fast tab-separated function index) by hex address list, function name substring, exported entry points, or `@targets.txt` file.

**Arguments**:
1. `<target_spec>`:
   - `0x1408abd00++0x1408abe00` — hex addresses separated by `++` or `~` (matches function at or containing address)
   - `@targets.txt` — file with one hex address or name substring per line
   - `exports` — all exported / external entry-point functions
   - `all` — all non-thunk, non-external functions (up to `max_funcs`)
   - `list` or `list:<substr>` — fast function table dump (`entry_addr`, `size_bytes`, `name`, `signature`) without running the decompiler
   - `name:<pat1++pat2>` or `<pat1++pat2>` — functions whose name contains any pattern (case-insensitive)
2. `<output_file>`: Output `.c` or `.txt` path.
3. `[timeout_sec=60]`
4. `[max_funcs=500]`

**Examples (PowerShell)**:
```powershell
# Export all DLL entry points from trim_ext.dll
"" | & "C:\Users\Sunny\Tools\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat" `
  "c:\Users\Sunny\Projects\RE\re_work\ghidra_proj" fn_sync `
  -process trim_ext.dll -noanalysis -readOnly `
  -scriptPath "c:\Users\Sunny\Projects\RE\scripts" `
  -postScript ExportFunctions.java "exports" `
  "c:\Users\Sunny\Projects\RE\re_work\trim_ext_exports.c"

# Decompile specific functions by address from fn-sync-client.exe
"" | & "C:\Users\Sunny\Tools\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat" `
  "c:\Users\Sunny\Projects\RE\re_work\ghidra_proj" fn_sync_main `
  -process fn-sync-client.exe -noanalysis -readOnly `
  -scriptPath "c:\Users\Sunny\Projects\RE\scripts" `
  -postScript ExportFunctions.java "0x1408abd00" `
  "c:\Users\Sunny\Projects\RE\re_work\pipe_server.c"
```

### 3.3 `TuneLargePE.java`

Pre-analysis script (`-preScript TuneLargePE.java`) used when analyzing 50+ MB PE x64 Rust binaries to keep `.pdata` function boundaries, strings, demanglers, and xrefs while disabling slow/OOM-prone analyzers.
