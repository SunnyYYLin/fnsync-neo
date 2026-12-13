# 飞牛同步 Companion Binaries & Shell Extensions Reverse Engineering

Reverse engineering analysis of the four companion artifacts in `C:\Users\Sunny\AppData\Local\飞牛同步\`:
- [provider.exe](file:///C:/Users/Sunny/AppData/Local/%E9%A3%9E%E7%89%9B%E5%90%8C%E6%AD%A5/provider.exe)
- [trim_ext.dll](file:///C:/Users/Sunny/AppData/Local/%E9%A3%9E%E7%89%9B%E5%90%8C%E6%AD%A5/trim_ext.dll)
- [trim_menu_ext.dll](file:///C:/Users/Sunny/AppData/Local/%E9%A3%9E%E7%89%9B%E5%90%8C%E6%AD%A5/trim_menu_ext.dll)
- [FnSyncIdentity.msix](file:///C:/Users/Sunny/AppData/Local/%E9%A3%9E%E7%89%9B%E5%90%8C%E6%AD%A5/FnSyncIdentity.msix)

All static PE, `.rdata`, vtable, and Ghidra 12.2 decompilation/disassembly checks were performed read-only against project `c:\Users\Sunny\Projects\RE\re_work\ghidra_proj\fn_sync`.

---

## Inventory & Architecture Overview

| Artifact | Size | Machine / Format | Timestamp (UTC) | `SizeOfImage` | Internal Crate / Role |
|---|---:|---|---|---:|---|
| `provider.exe` | 273,280 B | PE32+ (`0x8664`, x64 Rust) | `2026-04-22 09:09:19` (`0x69e8903f`) | `0x43000` | `uninstall_provider.pdb` (`crates\uninstall-provider\src\main.rs`) — **uninstall cleanup tool only** |
| `trim_ext.dll` | 285,696 B | PE32+ (`0x8664`, x64 Rust COM DLL) | `2026-04-28 02:35:07` (`0x69f01cdb`) | `0x4a000` | `trim_ext.pdb` (`crates\fnsync-shell\src\ipc.rs`) — Windows 11 sparse-MSIX `IExplorerCommand` + stubbed Cloud Files COM handlers |
| `trim_menu_ext.dll` | 386,048 B | PE32+ (`0x8664`, x64 Rust COM DLL) | `2026-04-27 07:20:48` (`0x69ef0e50`) | `0x62000` | `trim_menu_ext.pdb` (`crates\fnsync-shell-context-menu\src\ipc.rs`) — classic `IShellExtInit` + `IContextMenu` shell extension |
| `FnSyncIdentity.msix` | 159,413 B | Signed ZIP / MSIX (`neutral`) | — | — | Sparse external-content identity package (`com.fn-sync-client.app`, `v0.1.8.1`) registering `trim_ext.dll` |

Key architectural boundary:
1. **`provider.exe` does NOT register sync roots or MSIX sparse packages.** Despite its filename, its embedded source/PDB path is `crates\uninstall-provider\src\main.rs` (`uninstall_provider.pdb`), and it contains only unregistration/cleanup code (`CfUnregisterSyncRoot`, WinRT `StorageProviderSyncRootManager::Unregister`, registry deletion, and index directory removal). `CfRegisterSyncRoot` is not imported or dynamically resolved anywhere in `provider.exe`.
2. **Two separate Explorer context-menu implementations** coexist for Windows 11 (`trim_ext.dll` via `FnSyncIdentity.msix` `SurrogateServer`) and Windows 10 / classic `"Show more options"` (`trim_menu_ext.dll` via `DllRegisterServer`), using distinct CLSIDs (`...b7c8` vs `...b7d0`) and slightly different UI strings, while sharing nearly identical `\\.\pipe\FnSyncContextMenu` JSON IPC and 500 ms SipHash query caching.

---

## 1. `provider.exe` (Uninstall Cleanup Binary)

### 1.1 CLI Arguments & Execution Guard
- **Single supported CLI flag**: `--from-uninstall` (parsed in `main` / `FUN_140007f70`, inspected via `disasm_provider_main.txt`).
- **No other subcommands or arguments exist.**
- If `--from-uninstall` is absent from the command-line arguments, `provider.exe` prints:
  ```text
  [Guard] Missing required invoke flag '--from-uninstall', refuse to run.
  ```
  and immediately aborts cleanup (non-zero exit).
- **MSIX sparse registration & `CfRegisterSyncRoot` status**: Neither MSIX package registration (`Add-AppxPackage` / `PackageManager::AddPackageByUriAsync`) nor `CfRegisterSyncRoot` exists in `provider.exe`.

### 1.2 Dynamic APIs & WinRT Interfaces
1. **COM & WinRT (`StorageProviderSyncRootManager`)**:
   - Initializes COM (`CoInitializeEx` / `FUN_140007f70`).
   - Activates runtime class `Windows.Storage.Provider.StorageProviderSyncRootManager` via `RoGetActivationFactory` / `DllGetActivationFactory`.
   - `IStorageProviderSyncRootManagerStatics` IID: `3e99fbbf-8fe3-4b40-abc7-f6fc3d74c98e`:
     - Calls `Unregister(HSTRING id)` (vtable offset `+0x48`).
     - Calls `GetCurrentSyncRoots(...)` (vtable offset `+0x50`) to enumerate active `IStorageProviderSyncRootInfo` (`4207a996-ca2f-42f7-bde8-8b10457a7f30`) instances.
2. **Cloud Filter API (`cldapi.dll`)**:
   - Dynamically calls `LoadLibraryW("cldapi.dll")` and `GetProcAddress(..., "CfUnregisterSyncRoot")`.
   - If `cldapi.dll` is unavailable, logs:
     ```text
     [WARN] cldapi.dll not available, will only use WinRT and registry cleanup.
     ```
   - Signature invoked for each discovered sync root path:
     - `CfUnregisterSyncRoot(PCWSTR SyncRootPath) -> HRESULT`
   - Result handling distinguishes `S_OK` (`[CfUnregister] OK:`), `E_ACCESSDENIED` (`[CfUnregister] Access denied, will rely on registry cleanup:`), not-found (`[CfUnregister] Already absent:`), invalid path string (`[CfUnregister] Bad path string:`), and generic error (`[CfUnregister] Failed:`).

### 1.3 Registry Scope Enumeration & Matching Heuristics
`provider.exe` enumerates registry hives via `FUN_140006470` and `FUN_140006900`:
- `HKEY_LOCAL_MACHINE` (`HKLM`)
- `HKEY_CURRENT_USER` (`HKCU`)
- `HKEY_USERS\<SID>` (`HKU\<SID>`) for user profiles, and `HKEY_USERS\<SID>_Classes\CLSID` / `WOW6432Node\CLSID` for per-user COM classes.

#### A. `SyncRootManager` Cleanup
- **Registry Key**: `Software\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager`
- **Value names read** (all `REG_SZ` / `REG_EXPAND_SZ` / `REG_MULTI_SZ` path/string values):
  - `DisplayNameResource`
  - `AUMID`
  - `IconResource`
  - `UserSyncRootPath` (under `<SyncRootId>` or subkey)
  - `UserSyncRoots` (multi-string / subkey entries)
- **Matching Rules** (subkey `<SyncRootId>` or its metadata matches if ANY condition holds):
  1. `<SyncRootId>` starts with `FnSync!`, `com.fn-sync-client.app_`, or `com.fn-sync-client-dev.app_`.
  2. `DisplayNameResource` matches brand prefix `飞牛同步` or `FnSync` followed by a dash separator (`-`, `–`, or `－`, checked in `FUN_140007930`).
  3. `IconResource` contains `provider.ico` **and** any brand directory segment:
     - `\飞牛同步\`
     - `\FnSync\`
     - `\fn-sync-client\`
     - `\fn_sync_client\`
  4. `AUMID` matches `com.fn-sync-client.app` / `com.fn-sync-client-dev.app` / `FnSync` identifiers.
- **Task ID extraction** (`FUN_140006c00`): scans `<SyncRootId>` for `Task-<id>` or `task-<id>` to collect task IDs for step 5 below.
- **Actions per matched sync root**:
  1. Calls `CfUnregisterSyncRoot(path)` on each path in `UserSyncRootPath` / `UserSyncRoots` (logs `[CfUnregister] No sync root path found, skipping` if none).
  2. Calls `StorageProviderSyncRootManager::Unregister(<SyncRootId>)` via WinRT (`[WinRT Unregister] OK:` / `Already absent:` / `Access denied, will rely on registry cleanup:` / `Failed:`).
  3. Deletes `SyncRootManager\<SyncRootId>` recursively via `RegDeleteTreeW` (`[Registry] Deleted sync root key:` / `Cannot open SyncRootManager for write:`).

#### B. `Desktop\NameSpace` Cleanup
- **Registry Key**: `Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace`
- Subkeys are CLSID strings `{...}`; matched if the subkey's default value (`DisplayName`) matches the `飞牛同步`/`FnSync` prefix (`FUN_140007930`) or its corresponding `CLSID` is in the matched provider CLSID set.
- Deleted recursively via `RegDeleteTreeW` (`[NameSpace] Deleted:` / `[NameSpace] Cannot open for write:`).

#### C. Provider `CLSID` Cleanup
- **Registry Keys**:
  - `Software\Classes\CLSID`
  - `Software\Classes\WOW6432Node\CLSID`
  - Plus per-user `HKU\<SID>_Classes\CLSID` and `HKU\<SID>_Classes\WOW6432Node\CLSID`
- Inspects `DefaultIcon` subkey value and `(Default)` display name:
  - Matches if `DefaultIcon` contains `provider.ico` plus one of `\飞牛同步\`, `\FnSync\`, `\fn-sync-client\`, `\fn_sync_client\`, OR if `(Default)` matches the `飞牛同步`/`FnSync` dash-prefixed name, OR if referenced by a matched `Desktop\NameSpace` entry.
- Deleted recursively via `RegDeleteTreeW` (`[CLSID] Deleted:` / `[CLSID] Cannot open for write:`).

#### D. Task Index Directory Cleanup (`IndexDir`)
- Reads environment variable `APPDATA` (`%APPDATA%`); if missing, logs `[IndexDir] APPDATA not found, skipping.`.
- Iterates over two base folders (table at `0x14002eaa8..0x14002eac8`):
  1. `%APPDATA%\com.fn-sync-client.app`
  2. `%APPDATA%\com.fn-sync-client-dev.app`
- For each collected `task_id` (`FUN_140003770` hash-set lookup), removes subdirectories named `file_index_task_<id>` (`[IndexDir] Deleted:` / `[IndexDir] Failed:`). If no task IDs were extracted, logs `[IndexDir] No provider task ids found, skipping.`.

---

## 2. Named Pipe IPC Wire Protocol (`\\.\pipe\FnSyncContextMenu`)

Both `trim_ext.dll` (`crates\fnsync-shell\src\ipc.rs`) and `trim_menu_ext.dll` (`crates\fnsync-shell-context-menu\src\ipc.rs`) share the exact same synchronous named-pipe client protocol.

### 2.1 Connection & Framing
1. **Pipe Name**: `\\.\pipe\FnSyncContextMenu` (UTF-16 wide string).
2. **Wait & Open**:
   - `WaitNamedPipeW(L"\\\\.\\pipe\\FnSyncContextMenu", 5000)` (5,000 ms timeout).
   - `CreateFileW(pipeName, 0x12019f /* FILE_GENERIC_READ | FILE_GENERIC_WRITE */, 0, NULL, OPEN_EXISTING /* 3 */, FILE_ATTRIBUTE_NORMAL /* 0x80 */, NULL)`.
   - `SetNamedPipeHandleState(hPipe, &mode, NULL, NULL)` with `mode = 2` (`PIPE_READMODE_MESSAGE`).
3. **Framing**:
   - **No length prefix and no newline delimiter.**
   - Request bytes: raw UTF-8 JSON serialized directly into a `Vec<u8>` via `serde_json` and written in a single `NtWriteFile` message write (`FUN_1800155c0` in `trim_ext.dll`; `FUN_180017330` in `trim_menu_ext.dll`).
   - Response bytes: read in `0x10000` (64 KiB) chunks via `ReadFile`, looping while `GetLastError() == ERROR_MORE_DATA` (`0xea`), up to a hard cap of `0x1000000` (16 MiB). `CloseHandle` is called immediately after each RPC exchange.

### 2.2 JSON Message Schemas (`serde_json` externally tagged)

#### Client -> Server Requests
1. **Ping** (string literal):
   ```json
   "Ping"
   ```
2. **QueryMenuStates**:
   ```json
   {
     "QueryMenuStates": {
       "files": [
         "C:\\path\\to\\selected1",
         "C:\\path\\to\\selected2"
       ]
     }
   }
   ```
3. **Invoke**:
   ```json
   {
     "Invoke": {
       "command": "download",
       "files": [
         "C:\\path\\to\\selected1"
       ]
     }
   }
   ```
   Valid `command` strings sent by both DLLs: `"download"`, `"free_space"`, `"always_stay_local"`, `"cancel_always_stay_local"`.

#### Server -> Client Responses
1. **Pong**:
   ```json
   "Pong"
   ```
2. **MenuStates**:
   ```json
   {
     "MenuStates": {
       "has_running_task": false,
       "download": true,
       "free_space": true,
       "always_stay_local": true,
       "cancel_stay_local": false
     }
   }
   ```
   > **Field-name discrepancy**: In `MenuStates`, the 5th boolean field is named `cancel_stay_local`, whereas in `Invoke.command` both DLLs send `"cancel_always_stay_local"`.
3. **Error**:
   ```json
   {
     "Error": "error description"
   }
   ```
   (Both DLLs also recognize `"Ok"` as variant index 0 in the shared response enum deserialization table at `FUN_180003dd0`.)

### 2.3 Client-Side 500 ms SipHash Cache
To prevent Explorer from hammering the pipe when querying root + 4 subcommand states (or repeated right-click passes), **both** DLLs implement an identical global cache protected by a futex mutex (`WaitOnAddress` / `WakeByAddressSingle`):
- **Key**: 64-bit SipHash-1-3 (`"uespemosarenegylmodnarodsetybdet"`) over `[file_count as u64, file_0, 0xff, file_1, 0xff, ...]`.
- **TTL**: `500_000_000` ns (**500 ms** via `QueryPerformanceCounter` / `std::time::Instant`).
- On cache hit within 500 ms for the exact same file selection, returns the cached `MenuStates` without opening `\\.\pipe\FnSyncContextMenu`.

---

## 3. `trim_ext.dll` (Modern Sparse-MSIX Shell Extension)

### 3.1 Exports & Hosting Model
Exports only:
- `DllCanUnloadNow` (`0x18000b7b0`)
- `DllGetClassObject` (`0x18000b7c0`)
- `DllMain` (`0x18000b9b0`)

Does **not** export `DllRegisterServer` or `DllUnregisterServer`. It is registered exclusively via `FnSyncIdentity.msix` under `<com:SurrogateServer AppId="3f8a7b2c-9d4e-5f6a-0000-000000000000">` (`ThreadingModel="STA"`).

### 3.2 CLSIDs & Implemented COM / WinRT Interfaces

#### CLSID 1: `{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7c8}` (`TrimSyncMenu`)
`DllGetClassObject` returns ClassFactory (`0x180030f18`), which instantiates the root `IExplorerCommand` object (`0x180030d48` / `0x180030d78`).

| Object | Implemented IIDs | Notes |
|---|---|---|
| Root `IExplorerCommand` (`0x180030d48`) | `IUnknown` (`00000000-...-0046`), `IInspectable` (`af86e2e0-b12d-4c6a-9c5a-d7aa65101e90`), `IAgileObject` (`94ea2b94-e9cc-49e0-c0ff-ee64ca8f5b90`), `IMarshal` (`00000003-...-0046`), `IExplorerCommand` (`a08ce4d0-fa25-44ab-b57c-c7b1c323e0b9`), plus `ae49d5cb-143f-431c-874c-2729336e4eca` (`windows-core` internal marker) | Parent dropdown item `"飞牛同步"` |
| `IEnumExplorerCommand` (`0x180031080`) | `IUnknown`, `IInspectable`, `IAgileObject`, `IMarshal`, `IEnumExplorerCommand` (`a88826f8-186f-4987-aade-ea0cef8fbfe8`) | Created by `EnumSubCommands` with cursor `0..4`; supports `Next`, `Skip`, `Reset`, `Clone` (`FUN_180003b50`) |
| Child `IExplorerCommand` (`0x180030dd0` / `0x180030e00`) | Same as Root, holding `u8 index` (`0..3`) at `+0x08` (`+0x10` from outer) | 4 cloud file actions |

#### CLSID 2: `{20000000-0000-0000-0000-000000000001}` (Cloud Files Provider Handlers)
Referenced in `FnSyncIdentity.msix` for `CustomStateHandler`, `ThumbnailProviderHandler`, `ExtendedPropertyHandler`, and `BannersHandler`. `DllGetClassObject` returns ClassFactory (`0x1800310e8`), which allocates a 5-vtable COM/WinRT object (`0x30` bytes at `FUN_180006690`) whose `QueryInterface` (`FUN_180008940`) exposes:

| Vtable Addr | Offset | Interface | IID | Behavior in Current Binary |
|---|---|---|---|---|
| `0x180030f70` | `+0x00` | `IInspectable` / `IUnknown` / `IAgileObject` / `IMarshal` | `af86e2e0-b12d-4c6a-9c5a-d7aa65101e90` | `GetRuntimeClassName` returns `"Windows.Storage.Provider.IStorageProviderItemPropertySource"` (`FUN_1800058e0`) |
| `0x180030fa0` | `+0x08` | `IStorageProviderItemPropertySource` | `8f6f9c3e-f632-4a9b-8d99-d2d7a11df56a` | `GetItemProperties` (`FUN_18000b9c0`) allocates an **empty** `IVectorView`/`IIterable` (`count = 0`); no custom states/columns returned |
| `0x180030fd8` | `+0x10` | `IStorageProviderPropertyCapabilities` | `658d2f0e-63b7-4567-acf9-51abe301dda5` | `IsPropertySupported` (`0x18000baa0`: `mov byte ptr [r8], 0; xor eax, eax; ret`) unconditionally outputs `false` and returns `S_OK` |
| `0x180031010` | `+0x18` | `IThumbnailProvider` | `e357fccd-a995-4576-b01f-234630154e96` | `GetThumbnail` (`FUN_180003a60`) sets `*phbmp = NULL`, `*pdwAlpha = 0`, and returns `E_NOTIMPL` (`0x80004001`) |
| `0x180031030` | `+0x20` | `IStorageProviderBanners` | `5efb46d7-47c0-4b68-acda-ded47c90ec91` | `SetBanner`, `ClearBanner`, `ClearAllBanners` (`0x1800024f0`) are `S_OK` no-ops; `GetBanner` (`FUN_180003c30` -> `FUN_180006db0`) allocates empty `L""` via `CoTaskMemAlloc(2)` and returns `S_OK` |

> All four handlers under `{20000000-0000-0000-0000-000000000001}` are placeholder/no-op stubs in this build (`2026-04-28`); active functionality in `trim_ext.dll` resides in `{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7c8}`.

### 3.3 `IExplorerCommand` Menu Behavior, Verbs, Labels & Icons

#### Root Command (`{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7c8}`)
- **`GetTitle`** (`0x180003940`): `"飞牛同步"` (CoTaskMem-allocated UTF-16).
- **`GetToolTip`** (`0x180003440`): `"飞牛同步云文件操作"`.
- **`GetIcon`** (`0x180003770` -> `FUN_180008270`): Calls `SHGetKnownFolderPath(FOLDERID_LocalAppData /* {F1B32785-6FBA-4FCF-9D55-7B8E7F157091} */)` and checks if `<LocalAppData>\飞牛同步\assets\provider.ico` exists on disk. If present, returns that path; otherwise returns empty string / none.
- **`GetCanonicalName`** (`0x1800036a0`): `{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7c8}`.
- **`GetFlags`** (`0x180003800`): `1` (`ECF_HASSUBCOMMANDS`).
- **`GetState`** (`0x180003820` -> `FUN_180005c10`):
  - Extracts selected file paths from `IShellItemArray` (`FUN_180007ef0`, `SIGDN_FILESYSPATH`).
  - Returns **`ECS_HIDDEN` (`2`)** if `files.is_empty()`, IPC fails (`None`), `has_running_task == true`, or all four booleans (`download | free_space | always_stay_local | cancel_stay_local`) are `false`.
  - Returns **`ECS_ENABLED` (`0`)** only when `has_running_task == false` and at least one action flag is `true`.
- **`Invoke`** (`0x1800024f0`): `S_OK` no-op.
- **`EnumSubCommands`** (`0x180003560`): Returns `IEnumExplorerCommand` yielding child indices `0..3`.

#### Child Subcommands (`index = 0..3`)
All child items share `GetIcon` (`FUN_180008270`), `GetFlags = 0` (`ECF_DEFAULT`), and `EnumSubCommands = E_NOTIMPL` (`0x80004001`):

| Index | Canonical GUID (`GetCanonicalName`) | Title (`GetTitle`) | Tooltip (`GetToolTip`) | IPC `Invoke.command` | `GetState` Condition (`ECS_ENABLED=0` else `ECS_HIDDEN=2`) |
|---:|---|---|---|---|---|
| `0` | `{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7c9}` | `将云端文件下载到本地` | `下载文件` | `download` | `!has_running_task && states.download` |
| `1` | `{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7ca}` | `释放本地磁盘空间` | `释放空间` | `free_space` | `!has_running_task && states.free_space` |
| `2` | `{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7cb}` | `始终存储本地` | `始终存储本地` | `always_stay_local` | `!has_running_task && states.always_stay_local` |
| `3` | `{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7cc}` | `取消始终存储本地` | `取消始终存储本地` | `cancel_always_stay_local` | `!has_running_task && states.cancel_stay_local` |

---

## 4. `trim_menu_ext.dll` (Classic Context Menu Shell Extension)

### 4.1 Exports, CLSID & Elevation-Aware Registration
Exports: `DllCanUnloadNow`, `DllGetClassObject`, `DllMain`, `DllRegisterServer`, `DllUnregisterServer`.

- **CLSID**: `{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7d0}` (`DllGetClassObject` checks `{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7d0}`).
- **Root Hive Selection (`FUN_180004f10` + `FUN_180004d90` + `FUN_180005210`)**:
  - `FUN_180004f10`: Checks `CheckTokenMembership` against `WinBuiltinAdministratorsSid`; if false, opens process token (`OpenProcessToken`) and checks `TokenElevationType == TokenElevationTypeLimited (3)` (split admin token).
  - `FUN_180004d90`: Queries `TokenElevation` (`local_24 != 0`).
  - `FUN_180003dd0` computes `hKey = (HKEY)(param_1 - 0x7fffffff)`:
    - If `TokenIsElevated` (`1`) -> `0xFFFFFFFF80000002` (**`HKEY_LOCAL_MACHINE`**).
    - Otherwise (`0`) -> `0xFFFFFFFF80000001` (**`HKEY_CURRENT_USER`**).

#### `DllRegisterServer` Registry Keys (`FUN_180003dd0`, under `HKLM` or `HKCU`)
1. **`Software\Classes\CLSID\{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7d0}`**:
   - `(Default)` (`REG_SZ`): `"飞牛同步传统右键菜单"`
   - `"ContextMenuOptIn"` (`REG_SZ`): `""` (empty string)
2. **`Software\Classes\CLSID\{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7d0}\InprocServer32`**:
   - `(Default)` (`REG_SZ`): DLL path obtained from `GetModuleFileNameW(hInstance, ...)`
   - `"ThreadingModel"` (`REG_SZ`): `"Apartment"`
3. **Six `ContextMenuHandlers` registrations** (`...\<Target>\shellex\ContextMenuHandlers\FnSyncTraditionalMenu`):
   - `Software\Classes\*\shellex\ContextMenuHandlers\FnSyncTraditionalMenu`
   - `Software\Classes\AllFileSystemObjects\shellex\ContextMenuHandlers\FnSyncTraditionalMenu`
   - `Software\Classes\Directory\shellex\ContextMenuHandlers\FnSyncTraditionalMenu`
   - `Software\Classes\Directory\Background\shellex\ContextMenuHandlers\FnSyncTraditionalMenu`
   - `Software\Classes\Folder\shellex\ContextMenuHandlers\FnSyncTraditionalMenu`
   - `Software\Classes\Drive\shellex\ContextMenuHandlers\FnSyncTraditionalMenu`
   - Value for each: `(Default)` (`REG_SZ`) = `"{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7d0}"`.
4. **Approved Shell Extensions**:
   - Key: `Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved`
   - Value Name (`REG_SZ`): `"{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7d0}"`
   - Value Data: `"飞牛同步传统右键菜单"`
5. Calls `SHChangeNotify(SHCNE_ASSOCCHANGED /* 0x8000000 */, SHCNF_IDLIST /* 0 */, NULL, NULL)`.

#### `DllUnregisterServer` (`FUN_1800046f0`)
- Always removes all 8 keys + the `Approved` value under **`HKCU` (`param_2 = 0`)**.
- If `TokenElevation != 0`, runs the same deletion pass against **`HKLM` (`param_2 = 1`)**, then calls `SHChangeNotify(0x8000000, 0, NULL, NULL)`.

### 4.2 COM Interfaces & Menu Behavior

`FUN_1800080e0` implements `IUnknown`, `IInspectable`, `IAgileObject`, `IMarshal`, `IShellExtInit` (`000214e8-0000-0000-C000-000000000046`), and `IContextMenu` (`000214e4-0000-0000-C000-000000000046`). (`IContextMenu2` / `IContextMenu3` are not implemented.)

1. **`IShellExtInit::Initialize`** (`FUN_18000a360`):
   - Primary path: `SHCreateShellItemArrayFromDataObject(pDataObj, IID_IShellItemArray /* b63ea76d-1f85-456f-a19c-48159efa858b */)` -> iterates items and collects `SIGDN_FILESYSPATH` (`0x80058000`).
   - Fallback path: queries `CF_HDROP` (`FORMATETC.cfFormat = 0xf`) and extracts paths via `DragQueryFileW`.
2. **`IContextMenu::QueryContextMenu`** (`FUN_180009230` + `FUN_18000b160`):
   - If `CMF_DEFAULTONLY` (`uFlags & 1`) is set or `files.is_empty()`, returns `0` (`MAKE_HRESULT(SEVERITY_SUCCESS, 0, 0)`).
   - Queries `\\.\pipe\FnSyncContextMenu` (`QueryMenuStates`) using the same 500 ms SipHash cache.
   - If `has_running_task == true` or IPC fails (`None`) or `FUN_18000c6d0` produces zero enabled commands, stores an empty command list and returns `0`.
   - Otherwise, `FUN_18000b160`:
     - Calls `CreatePopupMenu()`.
     - Loops over filtered enabled command indices `0..k-1`, assigning sequential menu IDs `idCmdFirst + slot`, calling `AppendMenuW(hSubMenu, MF_STRING /* 0 */, idCmdFirst + slot, label)` and `SetMenuItemBitmaps(hSubMenu, idCmdFirst + slot, MF_BYCOMMAND /* 0 */, hBmp, hBmp)`.
     - Inserts the submenu into the parent menu via `InsertMenuW(hMenu, indexMenu, MF_BYPOSITION | MF_POPUP /* 0x410 */, (UINT_PTR)hSubMenu, L"飞牛同步")`, and attaches the icon via `SetMenuItemBitmaps(hMenu, indexMenu, MF_BYPOSITION /* 0x400 */, hBmp, hBmp)`.
     - Returns `enabled_indices.len()` (`MAKE_HRESULT(SEVERITY_SUCCESS, 0, count)`).
3. **Icon Bitmap Loading** (`FUN_18000b4c0`, cached in `OnceLock` at `DAT_18005b000`/`DAT_18005b008`):
   - Searches candidates in order:
     1. `%LOCALAPPDATA%\飞牛同步\assets\provider.ico`
     2. `<dll_dir>\assets\provider.ico`
     3. `<dll_dir>\provider.ico`
   - Loads `16x16` icon via `LoadImageW(NULL, path, IMAGE_ICON /* 1 */, 16, 16, LR_LOADFROMFILE | LR_DEFAULTSIZE /* 0x50 */)`, calls `GetIconInfo`, deletes `hbmMask` (`DeleteObject`), destroys the `HICON` (`DestroyIcon`), and retains `hbmColor` (`HBITMAP`) for `SetMenuItemBitmaps`.
4. **`IContextMenu::GetCommandString`** (`FUN_180008f50`):
   - Maps `idCmd` offset into the cached `enabled_indices` vector; handles `GCS_VERBA (0)`, `GCS_HELPTEXTA (1)`, `GCS_VERBW (4)`, `GCS_HELPTEXTW (5)`:

| Index | Label (`QueryContextMenu`) | Canonical Verb (`GCS_VERB*`) | Help Text (`GCS_HELPTEXT*`) |
|---:|---|---|---|
| `0` | `下载文件` | `download` | `Download selected files` |
| `1` | `释放空间` | `free_space` | `Free local disk space` |
| `2` | `始终存储本地` | `always_stay_local` | `Always keep selected files on this device` |
| `3` | `取消始终存储本地` | `cancel_always_stay_local` | `Allow selected files to be online-only again` |

5. **`IContextMenu::InvokeCommand`** (`FUN_180008560`):
   - Supports both integer command offset (`HIWORD(lpVerb) == 0`, indexing into the last `QueryContextMenu` enabled list) and string verb (`HIWORD(lpVerb) != 0`, matching `"download"`, `"free_space"`, `"always_stay_local"`, or `"cancel_always_stay_local"`).
   - Sends `{"Invoke":{"command":"...","files":[...]}}` over `\\.\pipe\FnSyncContextMenu`.

### 4.3 Differences Between `trim_ext.dll` and `trim_menu_ext.dll`

| Dimension | `trim_ext.dll` | `trim_menu_ext.dll` |
|---|---|---|
| Primary CLSID | `{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7c8}` (+ `{20000000-...-0001}`) | `{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7d0}` |
| Registration | MSIX sparse manifest `com:SurrogateServer` (out-of-proc STA `dllhost.exe`); **no** `DllRegisterServer` | Self-registration via `DllRegisterServer`/`DllUnregisterServer` (`HKLM` if elevated, else `HKCU`) + `ContextMenuOptIn` + `Approved` |
| COM Interfaces | `IExplorerCommand` + `IEnumExplorerCommand` + stubbed `IStorageProviderItemPropertySource`, `IStorageProviderPropertyCapabilities`, `IThumbnailProvider`, `IStorageProviderBanners` | `IShellExtInit` + `IContextMenu` (`Initialize`, `QueryContextMenu`, `InvokeCommand`, `GetCommandString`) |
| Submenu Labels | Verbose (`将云端文件下载到本地`, `释放本地磁盘空间`, `始终存储本地`, `取消始终存储本地`) | Compact (`下载文件`, `释放空间`, `始终存储本地`, `取消始终存储本地`) |
| Help / Tooltip Strings | Chinese tooltips (`下载文件`, `释放空间`, `始终存储本地`, `取消始终存储本地`) | English help strings (`Download selected files`, `Free local disk space`, ...) |
| Icon Handling | Returns path string `%LOCALAPPDATA%\飞牛同步\assets\provider.ico` only (no DLL-dir fallback) | Loads `16x16` `HBITMAP` via `LoadImageW` + `GetIconInfo`; falls back to `<dll_dir>\assets\provider.ico` and `<dll_dir>\provider.ico` |
| `Invoke` Verb Input | Fixed per child `IExplorerCommand` instance (`u8` index `0..3`) | Handles both `MAKEINTRESOURCE` integer offset and ASCII canonical verb string |
| Named-Pipe Wire Protocol | `\\.\pipe\FnSyncContextMenu`, raw message-mode JSON, `500 ms` SipHash cache | Identical wire protocol & `500 ms` SipHash cache |

---

## 5. `FnSyncIdentity.msix` & Isolated ARM64 Test Sparse MSIX Guide

### 5.1 Package Structure & Authenticode Signature
- **Archive Contents**:
  - `AppxManifest.xml` (3,994 B)
  - `AppxBlockMap.xml` (920 B)
  - `[Content_Types].xml` (448 B)
  - `Assets\icon.png`, `Assets\Square44x44Logo.png`, `Assets\Square150x150Logo.png`
  - `AppxSignature.p7x`
- **Production Signature**:
  - Status: `Valid`
  - Subject: `CN=广州铁刃智造技术有限公司, O=广州铁刃智造技术有限公司, STREET=海珠区海洲路18号3101室（自编01）（仅限办公）, L=广州市, S=广东省, C=CN, OID.1.3.6.1.4.1.311.60.2.1.1=GUANGZHOU, OID.1.3.6.1.4.1.311.60.2.1.2=GUANGDONG, OID.1.3.6.1.4.1.311.60.2.1.3=CN, SERIALNUMBER=91440105MAC6DH9D5Q, OID.2.5.4.15=Private Organization`
  - Issuer: `CN=GlobalSign GCC R45 EV CodeSigning CA 2020, O=GlobalSign nv-sa, C=BE`
  - Thumbprint: `DCBF5F0486A28FA24152FF26552D7FDF1C190D2E`

### 5.2 Manifest Anatomy (`AppxManifest.xml`)
- `<Identity Name="com.fn-sync-client.app" Publisher="CN=广州铁刃智造技术有限公司, ..." Version="0.1.8.1" ProcessorArchitecture="neutral" />`
- `<Properties>`:
  - `<DisplayName>飞牛同步</DisplayName>`
  - `<PublisherDisplayName>广州铁刃智造技术有限公司</PublisherDisplayName>`
  - `<Logo>Assets\icon.png</Logo>`
  - `<uap10:AllowExternalContent>true</uap10:AllowExternalContent>` (enables sparse external-location deployment)
- `<Dependencies>`: `<TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19000.0" MaxVersionTested="10.0.22621.0" />`
- `<Application Id="TrimSync" Executable="_fn-sync-client.exe" uap10:TrustLevel="mediumIL" uap10:RuntimeBehavior="win32App">` (`AppListEntry="none"`):
  - `<desktop3:Extension Category="windows.cloudFiles">`:
    - `CustomStateHandler`, `ThumbnailProviderHandler`, `ExtendedPropertyHandler`, `BannersHandler` -> `20000000-0000-0000-0000-000000000001`
    - `<desktop3:CloudFilesContextMenus><desktop3:Verb Id="TrimSyncMenu" Clsid="3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7c8" /></desktop3:CloudFilesContextMenus>`
  - `<com:Extension Category="windows.comServer">`:
    - `<com:SurrogateServer AppId="3f8a7b2c-9d4e-5f6a-0000-000000000000" DisplayName="飞牛同步 Shell Extension">`
      - `Class Id="3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7c8" Path="trim_ext.dll" ThreadingModel="STA"`
      - `Class Id="20000000-0000-0000-0000-000000000001" Path="trim_ext.dll" ThreadingModel="STA"`
- `<Capabilities>`: `internetClient`, `rescap:runFullTrust`, `rescap:unvirtualizedResources`.

### 5.3 Rebuilding & Self-Signing an Isolated Test Sparse MSIX on Windows 11 ARM64

Windows 10 SDK `10.0.26100.0` ARM64 tools are installed on this host at:
- `C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\arm64\makeappx.exe`
- `C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\arm64\signtool.exe`

#### Collision-Avoidance Rules (vs Production `com.fn-sync-client.app`)
To test without touching `C:\Users\Sunny\AppData\Local\飞牛同步\` or colliding with the running production package/COM registrations, change **all five** identifiers:
1. `<Identity Name="com.fn-sync-test.re" Publisher="CN=FnSyncTestCert" ... />` (never reuse `com.fn-sync-client.app` or `com.fn-sync-client-dev.app`).
2. `<Application Id="TrimSyncTest" Executable="test_host.exe" ...>` pointing to an external test directory (e.g., `C:\TestSparseRoot\`) containing the test executable, test `trim_ext.dll` (and/or test `Assets\`).
3. New `SurrogateServer AppId` GUID (e.g., `aaaaaaaa-0000-0000-0000-000000000001`).
4. New `CloudFilesContextMenus/Verb` `Id` and `Clsid` GUID (e.g., `aaaaaaaa-0000-0000-0000-000000000002`), matching the custom test COM server's `DllGetClassObject` CLSID.
5. New provider handler `Clsid` GUID (e.g., `aaaaaaaa-0000-0000-0000-000000000003`) for `CustomStateHandler` / `ThumbnailProviderHandler` / `ExtendedPropertyHandler` / `BannersHandler` (or omit unused handler elements).

#### ARM64 Architecture Note
- Because `trim_ext.dll` is packaged inside a `<com:SurrogateServer>`, COM activates it out-of-process inside `dllhost.exe`. On Windows 11 ARM64, keeping `ProcessorArchitecture="neutral"` allows an `x64` COM DLL to run inside an emulated `x64` `dllhost.exe` surrogate even though `explorer.exe` is native ARM64, **or** you can compile your test COM DLL as `aarch64-pc-windows-msvc` (`arm64`) and set `ProcessorArchitecture="arm64"`. (Note: in-process `trim_menu_ext.dll`-style extensions loaded directly into ARM64 `explorer.exe` must be `arm64` or `arm64ec`.)

#### Step-by-Step Build, Sign & Sideload Commands (PowerShell)
```powershell
$SdkBin = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\arm64"
$PkgSrc = "C:\TestSparsePkg\pkg_layout"     # Contains AppxManifest.xml + Assets\*.png
$ExtDir = "C:\TestSparsePkg\external_root"  # Contains test_host.exe + test trim_ext.dll
$OutMsix = "C:\TestSparsePkg\FnSyncTestIdentity.msix"
$PfxPath = "C:\TestSparsePkg\FnSyncTest.pfx"
$CerPath = "C:\TestSparsePkg\FnSyncTest.cer"
$PfxPass = ConvertTo-SecureString -String "TestPass123!" -Force -AsPlainText

# 1. Create a self-signed code-signing cert whose Subject matches Identity/@Publisher
$cert = New-SelfSignedCertificate `
  -Type Custom `
  -Subject "CN=FnSyncTestCert" `
  -KeyUsage DigitalSignature `
  -FriendlyName "FnSync Isolated Test Signing" `
  -CertStoreLocation "Cert:\CurrentUser\My" `
  -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.3", "2.5.29.19={text}")

Export-PfxCertificate -Cert $cert -FilePath $PfxPath -Password $PfxPass | Out-Null
Export-Certificate -Cert $cert -FilePath $CerPath | Out-Null

# Trust the self-signed cert in CurrentUser\Root (or LocalMachine\TrustedPeople with elevation)
Import-Certificate -FilePath $CerPath -CertStoreLocation "Cert:\CurrentUser\Root" | Out-Null

# 2. Pack sparse MSIX using ARM64 makeappx.exe
& "$SdkBin\makeappx.exe" pack /d $PkgSrc /p $OutMsix /nv /o

# 3. Sign with SHA256 using ARM64 signtool.exe (/fd SHA256 must match Publisher)
& "$SdkBin\signtool.exe" sign /fd SHA256 /a /f $PfxPath /p "TestPass123!" $OutMsix

# 4. Register sparse package against isolated ExternalLocation (requires Developer Mode or trusted cert)
Add-AppxPackage -Path $OutMsix -ExternalLocation $ExtDir

# 5. Cleanup after testing
Get-AppxPackage -Name "com.fn-sync-test.re" | Remove-AppxPackage
```
