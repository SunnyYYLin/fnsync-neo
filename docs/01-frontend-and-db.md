# 01 — Frontend Assets, Tauri v2 IPC Surface, Error Mappings, Auth Workflows, and Local Database Schema

Target inspected:
- Binary: `C:\Users\Sunny\AppData\Local\飞牛同步\fn-sync-client.exe` (x64 Rust / Tauri v2)
- Extracted frontend directory: [extracted_ui](file:///c:/Users/Sunny/Projects/RE/re_work/extracted_ui)
- Local DB directory (DDL-only inspection via `SELECT sql FROM sqlite_master` on temporary read-only copies): `C:\Users\Sunny\AppData\Roaming\com.fn-sync-client.app\`

---

## 1. Embedded Tauri v2 Frontend Assets Extraction

Tauri v2 embeds compressed web assets inside `.rdata` of `fn-sync-client.exe` as a contiguous table of 32-byte records:

| Offset | Size | Field | Description |
| --- | --- | --- | --- |
| `+0x00` | 8 | `path_ptr` | Virtual address (`u64` LE) to UTF-8 asset path (e.g., `"/index.html"`) |
| `+0x08` | 8 | `path_len` | Byte length of `path_ptr` (`u64` LE) |
| `+0x10` | 8 | `data_ptr` | Virtual address (`u64` LE) to Brotli-compressed payload |
| `+0x18` | 8 | `data_len` | Byte length of compressed payload (`u64` LE) |

- **PE Details**: `ImageBase = 0x140000000`, `.rdata` at `VA 0x25cb000` (`Raw 0x25c9a00`, `RSize 0x10e3600`).
- **Asset Table Range**: Raw file offsets `0x2b13428..0x2b143e8` (**126 assets**).
- **Extraction Script**: [extract_assets.js](file:///c:/Users/Sunny/Projects/RE/re_work/extracted_ui/extract_assets.js) (uses Node.js built-in `zlib.brotliDecompressSync`).

### Key Extracted Files

| Asset Path | Compressed (B) | Extracted (B) | Purpose |
| --- | ---: | ---: | --- |
| `/index.html` | 928 | 2,521 | Entry HTML; sets `brand = 'cn'` (`飞牛同步` vs `'FygoSync'`), dark-mode `theme-mode="dark"`, Win10 border class |
| `/assets/index-j0OzAfN8.js` | 701,910 | 2,946,003 | Full bundled React + TanStack Router/Query + Semi Design + Tolgee i18n + `tauri-specta` bindings |
| `/assets/index-D7bMY7MM.css` | 64,235 | 666,269 | Application stylesheet (Tailwind + Semi Design tokens) |
| `/vconsole.min.js` | 70,080 | 286,378 | Debug console injected when `is_webview_debug()` returns `true` |
| `/guide-{light,dark}-{0,1,2}.json`, `guide-*-1.g.json`, `guide-*-2.png` | — | — | Lottie animations & onboarding graphics for empty-task wizard |
| `/assets/{bisynchronous,downloadonly,uploadonly}_*.png` + `dark_*.png` | — | — | Sync mode selector illustrations (light & dark themes) |
| `/assets/*` (file-type & empty-state PNG/SVG icons) | — | — | File/folder/storage/empty-state UI icons |

---

## 2. Tauri v2 Commands Inventory (`commands$1` & Plugins)

All custom Rust commands are exposed via `tauri-specta` in `const commands$1 = { ... }` inside [index-j0OzAfN8.js](file:///c:/Users/Sunny/Projects/RE/re_work/extracted_ui/assets/index-j0OzAfN8.js) (81 commands total), plus 2 `plugin:mdns` commands and standard Tauri v2 plugin commands.

> Note on type precision: Request parameter keys and JS-referenced fields are directly observed from `commands$1` and JS call sites; Rust serde struct definitions for uncalled commands (`connect_nas`, `add_log`, etc.) were cross-checked against static `.rdata` serde metadata in `fn-sync-client.exe`. Fields whose exact Rust primitive width (`i64` vs `i32` vs `String`) is not printed in JS are noted with `number` / `string` per TypeScript semantics.

### 2.1 App, System, Debug & Logging Commands

| JS Method | Tauri Command | Arguments | Return Type | Notes |
| --- | --- | --- | --- | --- |
| `getGitHash()` | `get_git_hash` | none | `Promise<string>` | Displayed next to app version in Settings |
| `appQuit()` | `app_quit` | none | `Promise<void>` | Quits application (tray bar footer / language fallback) |
| `appRestart()` | `app_restart` | none | `Promise<void>` | Restarts app (used on language change with 3x retry + `app_quit` fallback) |
| `getOwnPid()` | `get_own_pid` | none | `Promise<number>` | Unused in JS bundle |
| `isWebviewDebug()` | `is_webview_debug` | none | `Promise<boolean>` | If `true`, dynamically loads `/vconsole.min.js` |
| `getTrafficQuery()` | `get_traffic_query` | none | `Promise<TrafficStat>` | Polled every 999 ms during `SyncTotalStatus.Syncing` |
| `setSyncSdkLocale(language)` | `set_sync_sdk_locale` | `{ language: string }` | `Promise<void>` | Syncs i18n locale (`"en"`, `"zh"`, `"ja-JP"`) to Rust backend |
| `openBrowser(url)` | `open_browser` | `{ url: string }` | `Promise<void>` | Opens external URL (e.g. `https://fnnas.com/fn-connect`) |
| `getAppLogDir()` | `get_app_log_dir` | none | `Promise<string>` | Unused in JS bundle |
| `exportLogFile()` | `export_log_file` | none | `Promise<string>` | Exports `sync-logs-%Y-%m-%d_%H%M%S.zip` to Downloads dir, returns zip path |
| `openWindow(activeTab)` | `open_window` | `{ activeTab: string \| null }` | `Promise<void>` | Used from `/bar-page` (`"setting"` or `null` for main window) |
| `getDeviceId()` | `get_device_id` | none | `Promise<string>` | Unused in JS bundle |
| `revealItemInDir(path)` | `reveal_item_in_dir` | `{ path: string }` | `Promise<void>` | Reveals exported log zip or log-table file in Explorer/Finder |

### 2.2 NAS Connection, Client Lifecycle & RPC Commands

| JS Method | Tauri Command | Arguments | Return Type | Notes |
| --- | --- | --- | --- | --- |
| `connectNas(config)` | `connect_nas` | `{ config: NasConnectionConfig }` | `Promise<unknown>` | Legacy password login (unused in OAuth UI); see §2.10 |
| `connectNasByAuth(config)` | `connect_nas_by_auth` | `{ config: OauthConnectionConfig }` | `Promise<string>` | Returns new `nas_acc_id` string on success, or error string key (see §4.3) |
| `createNasClient(connType, address)` | `create_nas_client` | `{ connType: string, address: string }` | `Promise<unknown>` | Unused in JS bundle |
| `deleteNasClient(connectionId)` | `delete_nas_client` | `{ connectionId: number }` | `Promise<void>` | Closes & removes active NAS client by `nas_acc_id` |
| `getAddrType(connType, address)` | `get_addr_type` | `{ connType: string, address: string }` | `Promise<AddrType>` | Returns `"lan" \| "p2p" \| "proxy" \| "v4" \| "v6" \| "host" \| "ip"` (polled every 5 s) |
| `sendMessageFromConnectionId(connectionId, message, isHmacSha256Params)` | `send_message_from_connection_id` | `{ connectionId: number, message: Record<string, unknown>, isHmacSha256Params: boolean }` | `Promise<any>` | Sends signed JSON RPC over NAS client (`isHmacSha256Params = true` in all UI calls) |
| `sendMessageFromTempConn(address, connType, message, reqid)` | `send_message_from_temp_conn` | `{ address: string, connType: string, message: Record<string, unknown>, reqid: string }` | `Promise<any>` | Unused in JS bundle |
| `deleteTempConn(address, connType)` | `delete_temp_conn` | `{ address: string, connType: string }` | `Promise<void>` | Unused in JS bundle |
| `checkTrimAddress(connType, address)` | `check_trim_address` | `{ connType: string, address: string }` | `Promise<void>` | Rejects with error key string (`no_device_detected`, `fnid_not_found`, `host_not_found`, `fn_sync_server_not_found`) |
| `checkOauthSecurityCode(url)` | `check_oauth_security_code` | `{ url: string }` | `Promise<boolean>` | Validates `/c/<securityCode>` URL when present |
| `openOauthWindow(url, connType, accountId)` | `open_oauth_window` | `{ url: string, connType: string, accountId: number \| null }` | `Promise<void>` | Opens OAuth webview; result arrives via `"oauth-result"` event |
| `closeOauthWindow()` | `close_oauth_window` | none | `Promise<void>` | Called in modal `afterClose` |
| `putAuthResult(data)` | `put_auth_result` | `{ data: unknown }` | `Promise<void>` | Unused in main JS (likely invoked from OAuth child window) |

### 2.3 Cloud File Domains Commands (macOS FileProvider / Cross-Platform Wrapper)

| JS Method | Tauri Command | Arguments | Return Type | Notes |
| --- | --- | --- | --- | --- |
| `addFileDomain(name, id)` | `add_file_domain` | `{ name: string, id: string }` | `Promise<void>` | Unused in JS bundle |
| `listFileDomains()` | `list_file_domains` | none | `Promise<unknown[]>` | Unused in JS bundle |
| `removeFileDomain(domainIdentifier)` | `remove_file_domain` | `{ domainIdentifier: string }` | `Promise<void>` | Unused in JS bundle |

### 2.4 Sync Logs Commands (`log.sqlite` / `database.sqlite`)

| JS Method | Tauri Command | Arguments | Return Type | Notes |
| --- | --- | --- | --- | --- |
| `queryLogs(params)` | `query_logs` | `{ params: GetLogsParams }` | `Promise<QueryLogsResponse>` | Paginated query (`{ total, list }`) |
| `getLogsBySize(size)` | `get_logs_by_size` | `{ size: number }` | `Promise<LogRow[]>` | Used in tray `/bar-page` (`100 - extendedLogs.length`) |
| `addLog(log)` | `add_log` | `{ log: LogEntry }` | `Promise<void>` | Unused in JS bundle |
| `clearAllLogs()` | `clear_all_logs` | none | `Promise<void>` | Clears log records |
| `getExtendedLogs()` | `get_extended_logs` | none | `Promise<ExtendedLog[]>` | Active/in-progress file transfer items |
| `getCompletedItems(taskId)` | `get_completed_items` | `{ taskId: number }` | `Promise<unknown[]>` | Unused in JS bundle |

### 2.5 NAS Accounts Commands (`nas_accounts` table)

| JS Method | Tauri Command | Arguments | Return Type | Notes |
| --- | --- | --- | --- | --- |
| `getAllNasAccounts()` | `get_all_nas_accounts` | none | `Promise<NasAccount[]>` | Lists all saved NAS accounts |
| `addNasAccount(account)` | `add_nas_account` | `{ account: NasAccountEntry }` | `Promise<number>` | Unused in JS bundle |
| `deleteNasAccount(id)` | `delete_nas_account` | `{ id: number }` | `Promise<void>` | Rejects with `"exists_task_failed"` if tasks still reference account |
| `getNasAccountById(id)` | `get_nas_account_by_id` | `{ id: number }` | `Promise<NasAccount \| null>` | Fetches account by SQLite `id` |
| `getNasAccountByNasId(nasId)` | `get_nas_account_by_nas_id` | `{ nasId: string }` | `Promise<NasAccount \| null>` | Checks if `machineId` (`nas_id`) is already connected |
| `updateNasConnTypeById(id, connType, address)` | `update_nas_conn_type_by_id` | `{ id: number, connType: string, address: string }` | `Promise<void>` | Updates connection method and cascading task `address`/`conn_type` |
| `updateNasAccountPassword(id, username, password, token, longToken)` | `update_nas_account_password` | `{ id: number, username: string, password: string, token: string, longToken: string }` | `Promise<void>` | Legacy password credential update (unused in OAuth UI) |
| `updateNasAccountByAuth(id, username, token, longToken, secret, cookie)` | `update_nas_account_by_auth` | `{ id: number, username: string, token: string, longToken: string, secret: string, cookie: string }` | `Promise<void>` | Updates OAuth tokens/secret/cookie on reconnect |
| `getNasAccountByAddressAndUsername(address, username)` | `get_nas_account_by_address_and_username` | `{ address: string, username: string }` | `Promise<NasAccount \| null>` | Unused in JS bundle |
| `getEncryptData(encryptedData)` | `get_encrypt_data` | `{ encryptedData: string }` | `Promise<string>` | Unused in JS bundle |
| `cmdSetFirstLoginState(nasAccId)` | `cmd_set_first_login_state` | `{ nasAccId: number }` | `Promise<void>` | Marks/resets first-login state after auth update |

### 2.6 System Settings Commands (`system_table`)

| JS Method | Tauri Command | Arguments | Return Type | Notes |
| --- | --- | --- | --- | --- |
| `getAllSystemTable()` | `get_all_system_table` | none | `Promise<SystemTableEntry[]>` | Returns `[{ key, value }, ...]` |
| `updateSystemTable(key, value)` | `update_system_table` | `{ key: string, value: string }` | `Promise<void>` | Keys converted from camelCase to `snake_case` |

### 2.7 Tasks, Filter Rules, Status & Control Commands

| JS Method | Tauri Command | Arguments | Return Type | Notes |
| --- | --- | --- | --- | --- |
| `getAllTasks()` | `get_all_tasks` | none | `Promise<Task[]>` | Lists all sync tasks |
| `getTaskById(id)` | `get_task_by_id` | `{ id: number }` | `Promise<Task>` | Single task lookup |
| `getNextTaskId()` | `get_next_task_id` | none | `Promise<number>` | Used prior to task creation (`get_macos_cloud_pc_path`, `MoreRuleDialog`) |
| `getTaskCount(taskId)` | `get_task_count` | `{ taskId: number }` | `Promise<number>` | Unused in JS bundle |
| `getTasksIdAndStatusByNasAccId(nasAccId)` | `get_tasks_id_and_status_by_nas_acc_id` | `{ nasAccId: number }` | `Promise<[number, number][]>` | Returns `[task_id, status]` pairs; UI iterates `It[0]` to `reloadTask` |
| `validateAppName(name)` | `validate_app_name` | `{ name: string }` | `Promise<void>` | Validates task name uniqueness/characters; rejects with error string |
| `getMacosCloudPcPath(name, taskId)` | `get_macos_cloud_pc_path` | `{ name: string, taskId: number }` | `Promise<string>` | Computes macOS FileProvider domain local path |
| `addTask(task)` | `add_task` | `{ task: TaskEntryCreate }` | `Promise<number>` | Creates task & returns assigned `task_id` |
| `updateTask(id, updateData)` | `update_task` | `{ id: number, updateData: TaskEntryUpdate }` | `Promise<void>` | Updates task (`name`, `mode`, `filter_rule`, etc.) |
| `deleteTask(id)` | `delete_task` | `{ id: number }` | `Promise<void>` | Deletes task and unregisters provider if `open_cloud` |
| `validateTaskNasDirExists(taskId, mode)` | `validate_task_nas_dir_exists` | `{ taskId: number, mode: string }` | `Promise<void>` | Pre-check before saving task edits |
| `updateTaskStatus(id, status)` | `update_task_status` | `{ id: number, status: number }` | `Promise<void>` | Unused in JS bundle |
| `getFilterRuleByTaskId(taskId)` | `get_filter_rule_by_task_id` | `{ taskId: number }` | `Promise<TaskFilterRuleDb>` | Fetches `task_filter_rules` row |
| `editOpenCloud(taskId, openCloud)` | `edit_open_cloud` | `{ taskId: number, openCloud: boolean }` | `Promise<void>` | Toggles on-demand sync (`open_cloud`) on task edit |
| `getNodesWithNullField(taskId, field, includeDeleted)` | `get_nodes_with_null_field` | `{ taskId: number, field: NullableField, includeDeleted: boolean }` | `Promise<unknown[]>` | Debug click on "NAS File Path" calls `(id, "file_index", false)` |
| `getGlobalTasksStatus()` | `get_global_tasks_status` | none | `Promise<GlobalTasksStatus>` | Aggregated counts across all tasks (used in `/bar-page`) |
| `getTaskStatusSummary(taskId)` | `get_task_status_summary` | `{ taskId: number }` | `Promise<GlobalTasksStatus>` | Per-task summary (`execute_count`, `completed_count`, sizes, `time`, etc.) |
| `pauseTask(taskId)` | `pause_task` | `{ taskId: number }` | `Promise<void>` | Pauses task |
| `resumeTask(taskId)` | `resume_task` | `{ taskId: number }` | `Promise<void>` | Resumes paused task |
| `reloadTask(taskId)` | `reload_task` | `{ taskId: number }` | `Promise<void>` | Reloads task runtime after edit or NAS credential/connection update |
| `removeTasksFromMap(taskId)` | `remove_tasks_from_map` | `{ taskId: number }` | `Promise<void>` | Note: called in JS with `Ct.id` (`nas_acc_id`) before `deleteNasClient` |
| `renewTask(taskId)` | `renew_task` | `{ taskId: number }` | `Promise<void>` | Retries failed/errored task |
| `networkRestart(taskId)` | `network_restart` | `{ taskId: number }` | `Promise<void>` | Unused in JS bundle |
| `clearAllDataByTaskId(taskId)` | `clear_all_data_by_task_id` | `{ taskId: number }` | `Promise<void>` | Called when switching task `mode` in `EditTaskModal` |

### 2.8 Selective Sync Folder Tree & Path Validation Commands

| JS Method | Tauri Command | Arguments | Return Type | Notes |
| --- | --- | --- | --- | --- |
| `cmdGetFolderList(taskId)` | `cmd_get_folder_list` | `{ taskId: number }` | `Promise<unknown>` | Legacy/full tree (unused in JS) |
| `cmdGetFolderListWithParams(nasAccId, pcPath, nasPath, mode)` | `cmd_get_folder_list_with_params` | `{ nasAccId: number, pcPath: string, nasPath: string, mode: string }` | `Promise<unknown>` | Unused in JS |
| `cmdGetFolderLayer(taskId, parentRelativePath)` | `cmd_get_folder_layer` | `{ taskId: number, parentRelativePath: string }` | `Promise<FolderLayerInfo[]>` | Unused in JS |
| `cmdGetFolderLayerWithParams(nasAccId, pcPath, nasPath, mode, parentRelativePath)` | `cmd_get_folder_layer_with_params` | `{ nasAccId: number, pcPath: string, nasPath: string, mode: string, parentRelativePath: string }` | `Promise<FolderLayerInfo[]>` | Lazy-loads one folder level for Selective Sync tree |
| `saveFolderFilterPaths(taskId, folderPaths)` | `save_folder_filter_paths` | `{ taskId: number, folderPaths: string[] }` | `Promise<void>` | Persists excluded relative paths to `{task_id}_folder_settings.dat` |
| `deleteFolderFilterFile(taskId)` | `delete_folder_filter_file` | `{ taskId: number }` | `Promise<void>` | Deletes `{task_id}_folder_settings.dat` on task cancel/delete |
| `getFolderFilterPaths(taskId)` | `get_folder_filter_paths` | `{ taskId: number }` | `Promise<string[]>` | Reads excluded relative paths |
| `isPathSyncRootCommand(path)` | `is_path_sync_root_command` | `{ path: string }` | `Promise<boolean>` | Checks whether `pc_path` is already a sync root |
| `isExternalDevicePath(path)` | `is_external_device_path` | `{ path: string }` | `Promise<boolean>` | Rejects external drives during task creation |

### 2.9 Tauri Plugin Commands Observed in Bundle

- **mDNS Plugin (`commands`)**:
  - `plugin:mdns|browse_many` (`{ serviceTypes: string[] }`, called with `["_trim._tcp.local."]`)
  - `plugin:mdns|stop_browse` (no args)
- **Autostart (`plugin:autostart`)**: `is_enabled`, `enable`, `disable`
- **Updater (`plugin:updater`)**: `check`, `download` (`{ onEvent: Channel, rid, ... }`), `install` (`{ updateRid, bytesRid }`), `download_and_install`
- **Opener (`plugin:opener`)**: `open_url` (`{ url, with }`), `open_path` (`{ path, with }`)
- **Dialog (`plugin:dialog`)**: `open` (`{ options }`), `message` (`{ message, title, kind, okButtonLabel }`)
- **App & Process**: `plugin:app|version`, `plugin:process|restart`
- **Core Tauri v2**: `plugin:event|{listen, unlisten, emit, emit_to}`, `plugin:window|*`, `plugin:webview|*`, `plugin:image|*`, `plugin:resources|close`.

### 2.10 TypeScript / Rust Data Types

```ts
export type SyncMode = "bisynchronous" | "downloadonly" | "uploadonly";
export type ConnType = "ip" | "host" | "fnid";
export type AddrType = "lan" | "p2p" | "proxy" | "v4" | "v6" | "host" | "ip";
export type NullableField = "version" | "file_index" | "file_size" | "hash" | "update_at";

export interface SystemTableEntry {
  key: string;
  value: string;
}

export interface TrafficStat {
  tx: number; // upload bytes/sec
  rx: number; // download bytes/sec
}

export interface NasAccount {
  id: number;
  nas_id: string;
  uid: number;
  nas_name: string;
  address: string;
  username: string;
  conn_type: ConnType | string;
  secret_data: string;
  long_token: string;
  token: string;
  failed_code: number;
  pub_key: string;
  secret: string;
  si: string;
  computer_name: string;
  fnos_version: string;
  created_at: number;
  updated_at: number;
  cookie: string;
}

export interface NasConnectionConfig {
  conn_type: string;
  address: string;
  username: string;
  password: string;
}

export interface OauthConnectionConfig {
  conn_type: string;
  address: string;
  token: string;
  secret: string;
  long_token: string;
  cookie: string;
  uid: number;
  username: string;
  machine_id: string;
}

export interface Task {
  id: number;
  nas_acc_id: number;
  name: string;
  address: string;
  conn_type: string;
  uuid: string;
  identifier: string; // e.g. `tieren.SyncFile-${username}-${address}`
  mode: SyncMode;
  nas_path: string;
  pc_path: string;
  status: number;     // TaskStatus enum
  is_init_sync: number;
  created_at: number;
  updated_at: number;
  open_cloud: number; // 0 | 1 in DB
}

export interface TaskEntryCreate {
  name: string;
  address: string;
  conn_type: string;
  uuid: string;
  identifier: string;
  mode: SyncMode;
  nas_path: string;
  pc_path: string;
  status: number;          // 0 on creation from UI
  nas_acc_id: number;
  is_init_sync: number;    // 0 on creation from UI
  filter_rule: TaskFilterRuleDb;
  open_cloud: boolean;     // 4th field in Rust TaskEntryCreate (13 elements total)
}

export interface TaskEntryUpdate {
  // 4 elements in Rust TaskEntryUpdate; UI passes:
  name: string;
  mode: SyncMode;
  filter_rule: TaskFilterRuleDb;
  // (+ optional/4th field in Rust struct)
}

export interface TaskFilterRuleDb {
  ignore_dotfiles: number;     // 0 | 1
  enable_ignore_ext: number;   // 0 | 1
  ignore_extensions: string;   // comma-separated lowercase extensions without leading dot
  enable_size_lower: number;   // 0 | 1
  size_lower_bound: string;    // byte count as string
  enable_size_upper: number;   // 0 | 1
  size_upper_bound: string;    // byte count as string
}

export interface GlobalTasksStatus {
  processing_count: number;
  completed_count: number;
  paused_count: number;
  task_count: number;
  connecting_count: number;
  account_exception_count: number;
  task_exception_count: number;
  permission_exception_count: number;
  sync_failed_count: number;
  sync_error_count: number;
  execute_count: number;
  time: number;                 // unix seconds
  processing_file_size: number;
  completed_file_size: number;
  processing_file_count: number;
  completed_file_count: number;
}

export interface FolderLayerInfo {
  relative_path: string;
  parent_relative_path: string;
  full_path: string;
  name: string;
  source: string; // e.g. "nas" | "local" | "root" | ...
  child_existence: "has_children" | "no_children" | "unknown";
}

export interface GetLogsParams {
  page: number;
  pageSize: number | null;
  startTime: string;   // ms timestamp string or ""
  endTime: string;     // ms timestamp string or ""
  keyword: string;
  actionCode: number | null; // null when -100 ("All")
  isDir: number | null;
  taskId: number | null;     // null when 0 ("All Tasks")
  status: number | null;     // null when -100 ("All"); 0=Failed, 1=Success
}

export interface LogEntry {
  task_id: number;
  action_code: number;
  is_dir: number;
  name: string;
  path: string;
  status: number;
  failed_code: number;
  failed_text: string | null;
  sync_folder: string;
  payload: string | null;
}

export interface LogRow extends LogEntry {
  id: number;
  created_at: number; // ms timestamp
  file_size?: number;
  progress?: number;
}

export interface ExtendedLog {
  name: string;
  path: string;
  is_dir: number;      // 0 | 1
  file_size?: number;
  progress?: number;   // 0.0 .. 1.0
  status: number;      // 2 = in-progress, 0 = failed, 1 = success
  created_at: number;
  failed_code: number;
  action_code: number; // ActionCode
}

export interface QueryLogsResponse {
  total: number;
  list: LogRow[];
}
```

---

## 3. Tauri Events & Frontend Routes

### 3.1 Events

| Event Name | Listener Location | Payload Shape | Purpose |
| --- | --- | --- | --- |
| `update_task_status` | `/_app/task`, `/bar-page` | (trigger only; payload unused) | Refetches `getAllTasks()` / `getGlobalTasksStatus()` every 1 s for a 5 s burst |
| `progress` | `/_app/task` (`initializeProgressState`) | `{ extended_logs?: ExtendedLog[] }` | Updates live active-transfer progress store (`extendedLogs`) |
| `log-update` | `/_app/log` | (trigger only) | Refetches paginated `queryLogs` |
| `oauth-result` | `handleAuth` (`once`) | `{ code: number, msg: string, data?: { machineId, uid, user, token, longToken, secret, cookie? } }` | `code === 0` succeeds; `code === 1` means user closed/cancelled without toast; other codes show `Toast.error(msg)` |
| `navigate` | `RootComponent` (WebviewWindow) | `{ path: string }` | Navigates TanStack Router (`"/task"`, `"/log"`, `"/setting"`) |
| `deep-link://new-url` | `LoginForm` (`onOpenUrl`) | `unknown` | Logs/toasts deep-link payloads |
| `plugin:mdns:search-started-event` | `events.searchStartedEvent` | — | Defined in mDNS `makeEvents` |
| `plugin:mdns:search-stopped-event` | `events.searchStoppedEvent` | — | Defined in mDNS `makeEvents` |
| `plugin:mdns:service-found-event` | `events.serviceFoundEvent` | — | Defined in mDNS `makeEvents` |
| `plugin:mdns:service-removed-event` | `MDNSModal` | `{ instance_name: string }` | Removes disappeared LAN NAS device |
| `plugin:mdns:service-resolved-event` | `MDNSModal` | `{ service: { service_type, instance_name, hostname, addresses: string[], fn_txt: string } }` | Parses `https[=:](\d+)` from `fn_txt` (default `5667`) |
| `tauri://*` | Tauri core | standard window/webview/drag events | `resize`, `move`, `close-requested`, `destroyed`, `focus`, `blur`, `scale-change`, `theme-changed`, `window-created`, `webview-created`, `drag-*` |

### 3.2 TanStack Router Tree

- `/` -> redirects to `/task`
- `/_app` (sidebar layout + `CreateTask` + `UpdateModal`, loader calls `fetchAppSettings()`):
  - `/_app/task` — Sync tasks grouped by `nas_acc_id`, status summary polling (1 s), `RenderNasInfo` (5 s address type polling)
  - `/_app/log` — Infinite-scroll virtualized sync logs table (`?taskId=<number>`)
  - `/_app/setting` — Language, autostart, auto-update, log retention (`logSaveSize`, `logSaveDay`), global upload/download speed limits (`KB/s`, `0..9999999`, `-1` = unlimited), log export
- `/bar-page` — System tray popup window (sync total status, live speeds, active `extendedLogs` + completed recent logs, footer links to `"setting"`, main app, `https://fnnas.com/fn-connect`, quit)

---

## 4. Enums & Error Code Mappings

### 4.1 Sync Mode Enum (`modes`)

| Value | i18n Key | English Label | Chinese Label | Description |
| --- | --- | --- | --- | --- |
| `"bisynchronous"` | `sync.mode.twoWay` | Two-way Sync | 双向同步 | Real-time bidirectional sync; **only mode supporting `open_cloud` (on-demand sync)** |
| `"downloadonly"` | `sync.mode.downloadOnly` | Download Only | 仅下载 | NAS -> PC only; deletes on NAS do not delete local PC files |
| `"uploadonly"` | `sync.mode.uploadOnly` | Upload Only | 仅上传 | PC -> NAS only; deletes on PC do not delete NAS files |

UI rules:
- When selecting `downloadonly` or `uploadonly` in `RuleForm`, `open_cloud` is forced `false`.
- In `EditTaskModal`, if `open_cloud` is already enabled (`task.open_cloud === 1`), switching to `uploadonly` or `downloadonly` is **disabled**, and unchecking `open_cloud` is disabled.

### 4.2 Status & Action Enums

```ts
export const TaskStatus = {
  INIT: 1,                  // Connecting..
  SYNCING: 2,               // Syncing (shows % and total/transferred counts)
  PAUSED: 3,                // Paused
  COMPLETED: 4,             // Sync Completed
  FAILED: 5,                // Status Error (shows failure timestamp, error count, View details)
  SEGMENT_COMPLETED: 6,     // Partial Success (orange check)
  ERROR: 7,                 // Sync Failed
  IDLE: 8,                  // Sync Completed
  ACCOUNT_ERROR: 9,         // Account Error
  FAILED_LOCAL_DIR: 10,     // Status Error ("Local directory missing or no permission")
  FAILED_NAS_DIR: 11,       // Status Error ("NAS directory missing or no permission")
  VERSION_INCORRECT: 12,    // "Current client version cannot connect"
  NAS_NO_ACL_SUPPORT: 14,   // "NAS service error"
  NAS_NO_PERM: 15,          // "Permission error"
  NAS_FILE_NOT_EXISTS: 16,  // Status error (highlights NAS path missing/no permission)
  SECURITY_CODE_ERROR: 17,  // "Security code error, please edit again"
} as const;

export enum SyncTotalStatus {
  NoTask = 0,
  Syncing = 1,
  Completed = 2,
  Paused = 3,
  AccountError = 5,
  SyncFailed = 6,
  StatusError = 7,
  Connecting = 8,
  PermissionError = 9,
}

export enum ActionCode {
  Upload = 1,
  Download = 2,
  Delete = 3,
  Rename = 4,
  Exception = 5,
  MetaCreate = 6, // "Metadata downloaded" / "下载元数据"
  Move = 7,
}

export enum EStep {
  Device = 1,
  Rule = 2,
  Path = 3,
}
```

Priority order for computing `SyncTotalStatus` in `/bar-page` from `GlobalTasksStatus`:
1. `task_count === 0` -> `NoTask`
2. `paused_count === task_count` -> `Paused`
3. `connecting_count > 0` -> `Connecting`
4. `account_exception_count > 0` -> `AccountError`
5. `permission_exception_count > 0` -> `PermissionError`
6. `task_exception_count > 0` -> `StatusError`
7. `sync_failed_count > 0` -> `SyncFailed`
8. `processing_count > 0 && execute_count > 0` -> `Syncing`
9. `completed_count === execute_count` -> `Completed`
10. `sync_error_count > 0` -> `SyncFailed`
11. fallback -> `NoTask`

Other JS enums:
- `L$3` (NAS path prefixes): `Storage="vol"`, `External="vol00"`, `OtherShare="vol01"`, `Remote="vol02"`, `ShareLink="vol-1"`
- `k$3` (special NAS folders): `Bin=".@#local/trash"`, `AppShareFiles="@appshare"`, `TimeMachine="@timemachine"`, `Team="@team"` (`TEAM_FOLDER_MIN_TRIM_VERSION = "1.2.0"`)
- `ot` / `at` (storage categories): `0=External`, `1=Share`, `2=Mount`, `3=Storage`, `4=AppShare`, `5=Other` (+ `Bin`, `Team`)
- `N$3` (cloud drives): `1=BaiduPan`, `2=AliPan`, `3=OneOneFivePan`, `4=QuarkPan`, `5=OneTwoThreePan`, `6=OneDrivePan`, `7=GoogleDrivePan`, `8=DropboxPan`, `9=OneDriveBusiness`, `10=OneDrivePersonal`
- `pt` (remote mount): `0=Smb`, `1=Webdav`, `2=Ftp`, `3=Sftp`, `4=Nfs`

### 4.3 Error Code Mappings

#### A. Sync / File / OS Error Codes (`getErrorCodeMap`, fallback: `"Network connection error"` / `"网络连接异常"`)

| Code | i18n Key | English Meaning | Chinese Meaning |
| ---: | --- | --- | --- |
| `1` | `error.operationNotAllowed` | Operation not allowed | 操作不被允许 |
| `2`, `3` | `error.sourceFileOrPathNotExist` | Source file or path does not exist | 原文件或路径不存在 |
| `5` | `error.storageError` | Storage space error | 存储空间异常 |
| `17` | `error.fileExists` | File already exists | 文件已存在 |
| `28`, `112`, `122` | `error.diskSpaceInsufficient` | Insufficient disk space | 磁盘空间不足 |
| `66` | `error.dirExists` | Directory already exists | 目录已经存在 |
| `123` | `error.invalidFileNameSyntax` | Invalid file name, directory name, or volume label syntax | 文件名、目录名或卷标语法不正确 |
| `1001`, `1002` | `status.failed` | Failed | 失败 |
| `1003` | `error.deleteRemoteFileFailed` | Failed to delete remote file | 删除远程文件失败 |
| `1004` | `error.connectionFailed` | Connection failed | 连接失败 |
| `1005`, `1016` | `error.nasConnectionError` | NAS connection error | NAS连接异常 |
| `1006` | `error.createDirFailed` | Failed to create directory | 创建目录失败 |
| `1008` | `error.sourceFileNotExist` | Source file does not exist | 原文件不存在 |
| `1009` | `error.insufficientPermissions` | Insufficient permissions | 权限不足 |
| `1010` | `error.storageFull` | Storage space is full | 存储空间已满 |
| `1011` | `error.readOnlyFileSystem` | Read-only file system | 文件系统只读 |
| `1012` | `error.noMachineId` | No machine ID | 无机器ID |
| `1013` | `error.taskExists` | Task already exists | 任务已存在 |
| `1014` | `error.removeTaskFailed` | Failed to remove task | 移除任务失败 |
| `1017` | `error.incorrectVersion` | Incorrect version | 版本不正确 |
| `1018` | `error.fileNameTooLong` | File name too long or invalid | 文件名过长或不规范 |
| `1021` | `error.userLoginExpired` | User login info expired | 用户登录信息失效 |
| `1024` | `error.fileConflict` | File conflict | 文件冲突 |
| `9999` | `error.unknownError` | Unknown error | 未知错误 |
| `1000031` | `error.duplicateClientCreation` | Duplicate client creation | 客户端重复创建 |
| `1000039` | `error.nasStorageFull` | NAS storage is full | NAS存储空间已满 |
| `1000041` | `error.nasConnectionError502` | NAS connection error - 502 | NAS连接异常-502 |
| `1000042` | `error.fileDirNotExist` | File directory does not exist | 文件目录不存在 |
| `1000045` | `error.noTrimaclSupport` | trimacl is not supported | (fallback) |
| `1000046` | `task.nasFolderNoPermission` | Folder has no permission. Please contact the administrator | (fallback) |

#### B. NAS RPC `errno` Mapping (`getErrnoMap` / `getApiErrMsg`)

| `errno` | i18n Key | Meaning |
| ---: | --- | --- |
| `4096` | `error.systemInternalError` | Internal system error |
| `4097` | `error.systemBusy` | System busy |
| `4098` | `error.outOfMemory` | Out of memory |
| `4099` | `error.diskSpaceInsufficient` | Insufficient disk space |
| `4100` | `error.fileOrDirNotExist` | File or directory does not exist |
| `4101` | `error.invalidFileNameOrPath` | Invalid file name or path |
| `4102` | `error.fileOrDirExists` | File or directory already exists |
| `4103` | `error.storageNotExistOrMounted` | Storage space does not exist or is not mounted |
| `4104` | `error.fileNameOrPathTooLong` | File name or path length exceeds limit |
| `4105` | `error.destPathIsDir` | Destination path is a directory |
| `4112` | `error.destPathNotDir` | Destination path is not a directory |
| `4121` | `error.readOnlyFileSystem` | Read-only file system |
| `4128` | `error.io` | I/O Error |
| `4208` | `error.databaseError` | Database read/write error |
| `4224` | `error.notLoggedIn` | Not logged in (UI also shows `sync.status.accountError` on `file.mkdir`) |
| `4352` | `error.insufficientPermissions` | Insufficient permissions |
| `4386` | `error.insufficientCapacity` | Insufficient available capacity |
| `8192` | `error.paramError` | Parameter error |
| `36872` | `error.decompressPasswordRequired` | Decompression password required or incorrect |
| `37120` | `error.downloadError` | Download error |
| `37376` | `error.readConfigFailed` | Error reading config file |
| `37377` | `error.writeConfigFailed` | Error writing config file |
| `65280` | `error.invalidOperation` | Invalid operation |
| `65281` | `error.noPermission` | No permission to operate |
| `65296` | `error.alreadyExists` | Already exists |
| `65534` | `error.signatureVerificationFailed` | Signature verification failed |
| `65535` | `error.unknownError` | Unknown error |
| `196608` | `error.diskBusy` | Disk busy |
| `196609` | `error.notEnoughDisks` | Not enough disks to perform operation |
| `196610` | `error.tooManyDisks` | Too many disks |
| `196624` | `error.storagePoolNotAllowed` | Operation not allowed in current storage pool state |
| `196640` | `error.diskGroupInconsistent` | Disk group is inconsistent |
| `196656` | `error.diskSectorSizeInconsistent` | Inconsistent disk logical sector size |
| `196752` | `error.createUserDirFailed` | Failed to create user directory |
| `196753` | `error.setUserQuotaFailed` | Failed to set user quota |
| `258048` | `error.storageManagerBusy` | Storage manager is busy, please try again later |
| `327681` | `error.noAvailableStorage` | No available storage space |
| `327685` | `error.targetIsSubdirectory` | Target directory is a subdirectory of source |
| `327697` | `error.invalidFileSize` | Invalid file size |
| `327848` | `error.setSharePermissionFailed` | Failed to set share permissions |
| `327849` | `error.pathAlreadyShared` | This path is already shared |
| `327850` | `error.shareNameExists` | Share name already exists |
| `327851` | `error.remoteDirExists` | Remote directory already exists |

#### C. Address Pre-Check & Login Error Maps

- `getCheckTrimAddressErrorMap()` (rejections from `check_trim_address`):
  - `no_device_detected`, `fnid_not_found`, `host_not_found`, `fn_sync_server_not_found`
- `getErrorMap()` (string errors returned by `connect_nas_by_auth`):
  - `connect_failed`, `websocket_stream_failed`, `websocket_handshake_failed`, `401` (security code error), `add_nas_account_failed`, `get_rsa_pub_key_failed`, `login_failed`, `get_secret_failed`, `get_host_name_failed`, `get_machine_id_failed`, `"syncserver not install or has stoped"`
  - Substring check (`getAnyErrorMsg`): contains `"Version incorrect"` -> `error.clientVersionCannotConnect`; catch `"Version incorrect"` -> `error.pleaseUpgradeBothVersions`.
- `deleteNasAccount` rejection: `"exists_task_failed"` -> `error.cannotDeleteHasTask`.

---

## 5. Filter Rule & Selective Sync Schema

### 5.1 File Filter Rules (`task_filter_rules`)

- **Defaults** (`getDefaultFilterRule()`):
  - `ignore_dotfiles: true`
  - `enable_ignore_ext: true`
  - `ignore_extensions: ["lnk", "pst", "swp"]`
  - `enable_size_lower: false`, `size_lower_bound: 10240` (10 KB)
  - `enable_size_upper: false`, `size_upper_bound: 10737418240` (10 GB)
- **Validation (`MoreRuleFormComponent`)**:
  - Size input integer range: `1..9999` (`KB` / `MB` / `GB`, binary `1024` multiplier)
  - Hard upper byte limit: `100 GB` (`100 * 1024^3`)
  - When both bounds enabled: `size_lower_bound <= size_upper_bound`
  - Extensions regex: `/^[a-zA-Z0-9\-_]+$/` per tag; normalized via `.toLowerCase().replace(/^\./, "")` and deduplicated
  - Note: UI explicitly states *"tmp and temp are always filtered by the system"* (`filter.extensionsHint`)
  - Sentinel in DB read (`toTaskFilterRule`): `ignore_extensions === "~#0"` is treated as empty/ignored (`filter(x => x !== "~#0")`).

### 5.2 Selective Sync (`{task_id}_folder_settings.dat`)

- Managed by `createFileTreeLoader` + `fileTreeState` in JS and `tasks\folder_filter.rs` in Rust.
- `cmd_get_folder_layer_with_params` fetches one folder level (`FolderLayerInfo[]`) lazily.
- `get_folder_filter_paths` / `save_folder_filter_paths` read and write the minimal compressed set of **excluded relative paths** (`collectExcludedPaths`), normalized with `/` separators and no leading/trailing slashes.
- On task edit or cancel during creation, `delete_folder_filter_file` cleans up `{task_id}_folder_settings.dat`.

---

## 6. Cloud Files / On-Demand Sync UI Strings & Shell IPC

### 6.1 Frontend UI Strings & Platform Behavior

- **Toggle label**: `task.typedetails` = `"on-demand sync"` / `"按需同步"`, shown only when `mode === "bisynchronous"` (`onDemandHelpUrl = "https://help.fnnas.com/articles/v1/sync/on-demand-sync"`).
- **Default**: New tasks default `open_cloud = true` (`TaskContent` `useEffect`).
- **Delete task confirmations**:
  - Standard (`open_cloud === 0`): *"Delete selected task? Only the task will be deleted, synced files will be retained."* / *"确定要删除所选任务？仅删除任务，并不会删除已同步文件。"*
  - Windows On-Demand (`open_cloud === 1`): *"Delete selected task? Downloaded files will be kept, and undownloaded placeholder files will be removed from this computer."* / *"删除所选任务？已下载的文件将保留，未下载的占位文件将从此电脑移除。"*
  - macOS On-Demand (`open_cloud === 1`): *"Deleting this task will empty all files in this folder..."* / *"删除任务后，此文件夹中的所有文件将被清空..."*

### 6.2 Cloud Files & Shell IPC i18n / Static Strings

From the embedded Tolgee dictionary (`en`, `zh`, `ja-JP`) and `fn-sync-client.exe` `.rdata` (`file_provider\windwos\menu\ipc.rs`):
- Menu title i18n key: `menu.cloudFileOperations` = `"Fygo Sync Cloud File Operations"` / `"飞牛同步云文件操作"`
- Placeholder inspection strings:
  - `placeholder.isPlaceholder` (*"这是一个占位符文件\n文件大小：{file_size} 字节\n\n提示：\n- 如果文件已完整下载到本地，可以右键选择“释放空间”进行脱水\n- 脱水后，本地内容将被移除，仅保留云端占位符"*)
  - `placeholder.notPlaceholder`
  - `placeholder.checkFailed`, `placeholder.windowsOnly`
- Named pipe server (`\\.\pipe\FnSyncContextMenu`):
  - `IpcRequest` variants observed in `.rdata`: `QueryMenuStates { files }`, `Invoke { command, files }`, `Ping`
  - Menu command names observed in `.rdata` (`@0x262b4a6`): `download`, `free_space`, `always_stay_local`, `cancel_stay_local` (also `cancel_always_st...` variant trace), `MenuState` / `has_running_task`. (See `docs/02-shell-and-provider.md` for full COM DLL & pipe framing details.)
- Error keys: `task.registerWindowsProviderFailed`, `file.createDemandWriterFailed`, `ipc.{flushPipeFailed, mainProcessUnavailable, noResponse, openPipeFailed, parseResponseFailed, readResponseFailed, sendRequestFailed, serializeRequestFailed, setPipeModeFailed, unknownCommand}`.

---

## 7. API, Authentication & Auto-Updater Workflows

### 7.1 Address Normalization & Connection Type Detection

1. `trimAddress`: strips `http://`, `https://`, trailing `/`.
2. `splitSecurityCodePath`: extracts `/c/<code...>` suffix if host precedes it as IPv4, IPv6, or `host:port`.
3. `getConnectionTypeAndAddress`:
   - Matches IPv4 (`^\d{1,3}...`) or IPv6 -> `connType = "ip"`; appends default HTTPS port `:5667` if omitted (wrapping bare IPv6 in `[...]`).
   - Matches domain -> checks `fnconentDomain = ["fnos.net", "5ddd.com"]` (2-label domain or `<sub>.<domain>`). If matched, extracts FN ID (`path` segment or subdomain) and sets `connType = "fnid"`, else `"host"`.
   - Otherwise -> `connType = "fnid"`.
4. **LAN mDNS Discovery (`MDNSModal`)**: queries `_trim._tcp.local.` via `plugin:mdns|browse_many`, parses `https[=:](\d+)` from `fn_txt` (default `5667`), fills `address = "<ip>:<port>"`.

### 7.2 OAuth Login & Reconnect Workflow

1. Check `navigator.onLine`.
2. `commands$1.checkTrimAddress(connType, address)` (pre-flight connectivity + sync server installed check).
3. If `securityCodePath` (`/c/...`) is non-empty, `commands$1.checkOauthSecurityCode(address + securityCodePath)`.
4. `commands$1.openOauthWindow(fullUrl, connType, accountId)` + `once("oauth-result")`.
5. On `oauth-result` (`code === 0`, `data: { machineId, uid, user, token, longToken, secret, cookie }`):
   - Call `commands$1.getNasAccountByNasId(data.machineId)`:
     - **Existing NAS account**:
       - Reject if `existing.uid !== data.uid` (`error.nasAlreadyLoggedIn`).
       - `removeTasksFromMap(acc.id)` -> `deleteNasClient(acc.id)` -> `updateNasAccountByAuth(...)` -> (if connection method changed & user confirms) `updateNasConnTypeById(...)` -> `cmdSetFirstLoginState(acc.id)` -> `getTasksIdAndStatusByNasAccId(acc.id)` -> `reloadTask(taskId)` for each task.
     - **New NAS account**:
       - `connectNasByAuth({ conn_type, address, token, secret, long_token, cookie, uid, username, machine_id })`.

### 7.3 NAS WebSocket RPC Requests from Frontend

Frontend calls `commands$1.sendMessageFromConnectionId(nasAccId, payload, true)` with `reqid = genReqId()`:
- `genReqId()` format: `epochSecondsHex(8, '0') + "0000000000000000" + seqHex(4, '0')` (28 hex chars).
- Observed RPC methods:
  - `{ req: "appcgi.sysinfo.getMachineId", reqid }` — connectivity check before step 2 (`Device` -> `Rule`)
  - `{ req: "appcgi.sysinfo.getTrimVersion", reqid }` — checks `trimVersion >= "1.2.0"` for Team Folder support
  - `{ req: "stor.getUserStorage", reqid, storInfo: true, spaceInfo: true, quotaInfo: true }` — lists user volumes (`stor`)
  - `{ req: "file.lsDir", reqid }` — lists root directories
  - `{ req: "file.ls", reqid, path }` — lists directory entries (`files[]`)
  - `{ req: "file.team.lsDir", reqid }` — lists team root folders (`vol<v>/@team/<name>`)
  - `{ req: "file.mkdir", reqid, path }` — creates remote folder (`/vol<storId>/<uid>/<name>` or subpath)

### 7.4 Auto-Updater Request Signing (`ue$1`)

`checkUpdate()` calls `plugin:updater|check` with header `Authx`:
- `updateAppId = "com.fn-sync-client"`, `updateAPIKey = "33AF5200-D827-4E6A-889D-96103DF6B92F"`
- URL path: `/api/v1/check-update/com.fn-sync-client/<platform>/<arch>/<appVersion>` (`macos` mapped to `darwin`)
- Signature input: `["NDzZTVxnRKP8Z0jXg1VAMonaG8akvh", urlPath, nonce6, timestampMs, md5(queryOrBody), updateAPIKey].join("_")`
- `Authx = "nonce=<6-digit>&timestamp=<ms>&sign=<md5_hex>"` (via `sparkMd5`).

---

## 8. Local Persistence: SQLite DDL & RocksDB Layout

Under `C:\Users\Sunny\AppData\Roaming\com.fn-sync-client.app\`:
- `database.sqlite` (+ `-wal`, `-shm`) — core SQLite database managed by `sqlx` migrations (`_sqlx_migrations`)
- `log.sqlite` (+ `-wal`, `-shm`) — dedicated SQLite database for sync logs (`_sqlx_migrations`, `logs`)
- `file_index_task_<task_id>\` — one RocksDB database directory per sync task
- `<task_id>_folder_settings.dat` — selective sync exclusion file per task

*(Note: `Local\com.fn-sync-client.app\EBWebView\` also contains Chromium WebView2 internal `declarative_performance_observer.db` and `cache.db`, unrelated to sync state.)*

### 8.1 `database.sqlite` Exact DDL

```sql
CREATE TABLE _sqlx_migrations (
    version BIGINT PRIMARY KEY,
    description TEXT NOT NULL,
    installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    success BOOLEAN NOT NULL,
    checksum BLOB NOT NULL,
    execution_time BIGINT NOT NULL
);

CREATE TABLE nas_accounts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	nas_id TEXT NOT NULL,
	uid INTEGER NOT NULL,
	nas_name TEXT NOT NULL,
	address TEXT NOT NULL,
	username TEXT NOT NULL,
	conn_type TEXT NOT NULL,
	secret_data TEXT NOT NULL DEFAULT '', -- password 的加密数据
	long_token TEXT NOT NULL DEFAULT '',
	token TEXT NOT NULL DEFAULT '',
	failed_code INTEGER NOT NULL DEFAULT 0, -- code 0 成功 -xxx 失败状态码
	pub_key TEXT NOT NULL,
	secret TEXT NOT NULL,
	si TEXT NOT NULL,
	computer_name TEXT DEFAULT '',
	fnos_version TEXT DEFAULT '',
	created_at INTEGER NOT NULL, -- 存储毫秒时间戳
	updated_at INTEGER NOT NULL -- 存储毫秒时间戳
, cookie TEXT NOT NULL DEFAULT '');

CREATE TABLE tasks (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	nas_acc_id INTEGER NOT NULL,
	name TEXT NOT NULL,
	address TEXT NOT NULL,
	conn_type TEXT NOT NULL,
	uuid TEXT NOT NULL,
	identifier TEXT NOT NULL,
	mode TEXT NOT NULL,
	nas_path TEXT NOT NULL,
	pc_path TEXT NOT NULL,
	status INTEGER NOT NULL,
	is_init_sync INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL, -- 存储毫秒时间戳
	updated_at INTEGER NOT NULL -- 存储毫秒时间戳
, open_cloud INTEGER NOT NULL DEFAULT 0);

CREATE TABLE task_filter_rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	task_id INTEGER NOT NULL, -- 外键，关联 tasks
	ignore_dotfiles INTEGER NOT NULL, -- 是否忽略点前缀，0/1
	enable_ignore_ext INTEGER NOT NULL, -- 是否启用扩展名过滤，0/1
	ignore_extensions TEXT,  -- 文件扩展名，逗号分隔，e.g. "log,tmp"
	enable_size_lower INTEGER NOT NULL, -- 是否启用最小文件大小过滤，0/1
	size_lower_bound INTEGER, -- 允许的文件大小下限，单位：字节
	enable_size_upper INTEGER NOT NULL, -- 是否启用最大文件大小过滤，0/1
	size_upper_bound INTEGER, -- 允许的文件大小上限，单位：字节
	created_at INTEGER NOT NULL, -- 存储毫秒时间戳
	updated_at INTEGER NOT NULL -- 存储毫秒时间戳
);

CREATE INDEX idx_task_filter_rules_task_id ON task_filter_rules(task_id);

CREATE TABLE logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	task_id INTEGER NOT NULL, -- 同步任务ID
	is_dir INTEGER NOT NULL,
	name TEXT NOT NULL,
	path TEXT NOT NULL,
	sync_folder TEXT NOT NULL, -- 同步文件夹
 	action_code INTEGER NOT NULL, -- 行为，增删改等等
	status INTEGER NOT NULL, -- 状态 0: 失败 1 成功
	failed_code INTEGER NOT NULL DEFAULT 0, -- code 0 成功 -xxx 失败状态码
	failed_text TEXT, -- 失败的具体原因
	payload TEXT,
	created_at INTEGER NOT NULL -- 存储毫秒时间戳
);

CREATE INDEX idx_logs_created_at ON logs(created_at DESC);

CREATE TABLE system_table (
    key VARCHAR PRIMARY KEY ON CONFLICT IGNORE,
    value VARCHAR NOT NULL
);
```

#### Known `system_table` Keys (from frontend `appSettingsKeys`)

| Key | Format / Default | Purpose |
| --- | --- | --- |
| `auto_update` | `"1"` / `"0"` (default `false`) | Auto-check updates |
| `language` | `"zh"` / `"en"` / `"ja-JP"` | UI & SDK locale |
| `last_check_update_time` | ms timestamp string (`0`) | Rate-limits auto-check (24h) & manual check (5s) |
| `log_save_day` | integer string (default `360`; `0` = unlimited) | Log retention days (`30`, `90`, `180`, `360`, `0`) |
| `log_save_size` | integer string (default `1000000`; `0` = unlimited) | Log retention rows (`1000000`, `3000000`, `5000000`, `0`) |
| `global_upload_speed_limit` | integer string (`-1` = unlimited; `0..9999999` KB/s) | Global upload throttle |
| `global_download_speed_limit` | integer string (`-1` = unlimited; `0..9999999` KB/s) | Global download throttle |

### 8.2 `log.sqlite` Exact DDL

Logs appear to have been split into `log.sqlite` (note `database.sqlite` retains the legacy `logs` table + `idx_logs_created_at`, while `log.sqlite` adds 3 filter indexes for the Log UI):

```sql
CREATE TABLE _sqlx_migrations (
    version BIGINT PRIMARY KEY,
    description TEXT NOT NULL,
    installed_on TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    success BOOLEAN NOT NULL,
    checksum BLOB NOT NULL,
    execution_time BIGINT NOT NULL
);

CREATE TABLE logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	task_id INTEGER NOT NULL, -- 同步任务ID
	is_dir INTEGER NOT NULL,
	name TEXT NOT NULL,
	path TEXT NOT NULL,
	sync_folder TEXT NOT NULL, -- 同步文件夹
 	action_code INTEGER NOT NULL, -- 行为，增删改等等
	status INTEGER NOT NULL, -- 状态 0: 失败 1 成功
	failed_code INTEGER NOT NULL DEFAULT 0, -- code 0 成功 -xxx 失败状态码
	failed_text TEXT, -- 失败的具体原因
	payload TEXT,
	created_at INTEGER NOT NULL -- 存储毫秒时间戳
);

CREATE INDEX idx_logs_action_code ON logs(action_code);
CREATE INDEX idx_logs_created_at ON logs(created_at DESC);
CREATE INDEX idx_logs_name ON logs(name);
CREATE INDEX idx_logs_status ON logs(status);
```

### 8.3 RocksDB (`file_index_task_<task_id>`) Observations

Inspected from `file_index_task_{1..4}\OPTIONS-000007` and `service\file_map.rs` static metadata in `fn-sync-client.exe`:
- **Database layout**: One separate RocksDB directory per sync task (`file_index_task_<task_id>`), single column family `[CFOptions "default"]`.
- **RocksDB options (`OPTIONS-000007`)**: `max_open_files=-1`, `write_buffer_size=67108864` (64 MiB), `compression=kSnappyCompression`, `BlockBasedTable`.
- **Key prefixes / Secondary indexes in default CF**:
  - `node:<uuid>` — primary record (JSON-serialized `NodeData`; root node UUID is `00000000-0000-0000-0000-000000000001`)
  - `parent:<parent_uuid>` — parent-child directory index (paths are reconstructed dynamically by walking `parent_id`, not stored statically)
  - `file_index:<inode>` — local filesystem inode/file-index lookup
  - `hash:<hash>` — content hash lookup
- **`NodeData` JSON schema** (15 fields in `service\file_map.rs`):
  - `id` (UUID string), `parent_id` (`Option<UUID>`, `null` for root), `name` (`string`), `type` (`NodeType`: `"file"` | `"dir"`), `task_id`, `status` (`FileStatus`: `1=Completed`, `2=Deleted`, `3=Initialized`), `version` (`Option`), `local_modified_time` (sec), `nas_modified_time` (sec), `file_index` (`Option`, inode), `created_at` (sec), `update_at`, `file_size` (bytes), `hash`, `pinned` (`bool`, default `false`).
- **Replacement Note**: Because `file_index_task_<id>` only stores flat JSON `NodeData` keyed by `node:`, `parent:`, `file_index:`, and `hash:` in a single default CF, it maps cleanly to a single WAL-mode SQLite table (`file_nodes` with indexes on `(task_id, parent_id, name)`, `(task_id, file_index)`, and `(task_id, hash)`) alongside `tasks`, `nas_accounts`, `task_filter_rules`, `system_table`, and `logs`.
