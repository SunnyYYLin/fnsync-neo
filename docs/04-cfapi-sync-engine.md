# 飞牛同步 (`fn-sync-client.exe`) Windows CFAPI 与本地同步引擎逆向规格

> **分析对象**: `C:\Users\Sunny\AppData\Local\飞牛同步\fn-sync-client.exe` (x64 Rust / Tauri v2, `ImageBase = 0x140000000`, 59,955,824 bytes)  
> **范围**: Windows Cloud Files API (`apps\desktop\src-tauri\src\file_provider\windwos\*` — 源码目录名原样拼写为 `windwos`、`fnsync-rs\platform\windows\wincfapi.rs`)、右键菜单 Named Pipe IPC、本地任务调度与过滤规则、RocksDB (`file_index_task_<id>`) 与 `base_versions.sqlite`、以及统一单库 WAL SQLite 替代方案。  
> **方法说明**: 本文全部地址、常量、结构体字段、标志位与 SQL 语句均经 `fn-sync-client.exe` 静态反汇编 (`dumpbin /DISASM`)、`.rdata` 常量/格式串解析及 Ghidra 12.2 (`fn_sync_main`) 反编译直接验证；未展开或未观测到的异步内部细节均显式标注为 `unknown`。

---

## 1. Windows Cloud Files API 基础设施 (`cldapi.rs`)

### 1.1 动态加载机制 (`0x14020b560..0x14020c051`)

`fn-sync-client.exe` **未在 PE `.idata` 导入表中静态链接 `cldapi.dll`**，而是在 `apps\desktop\src-tauri\src\file_provider\windwos\cldapi.rs` 中通过 `LoadLibrary` + `GetProcAddress` 动态解析以下 **17 个** CFAPI 导出函数：

| 序号 | CFAPI 函数名 | 用途 |
| :--- | :--- | :--- |
| 1 | `CfConnectSyncRoot` | 连接同步根并挂载回调表 |
| 2 | `CfDisconnectSyncRoot` | 断开同步根连接 |
| 3 | `CfUnregisterSyncRoot` | 卸载同步根注册 |
| 4 | `CfExecute` | 执行 `TRANSFER_DATA` / `ACK_DEHYDRATE` 等 CF 操作 |
| 5 | `CfGetTransferKey` | 获取传输句柄 `CF_TRANSFER_KEY` |
| 6 | `CfReleaseTransferKey` | 释放 `CF_TRANSFER_KEY` |
| 7 | `CfGetPlaceholderInfo` | 读取 `CF_PLACEHOLDER_STANDARD_INFO` 与 Identity |
| 8 | `CfCreatePlaceholders` | 批量创建文件/目录占位符 |
| 9 | `CfConvertToPlaceholder` | 将普通本地文件/目录转为占位符 |
| 10 | `CfOpenFileWithOplock` | 带 Oplock 打开占位符文件 |
| 11 | `CfCloseHandle` | 关闭 CFAPI 打开的句柄 |
| 12 | `CfGetPlaceholderStateFromAttributeTag` | 由文件属性与重解析标记判断占位符状态 |
| 13 | `CfUpdatePlaceholder` | 更新占位符元数据、In-Sync 与脱水 |
| 14 | `CfRevertPlaceholder` | 将占位符还原为普通文件 |
| 15 | `CfSetInSyncState` | 设置 `CF_IN_SYNC_STATE` |
| 16 | `CfSetPinState` | 设置 `CF_PIN_STATE` (`Pinned` / `Unpinned` / `Unspecified` / ...) |
| 17 | `CfUpdateSyncProviderStatus` | 更新同步提供程序状态 |

> [!IMPORTANT]
> 经 `.rdata` 与函数表核实，以下两项 **未被加载/调用**：
> - `CfDehydratePlaceholder` — 未使用（实际通过 `CfUpdatePlaceholder` + `CF_UPDATE_FLAG_DEHYDRATE` 脱水）。
> - `CfReportProviderProgress` — 未使用（实际通过 Shell `IPropertyStore` 上报传输进度）。

### 1.2 系统版本门控 (`DemandWriter::new` @ `0x14171b6d0`)

`wincfapi.rs` 初始化 `DemandWriter` 时会调用 `RtlGetVersion` (`0x141813150`) 检查系统版本：

```text
major > 10 || (major == 10 && build >= 0x3fab /* 16299, Windows 10 1709 RS3 */)
```

低于 Windows 10 1709 (Build 16299) 直接返回错误。

---

## 2. 同步根注册、WinRT 配置与卸载清理

### 2.1 核心常量与 `ProviderId`

| 项目 | 偏移 / 地址 | 实际值 |
| :--- | :--- | :--- |
| `ProviderId` GUID | `0x142702948` | `9f8c2d6e-7b4a-4c5f-9e3b-7a449112582f` |
| `ProviderId` 小端字节 | `0x142702948` | `6e 2d 8c 9f 4a 7b 5f 4c 9e 3b 7a 44 91 12 58 2f` |
| `Context` 字节串 | `0x142702750` | `"FnSync State"` (`12` bytes UTF-8) |
| `Version` 字符串 | `0x142603d1a` / `0x142b29d2a` | `"1.0.0"` (`5` bytes ASCII) |
| 图标相对路径 | `0x1427023f1` | `"assets/provider.ico"` (`0x13` = 19 bytes) |
| 硬编码回退 AUMID | `0x14270295d` | `"com.fn-sync-client.app_63bvr9rkhv4y8!TrimSync"` |

### 2.2 WinRT `StorageProviderSyncRootInfo` 注册 (`provider_registrar.rs` @ `0x140af4870` & `0x140af7180`)

1. 前置校验 (`0x140af48f9..0x140af4a48`)：
   - `sync_root_id` 非空，否则返回 `0x80070057` (`"Sync root ID cannot be empty."`)；
   - `display_name` 非空，否则返回 `0x80070057` (`"Display name cannot be empty."`)；
   - 同步根本地目录必须为绝对路径，否则返回 `0x80070057` (`"Sync root path must be an absolute path."`)，且目录必须存在（否则返回 `0x80070002`）。
2. 解析图标路径 (`0x1401980d0` 传入 `"assets/provider.ico"`)，构造 `StorageFolder` (`0x140af8a90`)，然后调用 `build_sync_root_info` (`0x140af7180`) 设置 `IStorageProviderSyncRootInfo` / `IStorageProviderSyncRootInfo2` 属性：

| VTable 偏移 / 接口 | 方法 | 写入值 | 说明 |
| :--- | :--- | :--- | :--- |
| `+0x38` | `put_Id` | `sync_root_id` (HSTRING) | 同步根唯一 ID |
| `+0x58` | `put_Path` | `StorageFolder` | 本地同步根目录 |
| `+0x68` | `put_DisplayNameResource` | `display_name` | 资源管理器导航栏显示名称 |
| `+0x78` | `put_IconResource` | `<exe_dir>\assets\provider.ico` | 图标资源路径 |
| `IStorageProviderSyncRootInfo2` | `put_ProviderId` | `{9f8c2d6e-7b4a-4c5f-9e3b-7a449112582f}` | 识别 FnSync 同步根的核心 GUID |
| `+0xe8` | `put_Version` | `"1.0.0"` | 提供程序版本号 |
| `+0x108` | `put_AllowPinning` | `0` (`false`) | `StorageProviderSyncRootInfo` 层禁用系统默认 pinning 策略 |
| `+0x88` | `put_HydrationPolicy` | `2` (`StorageProviderHydrationPolicy::Full`) | 全量按需水合 |
| `+0x98` | `put_HydrationPolicyModifier` | `0` (`StorageProviderHydrationPolicyModifier::None`) | 无修饰符 |
| `+0xa8` | `put_PopulationPolicy` | `2` (`StorageProviderPopulationPolicy::Full`) | 全量填充策略（不使用 `FETCH_PLACEHOLDERS` 按需枚举） |
| `+0xb8` | `put_InSyncPolicy` | `0x11` | `FileCreationTime (0x01) \| DirectoryCreationTime (0x10)` |
| `+0xd8` | `put_ShowSiblingsAsGroup` | `0` (`false`) | 同级同步根不分组显示 |
| `+0xc8` | `put_HardlinkPolicy` | `0` (`StorageProviderHardlinkPolicy::None`) | 不允许硬链接 |
| `+0x48` / `+0x110` | `put_Context` | `"FnSync State"` (12B `IBuffer`) | 上下文标记 |

3. 调用 `StorageProviderSyncRootManager::Register(info)` (`0x140f86b30`) 完成注册，随后通过 WinRT 查询校验（若提权运行且 WinRT 查询失败则记录容错日志 `"Sync root registration completed but cannot verify via WinRT query (expected when running elevated/admin)"`）。
4. **AUMID 回退写入 (`0x140af5440`)**：
   - 检查 `HKCU\Software\Classes\ActivatableClasses\Package` 与 `HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages` 下是否存在前缀 `com.fn-sync-client.app` 的包；
   - 若不存在（未通过 MSIX/Sparse Package 部署），向注册表写入：
     - 路径：`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager\<sync_root_id>`（失败回退 `HKLM`）
     - 值名：`AUMID` (`REG_SZ`) = `"com.fn-sync-client.app_63bvr9rkhv4y8!TrimSync"`。
5. 注册完成后调用 `0x140af8e90` 创建或更新同步根占位/状态（`unknown` 是否在此处触发初始目录遍历，需结合 `init_task.rs`）。

### 2.3 卸载与清理 (`provider_cleanup.rs`)

按序执行多层回退清理：
1. 调用 `CfUnregisterSyncRoot(sync_root_path)`；
2. 若仍残留，调用 WinRT `StorageProviderSyncRootManager::Unregister(sync_root_id)`；
3. 注册表强制清理以下分支（与 SyncRoot 关联项）：
   - `HKCU` / `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager\<sync_root_id>`
   - `Software\Classes\CLSID\<clsid>` 与 `WOW6432Node\CLSID\<clsid>`
   - `Explorer\Desktop\NameSpace\<clsid>`。

---

## 3. `CfConnectSyncRoot` 与 CFAPI 回调分发 (`sync_root_connector.rs`)

### 3.1 连接参数

```c
CF_CONNECTION_KEY ConnectionKey;
HRESULT hr = CfConnectSyncRoot(
    sync_root_path_w,
    CallbackTable,     // @ 0x1425e3088
    NULL,              // CallbackContext = NULL
    0x6,               // CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO (0x2) | CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH (0x4)
    &ConnectionKey
);
```

### 3.2 `CF_CALLBACK_REGISTRATION` 表 (`0x1425e3088`)

表中仅注册 **5 个回调 + 1 个终止哨兵**：

| 索引 | `Type` 值 | `CF_CALLBACK_TYPE` 枚举名 | 回调函数 VA | 实际行为（已反汇编/反编译验证） |
| :--- | :--- | :--- | :--- | :--- |
| `[0]` | `0x0` | `CF_CALLBACK_TYPE_FETCH_DATA` | `0x140215880` | 读取 `CallbackInfo->FileIdentity` (`PlaceholderIdentity`) 与 `NormalizedPath`；查 `task_id` 与本地/远端映射，向下载管线投递水合任务并驱动 `DemandWriter` 写回 |
| `[1]` | `0x2` | `CF_CALLBACK_TYPE_CANCEL_FETCH_DATA` | `0x140217980` | **仅打印日志** `"Cancel fetch data callback received"`，**不会取消正在执行的后台下载任务** |
| `[2]` | `0xc` | `CF_CALLBACK_TYPE_NOTIFY_RENAME_COMPLETION` | `0x140217a70` | 校验 `OldPath` / `NewPath` 是否均在任务 `pc_path` 下；更新 `file_map` 节点或触发云端重命名/移动；若云端找不到原节点则日志 `"watch move 移动节点失败，nas上可能已经不存在文件，重新上传"` 并转为上传 |
| `[3]` | `0x7` | `CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE` | `0x1402168a0` | 构造 `CF_OPERATION_PARAMETERS` (`CF_OPERATION_TYPE_ACK_DEHYDRATE`) 调用 `CfExecute` 确认脱水，随后调用 `utilities::mark_placeholder_in_sync` (`0x14014eef0`) 标记 In-Sync |
| `[4]` | `0x8` | `CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE_COMPLETION` | `0x1402184c0` | **仅打印完成日志**，无额外状态变更 |
| `[5]` | `0xffffffff` | `CF_CALLBACK_TYPE_NONE` | `0x0` | `CF_CALLBACK_REGISTRATION_END` 哨兵 |

> [!NOTE]
> **明确未注册的回调**：`CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS` (目录由后台 `file_list` / `file_placeholder` 预先全量创建，依赖 `PopulationPolicy::Full`)、`CF_CALLBACK_TYPE_NOTIFY_DELETE` / `NOTIFY_DELETE_COMPLETION`、`CF_CALLBACK_TYPE_NOTIFY_RENAME`、`CF_CALLBACK_TYPE_NOTIFY_FILE_CLOSE_COMPLETION` 均未在 CFAPI 回调表中注册；本地删除/重命名/修改主要由文件系统监听器 `watch.rs` 捕获。

---

## 4. 占位符 Identity 布局、水合、脱水与 Pin 状态机

### 4.1 占位符 `FileIdentity` 布局

`FileIdentity` 存储在 CFAPI Placeholder 重解析数据的 `FileIdentity` 缓冲区中，**不是固定二进制 packed struct，而是 UTF-8 JSON 字符串**：

```json
{"task_id":1,"node_id":"550e8400-e29b-41d4-a716-446655440000"}
```

- 反序列化逻辑 (`0x140861b60` / `get_placeholder_identity` @ `0x1408c1100`) 同时兼容：
  - JSON 对象形式：`{"task_id": <u64>, "node_id": "<uuid_str>"}`
  - 2 元素 JSON 元组数组形式：`[<u64>, "<uuid_str>"]`（`serde` struct sequence visitor 兼容）。
- `node_id` 对应 RocksDB `file_index_task_<task_id>` 中的 `node:<node_uuid>` 主键。

### 4.2 按需水合 (`hydration::hydrate_placeholder` & `DemandWriter`)

1. **去重与提交 (`hydration.rs` @ `0x1402f5400..0x1402f6350`)**：
   - 通过 `path_task_state` 检查当前本地路径是否已在执行水合/传输；若已存在，跳过重复提交（`"⏭️ 跳过重复下载任务提交（路径已在执行中）"`）；
   - 校验路径位于任务 `pc_path` 内；
   - 构造下载任务记录（`task_id`, `local_path`, `remote_path`），写入状态记录后投递异步 `FileDownload` 任务，并设置 Shell 传输进度。
2. **数据写回缓冲 (`wincfapi::DemandWriter` @ `0x141710850` / `0x14171b6d0` / `0x14171bcb0`)**：
   - `DemandWriter::new` (`0x14171b9e1`) 在堆上分配 **`1 MiB` (`0x100000` bytes)** 环形缓冲区（capacity 字段位于 `[self+0x210] = 0x100000`）；
   - `write()` (`0x141710850`) 将上游下载流写入环形缓冲区，并通过 `flush_rb()` 凑满 **`4096` bytes (`0x1000`) 页对齐块**（尾部关闭时冲刷剩余字节）调用 `do_write()` (`0x14171bcb0`)；
   - `do_write()` 构造 `CF_OPERATION_INFO` (`ConnectionKey`, `TransferKey`, `SyncStatus`) 与 `CF_OPERATION_PARAMETERS` (`CF_OPERATION_TYPE_TRANSFER_DATA = 0x1`, `Buffer`, `Offset`, `Length`, `CompletionStatus = 0`) 调用 `CfExecute`，并在成功后原子累加已写入偏移 `lock add [rdi+0x180], rsi`。
3. **瞬态共享锁重试策略 (`0x14171bcb0` & 表 `@ 0x142c51440`)**：
   - 当 `CfExecute` 返回以下 HRESULT 时触发重试：
     - `0x80070020` (`ERROR_SHARING_VIOLATION`)
     - `0x80070021` (`ERROR_LOCK_VIOLATION`)
     - `0x800701AA` (`ERROR_CLOUD_FILE_REQUEST_CANCELED` / 瞬态中断)
   - 最大尝试次数：`0xb` (**11 次尝试 = 1 次首试 + 10 次退避重试**)；
   - 退避延迟表 (`@ 0x142c51440`, `u64` 毫秒数组)：
     ```text
     [200, 500, 1000, 1500, 2000, 3000, 4000, 5000, 5000, 5000] ms
     ```
   - 上游下载 HTTP/delta 流每次喂给 `DemandWriter::write` 的 exact read buffer 大小未在此函数内硬编码（标为 `unknown`），但落盘到 CFAPI 固定经由 `1 MiB` 环形缓冲按 `4 KiB` 对齐冲刷。

### 4.3 Explorer 传输进度上报 (`utilities.rs`)

客户端不使用 `CfReportProviderProgress`，而是直接修改本地文件的 Windows Shell 属性存储 (`IPropertyStore`)：
- 以 `GPS_READWRITE` (`0x1002`) 获取文件 `IPropertyStore`；
- 目标 `PROPERTYKEY` (`@ 0x1425d2b70`):
  - `fmtid`: `{e77e90df-6271-4f5b-834f-2dd1f245dda4}`
  - `pid`: `4` (`PKEY_StorageProviderTransferProgress`)
- 调用 `InitPropVariantFromUInt64Vector` 写入 2 元 `u64` 向量 `[completed_bytes, total_bytes]`，传输结束/清除时写入 `[0, 0]` 后 `Commit()`。

### 4.4 主动脱水 (`placeholder::dehydrate_placeholder` @ `0x1408bed20`)

1. 打开文件并通过 `CfGetPlaceholderInfo` 查询 `CF_PLACEHOLDER_STANDARD_INFO`；
2. 若检测到 `ModifiedDataSize > 0` 且 `InSyncState == 1` (`CF_IN_SYNC_STATE_IN_SYNC`)：
   - 先调用 `CfUpdatePlaceholder(..., CF_UPDATE_FLAG_MARK_IN_SYNC | CF_UPDATE_FLAG_ALLOW_PARTIAL /* 0x102 */, ...)` 刷新元数据与 In-Sync 状态；
3. 调用 `CfUpdatePlaceholder` 执行脱水：
   - `UpdateFlags = 0x105` = `CF_UPDATE_FLAG_VERIFY_IN_SYNC (0x01) | CF_UPDATE_FLAG_DEHYDRATE (0x04) | CF_UPDATE_FLAG_ALLOW_PARTIAL (0x100)`。

### 4.5 Pin 状态机与自愈同步 (`placeholder_sync::sync_placeholder_state` @ `0x1408badd0`, `menu_cfapi_action` @ `0x1408c2380`)

#### `CF_PIN_STATE` 枚举与动作映射表 (`@ 0x1426cc024`)

`menu_cfapi_action(path, action_idx)` (`0x1408c2380`) 打开路径（`DesiredAccess = 0x120116`, `ShareMode = 7`, `OPEN_EXISTING (3)`, `FILE_FLAG_BACKUP_SEMANTICS (0x02000000)`），依据 `action_idx` 查表 `@ 0x1426cc024` 调用 `CfSetPinState`：

| `action_idx` (`r8b`) | 映射的 `CF_PIN_STATE` 值 | 语义 | 目录递归标志 (`CfSetPinFlags`) |
| :--- | :--- | :--- | :--- |
| `0` | `1` (`CF_PIN_STATE_PINNED`) | 始终保留本地 | 若为目录且有效，传 `CF_SET_PIN_FLAG_RECURSE (1)`，否则 `0` |
| `1` | `2` (`CF_PIN_STATE_UNPINNED`) | 取消固定（允许系统回收） | 同上 |
| `2` | `0` (`CF_PIN_STATE_UNSPECIFIED`) | 恢复未指定（释放空间前/取消始终本地时使用） | 同上；且 `pin == 0` 时调用 `SHChangeNotify(SHCNE_UPDATEITEM = 0x2000)` |
| `3` | `3` (`CF_PIN_STATE_EXCLUDED`) | 排除（不同步） | 同上 |
| `4` | `4` (`CF_PIN_STATE_INHERIT`) | 继承父目录 | 同上 |

#### Pin / In-Sync 状态自愈 (`sync_placeholder_state` @ `0x1408badd0`)

1. 先检查 `CfGetPlaceholderStateFromAttributeTag & 1`（确认属于 SyncRoot 占位符）；
2. 以 `WRITE_DAC (0x40000)` 打开句柄（失败回退 `0x120116`，`ShareMode = 7`, `Flags = 0x02000000`）；
3. 读取 `CF_PLACEHOLDER_STANDARD_INFO` 并修正偏差状态：
   - 若 `PinState == Unpinned (2)` -> 重置为 `CfSetPinState(..., CF_PIN_STATE_UNSPECIFIED /* 0 */)`；
   - 若 `PinState == Excluded (3)` -> 重置为 `CfSetPinState(..., CF_PIN_STATE_INHERIT /* 4 */)`；
   - 若 `InSyncState != 1` -> 调用 `CfUpdatePlaceholder(..., CF_UPDATE_FLAG_MARK_IN_SYNC /* 0x02 */)` 恢复 In-Sync（`tree_filter.rs` 中若 `CfUpdatePlaceholder(MARK_IN_SYNC)` 失败还会回退调用 `CfSetInSyncState`）。

### 4.6 Shell 通知 (`utilities.rs` & `shell_notify.rs`)

- **`utilities::mark_placeholder_in_sync` (`0x14014eef0`)**：以 `WRITE_DAC (0x40000)`（回退 `FILE_GENERIC_WRITE`）打开文件，调用 `CfSetInSyncState(handle, CF_IN_SYNC_STATE_IN_SYNC /* 1 */, ...)`，关闭句柄后调用 `SHChangeNotify(SHCNE_UPDATEITEM /* 0x2000 */, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, ...)`。
- **`shell_notify::notify_update_dir` (`0x1401614b0` / `0x140160860`)**：针对目标及父目录发送 `SHChangeNotify`，涉及事件码：
  - `SHCNE_ATTRIBUTES` (`0x800`)
  - `SHCNE_UPDATEITEM` (`0x2000`)
  - `SHCNE_UPDATEDIR` (`0x1000`)

---

## 5. 右键菜单 Named Pipe IPC 服务端 (`menu/ipc.rs`)

### 5.1 命名管道配置

- **管道名称** (`@ 0x1426b489a`): `\\.\pipe\FnSyncContextMenu`
- **`CreateNamedPipeW` 参数**:
  - `dwOpenMode = 3` (`PIPE_ACCESS_DUPLEX`)
  - `dwPipeMode = 6` (`PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT`)
  - `nMaxInstances = 255 (0xFF)`
  - `nOutBufferSize = 4096`
  - `nInBufferSize = 4096`
- **分片读取器 (`0x1408ab740`)**: 每次分配 `0x10000` (**64 KiB**) 缓冲区循环 `ReadFile`，遇到 `ERROR_MORE_DATA (0xEA)` 继续拼接，单条消息硬上限为 **`0x1000000` (16 MiB)**（超限日志 `"IPC 消息过大，超过 ... 字节"`）。

### 5.2 JSON 协议格式 (`0x14075f600`, `0x1408a8680`)

#### 请求 `IpcRequest`（`serde` 默认 externally-tagged enum）

```json
{"QueryMenuStates": {"files": ["D:\\FnSync\\a.txt"]}}
```
```json
{"Invoke": {"command": "download", "files": ["D:\\FnSync\\a.txt"]}}
```
```json
"Ping"
```

#### 响应 `IpcResponse`

```json
"Ok"
```
```json
"Pong"
```
```json
{
  "MenuStates": {
    "has_running_task": true,
    "download": true,
    "free_space": false,
    "always_stay_local": true,
    "cancel_stay_local": false
  }
}
```
```json
{"Error": "Unknown command: foo"}
```

> [!WARNING]
> 注意命令名与状态字段名的**不对称拼写**：
> - `Invoke.command` 接收 4 个命令：`"download"`、`"free_space"`、`"always_stay_local"`、**`"cancel_always_stay_local"`**；
> - `MenuStates` 响应 JSON 第 5 个布尔字段名为 **`"cancel_stay_local"`**（无 `always_`）。

### 5.3 菜单状态查询 (`QueryMenuStates`) 与命令执行 (`Invoke`)

1. **`QueryMenuStates` 决策流程 (`0x1408a9e30..0x1408aa800`)**：
   - 检查所选路径是否落在同步根内；未匹配任何同步根则返回全部隐藏。
   - 校验目标同步根 `ProviderId == {9f8c2d6e-7b4a-4c5f-9e3b-7a449112582f}`（命中非 FnSync 同步根则隐藏菜单）。
   - 读取首个有效文件的 `PlaceholderIdentity` (`get_placeholder_identity` @ `0x1408c1100`) 获取 `task_id`，查询任务是否处于暂停状态（命中暂停任务则隐藏菜单）。
   - 检查 `is_placeholder_file` (`0x1408be5d0`)、`get_pin_state` (`0x1408c3a80`)、`get_hydration_state` (`0x1408c19d0`)，聚合计算 `download` / `free_space` / `always_stay_local` / `cancel_stay_local` 与 `has_running_task`（如正在水合或运行中任务）。
2. **`Invoke` 4 条分支执行路径**：
   - **`"download"`**: 投递按需下载（通过 `0x1409d7140` 向全局运行时提交下载任务，驱动 `hydration` 管线）。
   - **`"free_space"`**: 遍历文件列表；对目录/文件先调用 `menu_cfapi_action(..., 2)` (`CF_PIN_STATE_UNSPECIFIED`) 取消固定，然后调用 `dehydrate_placeholder` (`0x1408bed20`) 脱水释放空间（`"释放空间前取消固定"` -> `"开始释放空间"`）。
   - **`"always_stay_local"`**: 触发目录/文件递归固定与离线水合（调用异步任务流，结合 `Pinned` + 水合；内部并发度/批次限制标记为 `unknown`）。
   - **`"cancel_always_stay_local"`**: 对目标调用 `menu_cfapi_action(..., 2)` 设置 `CF_PIN_STATE_UNSPECIFIED`（同时不主动脱水，保留现有本地数据或交由系统按需管理）。

---

## 6. 本地任务调度、Actor 模型与过滤规则 (`tasks\*`)

### 6.1 模块架构清单

从二进制 `.rs` 调试路径提取出的完整 `apps\desktop\src-tauri\src\tasks\*` 模块清单：

| 分类 | 模块文件 | 已验证职责 |
| :--- | :--- | :--- |
| **Actor 协调层** | `actor\task_state.rs` | 管理各 `task_id` 运行/暂停态 (`0x1401dbd90`)，若 actor 不可用报错 `"TaskState actor 发送失败"` |
| | `actor\path_task_state.rs` | 按任务+路径去重正在执行的传输路径 (`0x1401dd390`)，内置状态锁位与唤醒通知；`hydration` 提交前必查此 actor 防止重复提交 |
| | `actor\task_dispatcher.rs` | 任务派发门控 (`0x140300720..0x140303d82`)，结合 `tree_filter` 对冲突/活跃路径门控；若 actor 不可用/响应失败，**默认 fail-open 放行** (`"任务派发 actor 不可用，放行任务"`) |
| | `actor\status_tracker.rs` | 统计任务计数、字节数、错误与状态并广播至 UI (`progress.actorUnavailable`) |
| **任务生命周期** | `tasks_manager.rs`, `init_task.rs`, `clear_task.rs`, `renew.rs`, `network_recovery.rs`, `cron_task.rs`, `watch.rs`, `nas_create_events.rs` | 启停/清理任务（停止通知通道、task/micro-task channel）、四阶段热重启 (`phase 1..4`)、网络恢复重试循环、微任务通道本地变更 (`LocalFileChange`)、NAS 创建事件父目录物化等待 (`parent directory not materialized, continue waiting`) |
| **过滤规则** | `filter_manager.rs`, `file_filter.rs`, `folder_filter.rs`, `tree_filter.rs` | 黑名单过滤、文件类型/扩展名/大小过滤、选择性目录同步过滤、路径归属与同步树防环过滤 |
| **原子文件操作** | `file_list.rs`, `file_download.rs`, `file_upload.rs`, `file_delete.rs`, `file_rename.rs`, `file_meta.rs`, `file_placeholder.rs`, `file_local_create.rs`, `file_local_delete.rs`, `file_local_rename.rs` | 目录枚举、上传/下载/删除/重命名、占位符创建与状态维护 |
| **进度与错误** | `progress_handle.rs`, `status_handle.rs`, `error_map.rs`, `tree_bfs.rs`, `utils.rs` | 更新 `COMPLETED_ITEMS` / `EXTENDED_LOGS`、文件级进度同步、错误码映射 |

> [!NOTE]
> `tasks_manager.rs`、`watch.rs`、`nas_create_events.rs`、`file_upload.rs` 的完整 Tokio `select!` 内部状态转换细节（例如防抖窗口毫秒数、局部并发上限 `Semaphore` 许可数）由于大型 async 状态机函数未完整反编译，明确标注为 `unknown`。

### 6.2 `status_tracker.rs` 状态与统计字段

- **Actor 消息指令**（`.rdata` 日志字串已证实）：
  - `InitTaskStatus`
  - `IncrementStatus`
  - `DecrementStatus`
  - `SetStatus`
  - `RemoveTaskStatus`
  - `ClearTask`
  - 任务完成时执行批量父目录状态刷新（`"批量更新父目录状态完成: task_id=..., updated_dirs=..."`）。
- **追踪指标与枚举字段名** (`@ 0x142b249e0`)：
  - 状态类：`Processing`, `Completed`, `Paused`, `Connecting`, `AccountException`, `TaskException`, `SyncError`, `PermissionException`, `SyncFailedException`
  - 计数/统计类：`TaskCount`, `ExecuteTime`, `ProcessingFileSize`, `CompletedFileSize`, `ProcessingFileCount`, `CompletedFileCount`
- **前端状态查询日志格式** (`@ 0x1425fcc48`)：
  `paused`, `connecting`, `acc_exc`, `task_exc`, `processing`, `completed`, `execute`, `sync_err`。

### 6.3 过滤规则体系

1. **`FilterRule` 数据库字段**（见 [01-frontend-and-db.md](file:///c:/Users/Sunny/Projects/RE/docs/01-frontend-and-db.md) 与 `.rdata` `@ 0x142c6011a`）：
   - `only_dir`
   - `ignore_dotfiles`
   - `ignore_extensions`
   - `size_lower_bound`
   - `size_upper_bound`
   （若 `filter_manager` 检测到上下限配置不合法，记录 `"文件大小限制设置不合理，使用默认值"` 并回退默认值。）
2. **内置临时文件正则 (`file_filter.rs` @ `0x1426cb103` & `0x1426cb1b0`)**：
   - 通用临时/冲突副本正则：
     ```regex
     (?i)(.*\.crdownload$|.*冲突副本.*|.*Conflicted Copy.*|.*の競合コピー.*|^Icon\r$|.*sync_temp_dir.*|.*FNSYNC.*|.*\.tmp$|.*\.temp$|^#.*)
     ```
   - Safari 下载目录正则：
     ```regex
     .*[/\\][^/\\]*\.download([/\\].*|$)
     ```
3. **选择性目录过滤 (`folder_filter.rs`)**：
   - **持久化文件**：`<APP_DATA_DIR>/<task_id>_folder_settings.dat`
   - **二进制编码格式**（已通过 `0x140151970` + `0x14077c450` 汇编字节码 100% 实证）：使用 **`bincode 2` 标准小端 varint 编码**序列化 `Vec<String>`（即被排除/选中的相对文件夹路径列表）：
     - 无符号整数/长度 varint 规则：`< 251 (0xFB)` 占 1 字节直存；`< 65536` 为 `0xFB + u16LE`；`<= u32::MAX` 为 `0xFC + u32LE`；否则 `0xFD + u64LE`；
     - 后接每个 `String` 的长度 varint 与 UTF-8 字节序列。
   - **运行时匹配规则**：将多个目录拼装为前缀匹配组合正则（`.rdata @ 0x142b3ea50`）：`^(...)`，单条路径模板为 `(?:<dir>(?:/.*|$))`。
4. **下载后占位/Pin 处理 (`file_download.rs` @ `0x1425fad00..0x1425fb300`)**：
   - 下载前检查目标是否已 `Pinned`；
   - 禁止把目录当文件下载（`forbid to download dir`）；对于目录节点直接确保本地目录存在；
   - 下载完成后检查占位符填充状态，视任务配置调用 `set UNPINNED` / `set InSync` / `dehydrate`。

---

## 7. 本地存储引擎逆向 (`base_version_store.rs` & `file_map.rs`)

### 7.1 `base_versions.sqlite` (`base_version_store.rs`, `FUN_1417163a0` / `FUN_141717960`)

#### 打开参数与建表 DDL

- **SQLite 打开方式**：`rusqlite::Connection::open_with_flags` 传入 `OpenFlags = 0x8046` (`READ_WRITE | CREATE | URI | NO_MUTEX`)。
- **`busy_timeout`**：调用 `Connection::busy_timeout(Duration::from_secs(5))` (**5000 ms**)。
- **初始化行为**：打开前清理遗留的 `.wal` / `.shm` 边车文件，设置：
  - `PRAGMA journal_mode = DELETE;`
  - `PRAGMA synchronous = NORMAL;`
- **DDL (`@ 0x142c5109d` / `0x142c51275`)**：

```sql
CREATE TABLE IF NOT EXISTS file_base_versions (
    local_root TEXT NOT NULL,
    remote_root TEXT NOT NULL,
    local_path TEXT NOT NULL,
    remote_path TEXT NOT NULL,
    server_version INTEGER NOT NULL,
    content_version INTEGER NOT NULL DEFAULT 0,
    local_size INTEGER,
    local_mtime INTEGER,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (local_root, remote_root, remote_path)
);

CREATE TABLE IF NOT EXISTS store_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
```

- **核心操作**：
  - `upsert`：`INSERT INTO file_base_versions (...) VALUES (...) ON CONFLICT(local_root, remote_root, remote_path) DO UPDATE SET local_path=excluded.local_path, server_version=excluded.server_version, content_version=excluded.content_version, local_size=excluded.local_size, local_mtime=excluded.local_mtime, updated_at=excluded.updated_at`
  - `rename_prefix`：在事务中按前缀批量重写 `local_path` 与 `remote_path`（目录移动/重命名时更新整棵子树基线版本）
  - `maybe_vacuum`：查询 `PRAGMA freelist_count` 与 `PRAGMA page_count`，当 `freelist_count > 127 (0x7f)` 且 `page_count <= freelist_count * 4` 时执行 `VACUUM` 并在 `store_meta` 更新 `last_vacuum_secs`。

### 7.2 RocksDB 文件索引 (`file_index_task_<id>`, `service\file_map.rs`)

每个同步任务在应用数据目录下拥有独立的 RocksDB 实例 `file_index_task_<task_id>`（配置见 [01-frontend-and-db.md](file:///c:/Users/Sunny/Projects/RE/docs/01-frontend-and-db.md) `OPTIONS-000007`）。

- **Root 节点固定 UUID**: `00000000-0000-0000-0000-000000000001`
- **4 类 Key 前缀**（经 `.rdata @ 0x142630db1..0x142630e98` 与 `FUN_1407a51f0` / `FUN_1407a8450` 实证）：

| Key 格式 | Value 格式 | 作用 |
| :--- | :--- | :--- |
| `node:<node_uuid>` | `NodeData` JSON | 主记录（15 字段，见下） |
| `parent:<parent_uuid>#<name>` | `<node_uuid>` | 唯一约束 `(parent_id, name)`、O(1) 子项查找、按 `parent:<parent_uuid>#` 前缀扫描直接子节点 |
| `file_index:<file_index>` | `<node_uuid>` | Windows `BY_HANDLE_FILE_INFORMATION` FileIndex / inode 反查节点 |
| `hash:<hash_hex>` | `<node_uuid>`（注：多文件同 hash 时存储格式 `unknown`） | 按内容哈希反查节点（`Node not found by hash`） |

- **`NodeData` JSON 字段与 `FileStatus` 枚举**（`.rdata @ 0x142630ec0` 与 `01-frontend-and-db.md` 互相印证）：
  - `FileStatus`: `1 = Completed (完成)`, `2 = Deleted (删除)`, `3 = Initialized (初始化)`
  - `NodeType`: `"file"` / `"dir"`
  - 路径不再静态保存，而是沿 `parent_id` 链回溯动态拼接。
  - `pinned`: `bool`（serde default `false`，兼容旧数据）。

---

## 8. 统一单库 WAL SQLite 替代方案设计

原官方客户端分散维护 **5 套独立存储**（`database.sqlite` + `log.sqlite` + `base_versions.sqlite` + 每任务一个 C++ RocksDB `file_index_task_<id>` + `<task_id>_folder_settings.dat` `bincode` 文件），存在跨库状态不同步、RocksDB C++ 体积/句柄/锁开销重、Windows 下边车文件冲突清理等历史包袱。

新客户端（Rust 原生 / Direct-IP EasyTier）可直接合并为 **单个 WAL 模式 SQLite 数据库** (`fnsync_state.sqlite`)：

### 8.1 连接与 PRAGMA 规范

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;       -- 配合 WAL 兼顾崩溃一致性与高并发吞吐
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA temp_store = MEMORY;
PRAGMA wal_autocheckpoint = 1000;
```

### 8.2 核心合并表设计（替代 RocksDB + `base_versions.sqlite` + `_folder_settings.dat`）

保留原 `database.sqlite` 中的 `system_table` / `nas_accounts` / `tasks` / `task_filter_rules` 表与 `logs` 表（见 [01-frontend-and-db.md](file:///c:/Users/Sunny/Projects/RE/docs/01-frontend-and-db.md)），并新增/整合以下 3 张核心表替代 RocksDB 与独立文件：

```sql
-- 1. 替代所有 RocksDB `file_index_task_<id>` 实例
CREATE TABLE IF NOT EXISTS file_nodes (
    task_id           INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    node_id           TEXT    NOT NULL,                  -- UUID，Root = '00000000-0000-0000-0000-000000000001'
    parent_id         TEXT,                              -- Root 为 NULL
    name              TEXT    NOT NULL,
    node_type         TEXT    NOT NULL CHECK (node_type IN ('file', 'dir')),
    status            INTEGER NOT NULL DEFAULT 3,        -- 1=Completed, 2=Deleted, 3=Initialized
    version           INTEGER,                           -- 服务端版本号
    content_version   INTEGER NOT NULL DEFAULT 0,        -- 内容版本号 (合入基线信息)
    local_modified_at INTEGER,
    nas_modified_at   INTEGER,
    file_index        INTEGER,                           -- Windows FileID / inode
    file_size         INTEGER,
    file_hash         TEXT,
    pinned            INTEGER NOT NULL DEFAULT 0,        -- 始终保留本地标记 (0/1)
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    PRIMARY KEY (task_id, node_id),
    UNIQUE (task_id, parent_id, name)                    -- 直接等价原 `parent:<parent_id>#<name>` 唯一索引
);

CREATE INDEX IF NOT EXISTS idx_file_nodes_file_index
    ON file_nodes(task_id, file_index) WHERE file_index IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_file_nodes_hash
    ON file_nodes(task_id, file_hash) WHERE file_hash IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_file_nodes_status
    ON file_nodes(task_id, status);

-- 2. 替代 `base_versions.sqlite`（保持原三元主键与协议语义，合入同一事务边界）
CREATE TABLE IF NOT EXISTS file_base_versions (
    local_root      TEXT    NOT NULL,
    remote_root     TEXT    NOT NULL,
    local_path      TEXT    NOT NULL,
    remote_path     TEXT    NOT NULL,
    server_version  INTEGER NOT NULL,
    content_version INTEGER NOT NULL DEFAULT 0,
    local_size      INTEGER,
    local_mtime     INTEGER,
    updated_at      INTEGER NOT NULL,
    PRIMARY KEY (local_root, remote_root, remote_path)
);

-- 3. 替代 `<task_id>_folder_settings.dat` (`bincode` 文件)
CREATE TABLE IF NOT EXISTS folder_filters (
    task_id     INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    remote_path TEXT    NOT NULL,                        -- 被过滤/排除的远端相对目录路径
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (task_id, remote_path)
);
```

### 8.3 映射优势与事务规则

1. **原子一致性**：在一次文件下载/上传/重命名/删除完成后，可在 **同一个 SQLite 写事务** 中同时更新 `file_nodes` 与 `file_base_versions`，彻底消除原架构下 RocksDB 已提交而 `base_versions.sqlite` 未提交导致的重启版本错乱。
2. **自然替代 RocksDB 二级索引**：
   - `node:<uuid>` -> `PRIMARY KEY (task_id, node_id)`
   - `parent:<parent_uuid>#<name>` -> `UNIQUE (task_id, parent_id, name)`（同时天然解决重名冲突与子树遍历）
   - `file_index:<id>` -> 部分索引 `idx_file_nodes_file_index`
   - `hash:<hex>` -> `idx_file_nodes_hash`（天然支持多个文件共享同一 hash，不再像单 key RocksDB 那样覆盖冲突）
3. **无 C++ 依赖与零边车清理问题**：去掉 RocksDB 后显著减小二进制体积与内存占用；WAL 模式下无需像原 `base_version_store::open` 一样在打开时暴力删 `.wal`/`.shm`，只需在优雅退出或空闲周期执行 `PRAGMA wal_checkpoint(TRUNCATE);`。
