# Feiniu Sync (`飞牛同步`) GUI Specification

> **Source of truth (read-only RE artifacts)**:
> - Shell: [index.html](file:///c:/Users/Sunny/Projects/RE/re_work/extracted_ui/index.html)
> - Bundle JS: [index-j0OzAfN8.js](file:///c:/Users/Sunny/Projects/RE/re_work/extracted_ui/assets/index-j0OzAfN8.js)
> - Bundle CSS: [index-D7bMY7MM.css](file:///c:/Users/Sunny/Projects/RE/re_work/extracted_ui/assets/index-D7bMY7MM.css)
> - Assets directory: `re_work/extracted_ui/assets/`
> - Native Tauri / IPC reference: [01-frontend-and-db.md](file:///c:/Users/Sunny/Projects/RE/docs/01-frontend-and-db.md), `fn-sync-client.exe`

All network addresses, hostnames, IDs, and credentials below use safe placeholders (`192.0.2.10:5667`, `MyFnNAS`, `nas.example.com:5667`, `demo_user`).

---

## 1. Window & Chrome Architecture

### 1.1 Native Tauri Windows (Observed in `fn-sync-client.exe`)

| Window Label | Title / i18n Key | Route / URL | Default Size (`inner_size`) | Min Size (`min_inner_size`) | Frame & Resizing |
|---|---|---|---|---|---|
| `main` | `Fn Sync Client Main` / `飞牛同步` | `/_app/task` (`/` redirects to `/task`) | `900 × 640` | `900 × 640` | `decorations: false`, `resizable: true` |
| `bar` | `Fn Sync Client Bar` | `/bar-page` | `400 × 516` | `400 × 516` | `decorations: false`, frameless tray popup |
| `async-oauth` | `oauth.title` (`登录授权` / `Login Authorization`) | `http://127.0.0.1:<ephemeral_port>[/c/<code>]` | `800 × 600` | — | Local TLS-terminating `axum_proxy` bridge |

- **Windows 10 top hairline**: [index.html](file:///c:/Users/Sunny/Projects/RE/re_work/extracted_ui/index.html) parses `navigator.userAgent` Windows build `< 22000` (`body[data-win10]`); root layout (`RouteComponent$4`) includes `i.overflow-hidden.border-t-[0.5px].border-black.border-solid` and root shell classes `.trim-ui__app-layout--window` (`1px solid var(--semi-color-border-modal)` + `--semi-shadow-app`).
- **Frameless drag region**: `data-tauri-drag-region="true"` is placed on `AppSidebar`, `AppLogo`, `<nav>`, and `PageHeader` left title container (`cursor-move`).

### 1.2 Main App Shell (`RouteComponent$4`)

Root container: `main.w-screen.h-screen.select-none.flex.box-border.bg-transparent` split horizontally into:
1. **`AppSidebar`** (left navigation rail)
2. **Content column** (`flex-1 bg-bg-1 size-full flex flex-col overflow-hidden`), rendering `<Outlet />` with sticky `PageHeader` at top and scrollable route body below.

#### Left Sidebar (`AppSidebar`)
- **Observed Width**: Explicitly `w-[160px]` (`160px`, `shrink-0 flex flex-col gap-1`). *(Note: `LogTable` also hardcodes `scroll.x = windowWidth - 160` to match this exact rail width; if target design adopts `~196px`, `LogTable` horizontal scroll offset must track the sidebar width.)*
- **Background**: Windows uses `bg-bg-0` (`--semi-color-bg-0`); macOS uses `bg-[rgba(var(--semi-neutral-1),0.8)]`.
- **Brand Header (`AppLogo`, Windows)**:
  - `flex gap-2 px-4 py-3.5` (`data-tauri-drag-region`).
  - Left icon: `SvgApp` (`size-6` / `24×24px`, `viewBox="0 0 40 40"`, `rx="9.54526"`).
  - Right title: `h2.text-text-0.text-sm.font-bold` rendering `appDisplayName` (`brand === "cn"` -> `"飞牛同步"`, otherwise `"FygoSync"`).
- **Primary Navigation (`nav.px-2.flex-1`)** — 3 items:
  1. `/task` — icon `Exchange`, label `nav.syncTasks` (`同步任务`)
  2. `/log` — icon `StickyNote`, label `nav.syncLogs` (`同步日志`)
  3. `/setting` — icon `Setting`, label `nav.settings` (`设置`)
  - Item styling: `p-2 rounded text-text-0 text-sm cursor-pointer flex items-center gap-2 h-7 box-border` (`28px` row height, `4px` radius).
  - Icon size: `size-4` (`16×16px`), `text-primary` when inactive, `text-white` when active.
  - Active item class: `bg-[var(--semi-color-primary)] !text-white font-bold`.
- **Bottom Action (`div.w-full.p-4`)**:
  - Borderless link-button (`s$5`, `font-normal text-[14px] text-text-0 hover:text-[var(--semi-color-link)]`) with `AddCircle` icon (`size-4 text-primary`) + label `task.createSyncTask` (`创建同步任务`).
  - Click behavior (`useTaskCreate().addNasTask`): if `getAllNasAccounts()` is non-empty, opens `CreateTaskModal`; if empty, launches `loginModal(...)` directly and advances to Step 2 (`Rule`) upon login.

### 1.3 Custom Top-Right Window Controls (`PageHeader` + `CaptionControlsWindows11`)

- Rendered in `PageHeader` (`w-full bg-bg-1 flex items-center justify-between cursor-move`) whenever OS `type() !== "macos"`.
- Left slot (`px-4 py-3 h-7 flex items-center flex-1`) holds route header content (`text-sm font-bold text-text-0` title on `/task` and `/setting`, or filter toolbar on `/log`).
- Right slot (`h-full py-2 box-border flex items-center gap-5 pt-0`) contains:
  - Vertical separator: `div.h-5.w-px.bg-divider-1` (`1px × 20px`).
  - **`CaptionControlsWindows11`**: 3 `WindowControlButton` controls, each `w-[46px] max-h-20 rounded-none bg-transparent`:
    1. **Minimize**: `icons.minimizeWin` (`10×1` SVG), calls `appWindow.minimize()` if `minimizable`; hover `hover:bg-[#0000000D] dark:hover:bg-[#FFFFFF0D]`.
    2. **Maximize / Restore**: `icons.maximizeWin` (`10×10` SVG) or `icons.maximizeRestoreWin` (`10×11` SVG) bound to `maximized` via `onResized`, calls `appWindow.toggleMaximize()` if `maximizable`; same hover state.
    3. **Close**: `icons.closeWin` (`10×10` SVG), calls `appWindow.close()` if `closable`; hover `hover:bg-[#c42b1c] dark:hover:bg-[#c42b1c] hover:!text-gray-50`.

---

## 2. Theme & Design Tokens

### 2.1 Theme Detection & Switching
- [index.html](file:///c:/Users/Sunny/Projects/RE/re_work/extracted_ui/index.html) queries `window.matchMedia("(prefers-color-scheme: dark)")` at boot and listens to `"change"` events, toggling `document.body.setAttribute("theme-mode", "dark")` / `removeAttribute("theme-mode")`.
- CSS tokens target Semi Design selectors:
  - Light: `body, body[theme-mode=dark] .semi-always-light`
  - Dark: `body[theme-mode=dark], body .semi-always-dark`
- Tailwind dark utility rules (`.dark\:...`) are also compiled in [index-D7bMY7MM.css](file:///c:/Users/Sunny/Projects/RE/re_work/extracted_ui/assets/index-D7bMY7MM.css) (used on sync mode dark `<img>` toggle `dark:hidden` / `dark:block` and caption hover buttons).

### 2.2 Color Palette (Observed CSS Custom Properties)

| Semantic Role | CSS Variable / Tailwind Class | Light Mode (`body`) | Dark Mode (`body[theme-mode=dark]`) |
|---|---|---|---|
| **App / Sidebar Canvas** | `--semi-color-bg-0` / `.bg-bg-0` | `rgb(241, 244, 249)` (`#F1F4F9`) | `rgb(20, 23, 26)` (`#14171A`) |
| **Main Content / Popup Surface** | `--semi-color-bg-1` / `.bg-bg-1` | `rgb(255, 255, 255)` (`#FFFFFF`) | `rgb(26, 30, 35)` (`#1A1E23`) |
| **Card Header / Striped Row Surface** | `--semi-color-card-DefaultBg` | `rgba(241, 244, 249, 0.3)` | `rgb(33, 38, 44)` (`#21262C`) |
| **Card Hover Surface** | `--semi-color-card-HoverBg` | `rgb(241, 244, 249)` (`#F1F4F9`) | `rgb(41, 48, 55)` (`#293037`) |
| **Interactive Fill Subtle / Hover** | `--semi-color-fill-0` | `rgba(104, 119, 141, 0.08)` | `rgba(255, 255, 255, 0.05)` |
| **Interactive Fill Active** | `--semi-color-fill-1` | `rgba(104, 119, 141, 0.15)` | `rgba(255, 255, 255, 0.09)` |
| **Subtle Divider / Card Border** | `--semi-color-divider-1` / `.border-divider-1` | `rgba(226, 232, 240, 0.9)` | `rgba(203, 213, 224, 0.1)` |
| **Control Border** | `--semi-color-border` | `rgb(203, 213, 224)` (`#CBD5E0`) | `rgb(57, 67, 76)` (`#39434C`) |
| **Window / Modal Outline** | `--semi-color-border-modal` | `rgba(226, 232, 240, 0.8)` | `rgba(113, 128, 150, 0.6)` |
| **Text Primary** | `--semi-color-text-0` / `.text-text-0` | `rgb(32, 35, 39)` (`#202327`) | `rgb(255, 255, 255)` (`#FFFFFF`) |
| **Text Secondary** | `--semi-color-text-1` / `.text-text-1` | `rgb(74, 85, 104)` (`#4A5568`) | `rgb(203, 213, 224)` (`#CBD5E0`) |
| **Text Tertiary / Muted** | `--semi-color-text-2` / `.text-text-2` | `rgb(132, 150, 174)` (`#8496AE`) | `rgb(113, 128, 150)` (`#718096`) |
| **Text Disabled / Subtle Icon** | `--semi-color-text-3` / `.text-text-3` | `rgb(169, 185, 204)` (`#A9B9CC`) | `rgb(78, 90, 110)` (`#4E5A6E`) |
| **Primary Blue Accent & Link** | `--semi-color-primary`, `--semi-color-link` | `rgb(33, 115, 223)` (`#2173DF`) | `rgb(33, 115, 223)` (`#2173DF`) |
| **Primary Hover** | `--semi-color-primary-hover` | `rgb(28, 101, 196)` (`#1C65C4`) | `rgb(50, 126, 225)` (`#327EE1`) |
| **Success** | `--semi-color-success` / `.text-success` | `rgb(91, 168, 90)` (`#5BA85A`) | `rgb(91, 168, 90)` (`#5BA85A`) |
| **Warning** | `--semi-color-warning` | `rgb(221, 107, 32)` (`#DD6B20`) | `rgb(221, 107, 32)` (`#DD6B20`) |
| **Error / Danger** | `--semi-color-danger` / `.text-danger` | `rgb(255, 4, 32)` (`#FF0420`) | `rgb(255, 4, 32)` (`#FF0420`) |
| **Close Button Hover (Win11)** | Tailwind class | `#c42b1c` (text `#f9fafb`) | `#c42b1c` (text `#f9fafb`) |

### 2.3 Typography, Radii, Shadows & Modal Styling
- **Font Family** (`--semi-font-family-regular`):
  `Inter, -apple-system, BlinkMacSystemFont, Segoe UI, PingFang SC, Hiragino Sans GB, Microsoft YaHei, Helvetica Neue, Helvetica, Arial, sans-serif`
- **Radii Tokens**:
  - `--semi-border-radius-extra-small`: `3px`, `--semi-border-radius-small`: `3px`, `--semi-border-radius-medium`: `6px`, `--semi-border-radius-large`: `12px`, `--semi-border-radius-full`: `9999px`, `--semi-border-radius-circle`: `50%`
  - Tailwind `.rounded`: `0.25rem` (`4px`), `.rounded-md`: `0.375rem` (`6px`), `.rounded-lg`: `0.5rem` (`8px`)
  - Button defaults: `--semi-border-radius-custom-button-small: 6px`, `default: 8px`, `large: 12px`
- **Shadows**:
  - `--semi-shadow-app`: `0px 15px 20px 0px var(--semi-color-shadow), 8px 8px 16px -6px rgba(3,3,3,.08), 1px 12px 42px -4px rgba(10,10,10,.08)`
  - `--semi-shadow-dropdown`: `0px 12px 42px -4px rgba(20,23,26,.12), 0px 8px 18px -6px rgba(20,23,26,.2)`
- **Standardized Modal Overrides (`.custom-modal` + `semiGlobal.config.overrideDefaultProps.Modal`)**:
  - Centered, `maskClosable: false`, mask backdrop `var(--semi-color-overlay-CustomAnti)`.
  - `.custom-modal`: `margin: 0 !important`, content padding `0`, body padding `0 20px`, header `padding: 7px 16px; border-bottom: 1px solid var(--semi-color-divider-1)`, centered `12px` title (`padding-left: 24px`), footer `padding: 0 20px; margin: 20px 0` with `min-width: 88px` buttons (`cancelButtonProps: { theme: "outline", type: "tertiary" }`).

---

## 3. Routes & Modals

### 3.1 Route `/task` (`/_app/task`, `RouteComponent$2`)

- **Data & Realtime Updates**:
  - Queries `getAllNasAccounts()` (`queryKeys.allNasAccounts`) and `getAllTasks()` (`queryKeys.allTasks`).
  - Subscribes to `"update_task_status"` Tauri events; triggers immediate refetch plus 1s polling for 5s debounce window.
  - Calls `initializeProgressState()`: initial `getExtendedLogs()` + `"progress"` event listener storing `extended_logs` in global store (`store.extendedLogs`).
- **Empty State (`tasks.length === 0`) -> `Empty`**:
  - `flex flex-col justify-center items-center p-[88px] h-full bg-bg-1 rounded-md`:
    - 3-step onboarding card (`aspect-[706/304] w-full rounded-md border border-[var(--semi-color-border)] mb-5`) with `Lottie` animation (`guide-light-{0,1,2}.json` or `guide-dark-{0,1,2}.json`), top-left copy overlay (`guide.beforeStart` -> `guide.fnSyncCan` -> `guide.fnSyncCanAlso`), and bottom-left step indicator (`1 / 3`).
    - Bottom action bar: left `"了解更多"` external help link (`https://help.fnnas.com/articles/fnosV1/sync/create.md`), right `!w-[160px] !rounded` buttons: `上一步` (step > 0), `下一步` (step < 2), or solid primary `+ 创建同步任务` (step 2).

#### NAS Group Header (`RenderNasInfo`)
- Tasks are grouped by `task.nas_acc_id` inside scrollable `<a$b>` (`mb-5` per NAS group).
- Sticky header: `flex items-center gap-1 px-4 sticky top-0 bg-bg-1 mb-3 z-10`:
  1. NAS icon (`img.w-5`, inline SVG `ic`, `16×16` NAS chassis graphic)
  2. `<nas.nas_name>` (`text-text-1 text-xs`, e.g., `MyFnNAS`)
  3. `<addr_type_label>` (`text-text-2 text-xs`), polled every 5s via `getAddrType(nas.conn_type, nas.address)`. When `getAddrTypeMap()` resolves to `"IP"`, `isPrivateIP(address)` differentiates `"局域网"` (`connection.lan`) vs `"公网IP"` (`connection.publicIp`); other mappings include P2P (`P2P连接`), Relay (`中继转发`), Public Network (`公网连接`).
  4. Vertical `<Divider layout="vertical" className="!h-2" />`
  5. `<nas.address>` (`text-text-2 text-xs`, e.g., `192.0.2.10:5667`)
  6. Borderless edit icon button (`Edit$1`, `14px`, tooltip `更新连接方式` / `"Update Connection Method"`), opening `updateNasAccountModal(nas.id)` -> `UpdateNasAccountContent` and reloading tasks on update.

#### Task Card Anatomy (`Item`)
Outer card: `mx-4 mb-3 border border-solid border-[var(--semi-color-divider-1)] rounded-md overflow-hidden`.

1. **Header Row** (`px-4 py-3 flex bg-[var(--semi-color-card-DefaultBg)] border-0 border-b border-solid border-[var(--semi-color-divider-1)]`):
   - **Left identity cluster** (`flex items-center gap-2 w-full overflow-hidden`):
     - **`StatusIcon`**: `w-[38px] relative shrink-0` folder PNG (`X.Folder`, `folder-Ca25cVRJ-Ca25cVRJ.png`) with a bottom-right `size-[18px] rounded-full bg-bg-1` badge rendering `TaskStatusIcon`:
       - `INIT (1)` / `SYNCING (2)`: spinning `Restart` (`text-link animate-spin`)
       - `COMPLETED (4)` / `IDLE (8)`: `CheckCircleFill` (`text-[--semi-color-success]`)
       - `SEGMENT_COMPLETED (6)`: `CheckCircleFill` (`text-[#DD6B20]`)
       - `PAUSED (3)`: `PauseCircle` (`text-[--semi-color-warning]`)
       - Error states (`FAILED (5)`, `ERROR (7)`, `ACCOUNT_ERROR (9)`, `FAILED_LOCAL_DIR (10)`, `FAILED_NAS_DIR (11)`, `VERSION_INCORRECT (12)`, `NAS_NO_ACL_SUPPORT (13)`, `NAS_NO_PERM (14)`, `NAS_FILE_NOT_EXISTS (15)`, `SECURITY_CODE_ERROR (16)`): rotated `InformationFill` (`text-[--semi-color-danger]`)
     - **Title + Status (`flex flex-col flex-1 overflow-hidden`)**:
       - Task title (`Typography.Paragraph ellipsis`), falling back to `同步任务 <id>`.
       - `Status` line (`flex items-center gap-3 text-xs`, polls `getTaskStatusSummary(task_id)` every 1000ms):
         - Status label (`text-text-1`, or `!text-[var(--semi-color-danger)]` on error states).
         - When `SYNCING`: blue percentage `Math.min(completed_file_size / processing_file_size * 100, 100).toFixed(0)%` (`text-[11px] text-[var(--semi-color-primary)]`) + `"共 <execute_count> 项 (<size>) - 传输完成 <completed_count> 项 (<size>)"`.
         - When `FAILED` / `ERROR`: timestamp `YYYY-MM-DD HH:mm`, optional `"失败 <sync_error_count> 项"`, and `<Link to="/log" search={{ taskId }}>` `"查看详情"`.
   - **Right action cluster** (`flex-1 flex items-center justify-end gap-4`):
     - Circular borderless `26×26px` (`!size-[26px]`) primary action button (throttled `1s`, swaps to `Loader` spinner for `2s` after click):
       - `PAUSED`: `PlayMini` (`resumeTask`, tooltip `启动任务`)
       - Error states: `Restart` (`renewTask`, tooltip `重试任务`)
       - `SYNCING` / `COMPLETED`: `StopCircle` (`pauseTask`, tooltip `暂停任务`)
     - `···` `Dropdown` (`trigger="click"`, `position="bottomRight"`, `DotHorizontal` icon in `!size-[26px]` button):
       - `任务设置` (`EditTaskDialog.showModal({ task })`; disabled on macOS when `open_cloud === 1`)
       - `同步日志` (navigates to `/log?taskId=<id>`)
       - `删除` (`type="danger"`, opens confirmation modal for `deleteTask(id)` + `deleteFolderFilterFile(id)`; shows cloud-specific warning copy when `open_cloud === 1`)

2. **3-Column Metadata Row** (`grid grid-cols-[2fr_2fr_1fr] gap-6 px-4 py-3`):
   - **Column 1 (`电脑文件路径` / `task.path.pc`)**: Clickable (`openPath(task.pc_path)` unless `FAILED_LOCAL_DIR`). Shows middle-ellipsized `pc_path` (`text-text-2 text-[12px] leading-[18px]`); if `FAILED_LOCAL_DIR`, shows `text-danger` `"本地目录丢失或没权限"` and reveals full path on `.group:hover`.
   - **Column 2 (`NAS 文件路径` / `task.path.nas`)**: Shows middle-ellipsized `getNasPathDisplay(task.nas_path)`; if `FAILED_NAS_DIR` or `NAS_FILE_NOT_EXISTS`, shows `text-danger` `"NAS目录丢失或没权限"` and reveals path on hover.
   - **Column 3 (`规则设置` / `settings.ruleSettings`)**: Shows localized mode (`双向同步`, `仅下载`, `仅上传`) and, if `task.open_cloud` is truthy, inline `SvgWinOnDemandSyncIcon128` (`size-4 shrink-0`, `viewBox="0 0 128 128"`) wrapped in `<Tooltip content="按需同步">`.

---

### 3.2 Create / Edit Task & NAS Authentication Modals

#### Create Task Wizard (`CreateTask`)
- `<Modal width={680} className="custom-modal" bodyStyle={{ height: "482px" }} maskClosable={false}>`, title `创建同步任务`.
- **Top 3-Step Indicator (`Setp`)**: numbered `size-5 rounded-full` badges connected by `ArrowRightS` (`size-4 text-text-3`):
  1. `1 同步设备` (`EStep.Device`)
  2. `2 规则设置` (`EStep.Rule`)
  3. `3 同步路径` (`EStep.Path`)
  - Active step badge uses `!bg-primary !text-[var(--semi-color-white)]` and `!text-text-0` label; inactive uses `bg-[var(--semi-color-fill-0)]` and `text-text-2`.

##### Step 1: `Device` (NAS Account Selection)
- Lists all saved accounts from `getAllNasAccounts()` in a scrollable list (`p-2 rounded-md hover:bg-default-hover group`):
  - Radio selection (`checked: form.nas_acc_id === acc.id`), small `Avatar`, bold `username`, muted `address`, and hover-revealed `Trash` delete icon button (`deleteNasAccount(id)`, blocked with toast `"存在任务，不能删除"` if tasks reference it).
- Footer left: outline primary button `连接NAS设备` -> closes wizard temporarily, launches `loginModal`, returns to wizard with `newAddNasAccId`.
- Footer right: `取消` (`onClose`) and `下一步` (`onNext`: runs `checkConnect()` via WS `appcgi.sysinfo.getMachineId` and checks `getNasAccountById`; shows `Spin` while validating).

##### NAS OAuth / Connection Flow (`loginModal` -> `LoginForm` + `MDNSDialog` + `open_oauth_window`)
Triggered when adding a NAS account or clicking the edit icon in `RenderNasInfo` (`UpdateNasAccountContent`):
1. **Address Input Form**:
   - Single `Form.Input` (`field="address"`, placeholder `"请输入IP 地址、域名或 FN ID"`), plus `"HTTPS 安全访问 ： 已开启"` tooltip (`LinkTips`) showing IP (`192.0.2.10:5667`), domain (`https://nas.example.com:5667`), and FN ID examples.
   - Left link button `"发现局域网内设备"` opens `MDNSDialog` (`width={400} height={560} className="custom-modal"`), which runs `plugin:mdns|browse_many` for `_trim._tcp.local.`, parses `https[=:](\d+)` from TXT (default `5667`), lists discovered devices with `Z.LocalNas` inside `size-10 rounded-full bg-[#F1F4F9]`, and fills `<ip>:<https_port>`.
   - Submit button (`"连接NAS设备"` / `"更新"`).
2. **Pre-Flight Normalization & Validation**:
   - Verifies `navigator.onLine`.
   - `trimAddress` -> `splitSecurityCodePath` (separates trailing `/c/<code...>` security code path when host is IPv4/IPv6/`host:port`) -> `getConnectionTypeAndAddress` (`"ip"` with default `:5667`, `"fnid"` for bare ID or `*.fnos.net` / `*.5ddd.com`, else `"host"`).
   - Invokes `checkTrimAddress(connType, address)` to verify reachability and NAS sync server availability.
   - **Security code check**: If `securityCodePath` is non-empty, invokes `checkOauthSecurityCode(address + securityCodePath)` (`boolean`). Rejects with `sync.status.securityCodeError` (`"访问码异常，请重新编辑"`) on `false`.
3. **OAuth Webview & Local Proxy (`open_oauth_window` & Callback)**:
   - Frontend calls `handleAuth(fullUrl, connType, accountId)` which invokes `open_oauth_window({ url: fullUrl, connType, accountId })` and registers `once("oauth-result")`.
   - Rust backend (`fn-sync-client.exe` `open_oauth_window` + `crates\axum_proxy`):
     - If `connType === "fnid"`, resolves target host via `https://... /api/v1/fn/con` (`get_fnid_host`).
     - Starts a local `axum_proxy` TLS-terminating HTTP reverse proxy bound to `http://127.0.0.1:<port>` (`127.0.0.1:0`, ignoring self-signed NAS certs via `NoCertificateVerification`).
     - Opens Tauri webview window labeled `"async-oauth"` (`800×600`, title `oauth.title`) pointed at `http://127.0.0.1:<port>[/c/<code>]`.
   - Inside `"async-oauth"`, Tauri's WebView2 initialization script exposes `window.__TAURI_INTERNALS__` / `window.ipc.postMessage` (WebView2 `window.chrome.webview.postMessage`). Upon web authentication completion, the NAS login flow invokes `put_auth_result(data)` (Tauri IPC `commands$1.putAuthResult`), which emits `"oauth-result"` to the main window and closes the OAuth window & proxy (`oauth proxy state cleaned`).
   - Observed `"oauth-result"` payload:
     ```ts
     {
       code: number; // 0 = success; 1 = window closed silently
       msg: string;
       data: {
         machineId: string;
         uid: string;
         user: string;
         token: string;
         longToken: string;
         secret: string;
         cookie?: string;
       };
     }
     ```
   - Frontend calls `getNasAccountByNasId(data.machineId)`:
     - Existing NAS: rejects different `uid` (`"当前NAS已登录，不允许登录其它账号"`), else updates credentials via `updateNasAccountByAuth`, optionally confirms & updates connection method (`updateNasConnTypeById`), and reloads tasks.
     - New NAS: persists via `connectNasByAuth`.
   - *(Note: Legacy username/password RSA+AES `connect_nas` / `update_nas_account_password` commands exist in the Rust command map/docs, while the active UI uses `LoginForm` + `open_oauth_window`.)*

##### Step 2: `CreateTaskRule` (`RuleFormComponent`)
- **Task Name**: `Form.Input` (`field="name"`, `maxLength={32}`, `WordCount` suffix `<len>/32`).
- **Sync Mode Cards (`Form.RadioGroup field="mode"`, `grid grid-cols-3 gap-3`)**:
  Each card uses `p-3 rounded-lg cursor-pointer border border-[var(--semi-color-border)]`, top-right radio dot, `border-[var(--semi-color-primary)]` when selected, bold `16px` title, and theme-switched diagram (`dark:hidden` vs `dark:block`):
  1. **`bisynchronous` (`双向同步`)**:
     - Light default: Vite-inlined base64 PNG `bisynchronousDefault` inside `index-j0OzAfN8.js` (no standalone file in `assets/`)
     - Light checked: `bisynchronous_checked-JuSgInfW.png` (`528×384`)
     - Dark default: `dark_bisynchronous_default-CSP7CvIb.png` (`352×256`)
     - Dark checked: `dark_bisynchronous_checked-CL5QFuaB.png` (`352×256`)
  2. **`downloadonly` (`仅下载`)**:
     - Light default: Vite-inlined base64 PNG `downloadonlyDefault` inside `index-j0OzAfN8.js`
     - Light checked: `downloadonly_checked-PQ84BGbh.png` (`528×384`)
     - Dark default: `dark_downloadonly_default-DF1is1nQ.png` (`352×256`)
     - Dark checked: `dark_downloadonly_checked-5HHOqCqG.png` (`352×256`)
  3. **`uploadonly` (`仅上传`)**:
     - Light default: Vite-inlined base64 PNG `uploadonlyDefault` inside `index-j0OzAfN8.js`
     - Light checked: `uploadonly_checked-C5RAVH6-.png` (`528×384`)
     - Dark default: `dark_uploadonly_default-BPi0bVeL.png` (`352×256`)
     - Dark checked: `dark_uploadonly_checked-DHVSrnCt.png` (`352×256`)
- **`ModeTips`**: `text-sm text-text-2 pb-3 border-b border-divider-1` dynamic description for the selected mode.
- **On-Demand Cloud Sync Toggle (`open_cloud`)**:
  - Rendered **only when `mode === "bisynchronous"`** (switched off when changing to `uploadonly` / `downloadonly`): `Form.Checkbox field="open_cloud"` (`按需同步`, tooltip explaining placeholder dehydration / Windows Cloud Files behavior; disabled in Edit Task if already enabled on creation, and on macOS when editing).

##### Step 3: `Path` (Directory Pickers + Filter/Selective Sync Modal)
- **Local Directory (`电脑文件路径`)**: `PathField` button opening native Tauri folder dialog (`open({ directory: true })`). Blocks drive roots (`/^[a-zA-Z]:[\\/]?$/i` or `/`), existing sync roots (`isPathSyncRootCommand`), and external drives (`isExternalDevicePath`). (On macOS with `open_cloud`, path is auto-computed via `getMacosCloudPcPath`).
- **NAS Directory Browser + Mkdir (`NAS 文件路径` -> `usePickFolder`)**:
  - Multi-root NAS file picker supporting **我的文件** (`MyFilesPicker`, WS `stor.getUserStorage` -> `file.lsDir` / `file.ls`) and **团队文件** (`useTeamPicker`, WS `file.team.lsDir` when `trimVersion >= "1.2.0"`).
  - Supports breadcrumb navigation (`formatPath`), file/folder type icons from maps `X` & `Y`, and **新建目录** (`useMkdir`) via WS `{ req: "file.mkdir", path }` (validating forbidden chars `/ \ ? * : " < > |`, length limit, and `.@#local`).
- **Bottom Actions**: `上一步`, `过滤规则` (opens `MoreRuleModal`), `取消`, `创建`.

##### Filter Rules & Selective Sync Modal (`MoreRuleModal` / `EditTaskModal`)
Both `MoreRuleModal` (from Step 3 `过滤规则`) and `EditTaskModal` (`任务设置` dropdown) share `<Modal width={680} bodyStyle={{ height: "390px" }} className="custom-modal">` with tabs:
- **Edit Task Tabs**:
  1. `任务设置` (`RuleFormComponent`, `isEdit=true`)
  2. `规则设置` (`MoreRuleFormComponent`)
  3. `选择性同步` (`File$1` folder exclusion tree)
- **`MoreRuleModal` Tabs**: `过滤规则` (`MoreRuleFormComponent`) + `选择性同步` (`File$1`).
- **`MoreRuleFormComponent` Fields**:
  - **File size lower bound**: checkbox `enable_size_lower` (`排除小于`) + `CapacityInputField` (`size_lower_bound` `1..9999`, unit `B/KB/MB/GB`, capped `< 100GB`).
  - **File size upper bound**: checkbox `enable_size_upper` (`排除大于`) + `CapacityInputField` (`size_upper_bound`, validated `min <= max`).
  - **Hidden files**: checkbox `ignore_dotfiles` (`排除前缀带 “.” 的隐藏文件和文件夹（如 .DS._Store）`).
  - **File extensions**: checkbox `enable_ignore_ext` (`排除文件类型`) + `Form.TagInput field="ignore_extensions"` (`allowDuplicates: false, showClear: true, addOnBlur: true`, validated `/^[a-zA-Z0-9\-_]+$/`, hint that `tmp` and `temp` are always filtered by the system).
- **Selective Folder Exclusion Tree (`File$1`)**:
  - Bordered container `height: 317px` (`Tree`, `height={299}`, `indent={36}`, `rowHeight={36}`).
  - Root node reflects sync mode (`默认同步` + `getModeLabelIcon(mode)`), initially expanded.
  - Lazy-loads directory layers via `cmdGetFolderLayer` / `cmdGetFolderLayerWithParams` (`child_existence === "has_children"` shows expand chevron + `Spin` while loading).
  - Tri-state `TreeNodeCheckbox` (`checked` / `indeterminate` / unchecked) tracks override map (`include` / `exclude`) and persists relative exclusion paths via `saveFolderFilterPaths(taskId, relativePaths)`.

---

### 3.3 Route `/log` (`/_app/log`, `RouteComponent` + `LogTable`)

- **Header Toolbar (`PageHeader` children, `flex py-3 justify-between w-full`)**:
  - Left filter controls (`flex gap-2`):
    1. **Task selector (`TaskSelect`)**: `Select size="small" className="!w-[120px] !rounded custom-select"` with search/filter (`filter: true`), defaulting to `0` (`"全部任务"`), syncing URL search param `?taskId=<id>`.
    2. **Time range selector (`DateSelect`)**: `Select size="small"` (`!w-[120px]`, expands to `!w-[210px]` when `"custom"`) with presets `"all"` (`全部`), `"last_7_days"` (`最近7天`), `"last_15_days"` (`最近15天`), `"last_30_days"` (`最近30天`), plus bottom-slotted `DatePicker type="dateRange"` (`YYYY.MM.DD 至 YYYY.MM.DD`).
    3. **Search box (`ForwardInput`)**: `size="small" className="!w-[140px] !rounded"`, `Search` prefix icon, `showClear`, placeholder `"搜索文件名称"` (`search.fileName`).
  - Right clear button: borderless `!size-[28px] !rounded` `Trash` icon button (`hover:!text-danger`, tooltip `"清空所有日志"`), opening warning confirmation `<Modal>` calling `commands$1.clearAllLogs()`.
- **Active Transfer Progress State**:
  - *(Note: `extended_logs` and `"progress"` are subscribed in `/_app/task` (`RouteComponent$2`) and rendered live inside `/bar-page`; `/_app/log` itself displays historical persisted log rows from `queryLogs` and listens to `"log-update"` to refetch automatically, while `getLogsBySize` / `exportLogFile` lives on `/setting`.)*
- **Virtualized Infinite-Scroll Table (`LogTable`)**:
  - `Table size="small" className="!h-full log-table border-t border-divider-1 border-solid"`, `pagination={false}`, `virtualized={{ itemSize: 28, onScroll }}`, `scroll={{ x: windowWidth - 160, y: windowHeight - 89 }}`, odd-row zebra stripe `!bg-card-DefaultBg`, resizable columns:
    1. **`文件名称` (`name`, `width: 200, minWidth: 200, resize: true`)**: Renders `formatPathNameView(name)` (`hover:text-link cursor-pointer text-xs`); clicking invokes `commands$1.revealItemInDir(record.path)` to highlight the file in Explorer/Finder.
    2. **`任务` (`task_id`, `width: 120, minWidth: 140`)**: Ellipsized task name with tooltip (`tasks[task_id]` or fallback `"同步任务 <id>"`).
    3. **`时间` (`created_at`, `width: 160`)**: Formatted `YYYY-MM-DD HH:mm:ss`.
    4. **`状态` (`status`, `width: 120`, header hover `Dropdown` filter)**: Filter options `全部 (-100)` / `成功 (1)` / `失败 (0)`. Cell renders `失败` (`text-danger`) or `成功` (`text-success`); header highlights `text-primary` when filtered.
    5. **`事件` (`action_code`, `width: 140, minWidth: 140, resize: true`, header hover `Dropdown` filter)**: Filter by `getActionCodeTextForLogMap()` entries or `全部 (-100)`. On failure (`status === 0`), displays `<actionLabel>-<getErrorMessage(failed_code)>[: failed_text]`.
    6. Trailing flex spacer column (`dataIndex: "e"`, `!p-0`).
  - **Empty State**: `160×150` `SvgEmptyLogs` (light) / `SvgEmptyLogsDark` (dark) + `"暂无日志"`.

---

### 3.4 Route `/setting` (`/_app/setting`, `RouteComponent$1`)

Divided into 4 vertical `section` blocks (`px-4`, separated by `h-px m-4 bg-[var(--semi-color-divider-1)]`):

1. **General & About Section**:
   - **Language** (rendered only when `supportedLanguageOptions.length > 1`; current build parses `"zh:简体中文"` so `xe === false` and the dropdown is hidden unless additional locales are added): `Select size="small" className="!w-[200px] !rounded custom-select"`, calls `updateSettings("language", ...)` + `setSyncSdkLocale` + `appRestart()`.
   - **Launch at startup (`开机时自动启动`)**: `Checkbox` bound to `plugin:autostart` (`is_enabled` / `enable` / `disable`).
   - **Auto-update (`有新版本时自动更新`)**: `Checkbox` bound to `system_table.autoUpdate`.
   - **About / Version Update**: Displays `"当前版本: V<appVersion> (<gitHash>)"` + primary small button `"检查更新"` (shows `size-2 bg-danger rounded-full` red badge dot when `updater` has a pending update; throttled to 5s cache).
   - **Theme note**: Dark/light theme follows the OS color scheme automatically via `matchMedia("(prefers-color-scheme: dark)")` in [index.html](file:///c:/Users/Sunny/Projects/RE/re_work/extracted_ui/index.html); there is no manual theme switcher in `/setting`.
2. **Sync Log Cleanup Rules (`同步日志删除规则`)**:
   - **Retention Count (`日志保存数量`)**: Checkbox + `!w-[200px]` Select (`不限制 (0)`, `100 万条`, `300 万条`, `500 万条`).
   - **Retention Time (`日志保存时间`)**: Checkbox + `!w-[200px]` Select (`不限制 (0)`, `30 天`, `90 天`, `180 天`, `360 天`).
3. **Global Speed Limit (`全局限速设置` -> `SpeedInput`)**:
   - **Max Upload Speed (`最大上传速度`)** & **Max Download Speed (`最大下载速度`)**: Checkbox (`-1` = `"不限制"`) + `InputNumber` (`!w-[200px]`, `hideButtons`, `precision={0}`, `min={0}`, suffix `"KB/s"`, commits integer `0..9999999` on blur; validates range `0-9999999`).
4. **Export Logs (`导出日志文件`)**:
   - Primary small button invoking `commands$1.exportLogFile()` -> `revealItemInDir(zipPath)`.

> **Scope note on NAS account management**: In the observed `fn-sync-client.exe` UI bundle, NAS account management is **not** inside `/setting`: adding/switching/deleting NAS accounts lives in Step 1 (`Device`) of `CreateTaskModal`, and editing/re-authenticating a NAS connection lives in the sticky NAS header (`RenderNasInfo` -> `UpdateNasAccountContent`) on `/task`. Implementations targeting parity with `docs/05-gui-spec.md` may either preserve that placement or mirror it into `/setting` as needed.

---

### 3.5 Route `/bar-page` (Tray Popup Window, `400 × 516`)

Frameless rounded container: `bg-bg-1 w-screen h-screen rounded-md overflow-hidden flex flex-col select-none`.

1. **Header (`BarHeader`, `px-5 py-4 flex items-center justify-between border-b border-b-divider-1`)**:
   - Left (`flex-1 flex items-center gap-2`): `size-8` status icon (`Cloud`, spinning `#2173DF` `RestartFill`, `CheckCircleFill` success, `PauseCircleFill`, `LinksFill`, or `AlertCircleFill` / `CloseCircleFill` danger) + bold `16px` global status label from `getGlobalTasksStatus()`.
   - When `SyncTotalStatus.Syncing (1)`: displays vertical upload (`ArrowUp text-[10px] text-link`) & download (`ArrowDown text-[10px] text-success`) live speed readout via `getTrafficQuery()` (`useTrafficFormatSpeed`).
   - Right: single quick-toggle button (debounced 500ms) showing `"暂停任务"` when syncing (pauses all non-paused tasks) or `"继续"` when all paused (resumes all paused tasks).
2. **Body (`main.flex-1.border-b.border-b-divider-1.overflow-hidden`)**:
   - Empty (`total <= 0`): centered `w-[160px]` `NotTasks` SVG + `"暂无同步任务"`.
   - Active + Recent List (scrollable `<a$b>`):
     - Active items from `extended_logs` mapped to `TransferFileItem`: shows file-type icon (`Q(fileOptions)`), filename, `ProgressBar` (or `"准备中..."` while `progress <= 0`).
     - Completed items (`CompletedList` from `getCompletedItems()`, relative timestamp ticking every 60s): file icon, filename, action status (`已上传` / `已下载`) or `失败 + getErrorMessage(failed_code)`, and relative timestamp (`formatTime`).
3. **Footer (`BarFooter`, `px-5 py-4 flex items-center justify-between text-text-1 text-sm`)**:
   - Left links separated by `w-px h-base-tight bg-divider-1`: `"设置"` (`openWindow("setting")`), `"打开应用"` (`openWindow(null)`), `"升级FN权益"` (`openBrowser("https://fnnas.com/fn-connect")`).
   - Right link: `"退出"` (`appQuit()`).

---

## 4. Asset Manifest (`crates/fnsync-gui/frontend/assets/`)

Copy the following verified assets from [extracted_ui/assets](file:///c:/Users/Sunny/Projects/RE/re_work/extracted_ui/assets) (omitting the 22 unused `@trim/ui` components such as `PhotoFrame*`, `NoFace*`, `StoragePoolCreated*`, `SsdCacheFormat*`, `Recognizing*`, `UploadGuide*`, etc.).

### 4.1 Sync Mode Card Illustrations (6 Dark + 3 Light Checked PNGs)

| Exact Source Filename | Size (Bytes) | Dimensions | Usage |
|---|---:|---|---|
| `bisynchronous_checked-JuSgInfW.png` | 22,927 | `528×384` | Two-way sync card (light, checked) |
| `downloadonly_checked-PQ84BGbh.png` | 23,491 | `528×384` | Download-only card (light, checked) |
| `uploadonly_checked-C5RAVH6-.png` | 22,233 | `528×384` | Upload-only card (light, checked) |
| `dark_bisynchronous_default-CSP7CvIb.png` | 10,105 | `352×256` | Two-way sync card (dark, unchecked) |
| `dark_bisynchronous_checked-CL5QFuaB.png` | 13,587 | `352×256` | Two-way sync card (dark, checked) |
| `dark_downloadonly_default-DF1is1nQ.png` | 9,974 | `352×256` | Download-only card (dark, unchecked) |
| `dark_downloadonly_checked-5HHOqCqG.png` | 13,671 | `352×256` | Download-only card (dark, checked) |
| `dark_uploadonly_default-BPi0bVeL.png` | 9,979 | `352×256` | Upload-only card (dark, unchecked) |
| `dark_uploadonly_checked-DHVSrnCt.png` | 12,960 | `352×256` | Upload-only card (dark, checked) |

*(Important: In the extracted bundle, the 3 light-mode unchecked illustrations `bisynchronousDefault`, `downloadonlyDefault`, `uploadonlyDefault` are base64-inlined inside [index-j0OzAfN8.js](file:///c:/Users/Sunny/Projects/RE/re_work/extracted_ui/assets/index-j0OzAfN8.js) rather than standalone PNG files. Extract those 3 `data:image/png;base64,...` strings if standalone light default PNGs are needed.)*

### 4.2 Folder, File-Type & Device Icons (`108×108` PNGs, `< 12 KB` each)

**Folders & Roots (7 files, used in Task Card, NAS Browser, Selective Sync Tree)**:
- `folder-Ca25cVRJ-Ca25cVRJ.png` (9,256 B) — Task Card `StatusIcon` & NAS folder rows
- `multiple-files-EnZ-P5Jk-EnZ-P5Jk.png` (11,252 B)
- `user-folder-tqw9uGul-tqw9uGul.png` (9,318 B) — My Files root
- `team-Cg3aUd1M-Cg3aUd1M.png` (9,938 B) — Team Files root
- `share-folder-H19sNjqy-H19sNjqy.png` (9,655 B)
- `app-share-BSQHl-Vv-BSQHl-Vv.png` (5,472 B)
- `recycle-bin-DcCJc0yk-DcCJc0yk.png` (9,303 B)

**File Types (19 files, used by `Q(fileOptions)` in NAS Browser & Tray `TransferFileItem`)**:
- `image-CIxdw2LH-CIxdw2LH.png` (7,782 B)
- `video-CPjjszLn-CPjjszLn.png` (7,804 B)
- `audio-uHvvRnml-uHvvRnml.png` (8,307 B)
- `pdf-Dc1DPwuh-Dc1DPwuh.png` (8,470 B)
- `word-DIWgtq-i-DIWgtq-i.png` (8,325 B)
- `xlsx-B1bRRpgk-B1bRRpgk.png` (8,676 B)
- `ppt-IOK4UrT_-IOK4UrT_.png` (7,862 B)
- `txt-DZ5UNZ8g-DZ5UNZ8g.png` (7,658 B)
- `html-DhVNAYhw-DhVNAYhw.png` (9,122 B)
- `zip-Qikh6r3b-Qikh6r3b.png` (8,180 B)
- `bt-iuzSQQso-iuzSQQso.png` (8,440 B)
- `exe-DgRNjSoE-DgRNjSoE.png` (8,092 B)
- `iso-CSgZ_4y2-CSgZ_4y2.png` (7,836 B)
- `xmind-UHJNEHxN-UHJNEHxN.png` (7,662 B)
- `fpk-C232OLmF-C232OLmF.png` (7,606 B)
- `apk-j_uKfi48-j_uKfi48.png` (8,157 B)
- `share-link-CGVK5UHu-CGVK5UHu.png` (9,209 B)
- `file-collection-SNYuhhYK-SNYuhhYK.png` (5,749 B)
- `other-D0vQPIA6-D0vQPIA6.png` (8,255 B)

**Storage / Protocol Badges (15 files referenced by `Z` icon map, optional if displaying mounted/remote volumes in picker)**:
- `hdd-icon-tZSMn2yb-tZSMn2yb.png` (5,096 B), `hdd-system-icon-DW40dLWs-DW40dLWs.png` (5,574 B)
- `ssd-icon-By_Bxouz-By_Bxouz.png` (4,379 B), `ssd-system-icon-CMVwu0rx-CMVwu0rx.png` (4,898 B)
- `external-disk-icon-B2kgL2K--B2kgL2K-.png` (5,582 B), `cache-dev-icon-CR92VUx0-CR92VUx0.png` (4,217 B), `unknown-disk-icon-nfBdp6yR-nfBdp6yR.png` (4,729 B)
- `smb-icon-BeTZyl8n-BeTZyl8n.png` (4,311 B), `webdav-icon-D41720s8-D41720s8.png` (4,138 B), `nfs-icon-Xm473pnY-Xm473pnY.png` (4,212 B), `sftp-icon-BJHlKOks-BJHlKOks.png` (4,123 B)
- `ali-pan-icon-D3qwhK8x-D3qwhK8x.png` (11,099 B), `baidu-pan-icon-CGbNnkx3-CGbNnkx3.png` (9,817 B), `google-drive-pan-icon-DRRwLnEJ-DRRwLnEJ.png` (5,022 B), `one-drive-pan-icon-B_TnUP9w-B_TnUP9w.png` (4,617 B)

### 4.3 Empty / Error State Illustrations Used by Active Flows (`450×450` PNG pairs, `< 35 KB` each)

Copy at minimum the pairs used by `c$6` (`MDNSModal`, picker errors, general empty states):
- `LoadFailedLight-F_oHW3fw-F_oHW3fw.png` (17,288 B) / `LoadFailedDark-CQkqR8cb-CQkqR8cb.png` (18,393 B) — used by `MDNSModal`
- `NoDataLight-C9k4wVeC-C9k4wVeC.png` (6,248 B) / `NoDataDark-D5rLXdCn-D5rLXdCn.png` (21,079 B)
- `DisconnectLight-CBcwpgjM-CBcwpgjM.png` (18,949 B) / `DisconnectDark-a4mghu51-a4mghu51.png` (19,041 B)
- `NoPermissionLight-BDWxmgDv-BDWxmgDv.png` (25,555 B) / `NoPermissionDark-H24YBNsa-H24YBNsa.png` (25,426 B)
- `NoLogLight-BEwc-Nuk-BEwc-Nuk.png` (19,667 B) / `NoLogDark-DkYuScTb-DkYuScTb.png` (8,338 B) *(or use inline `SvgEmptyLogs` / `SvgEmptyLogsDark` like `LogTable`)*

### 4.4 Inline / Optional Root Assets (Inline JS Components & Onboarding Lottie)
- **Inline React SVGs / Base64 URIs in [index-j0OzAfN8.js](file:///c:/Users/Sunny/Projects/RE/re_work/extracted_ui/assets/index-j0OzAfN8.js)** (no separate `.svg`/`.png` in `assets/`): `SvgApp` (app icon), `icons.{minimizeWin, maximizeWin, maximizeRestoreWin, closeWin}`, `SvgWinOnDemandSyncIcon128`, `SvgEmptyLogs`, `SvgEmptyLogsDark`, `NotTasks`, `ic` (NAS device icon in `RenderNasInfo`), `folder_img` (`96×96` PNG used in `File$1` tree), and `bisynchronous_img` / `downloadonly_img` / `uploadonly_img`.
- **Optional Onboarding Lottie (`re_work/extracted_ui/` root)**: `guide-light-{0,1,2}.json`, `guide-dark-{0,1,2}.json`, `guide-light-{0,2}.png`, `guide-dark-{0,2}.png` (307–601 KB JSON + 93–120 KB PNG; only needed if reproducing the 3-step `/task` empty-state onboarding carousel).
