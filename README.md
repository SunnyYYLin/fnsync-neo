# fnsync-neo

轻量、原生、低功耗的 **Windows ARM64 / x64** 飞牛同步（FnSync）客户端与协议/CFAPI 逆向工程规格库，基于官方桌面端 `0.2.6`（SDK `0.20.11`）及 NAS 服务端 `fn-sync-server 0.20.16` 实现并持续对齐。

## 核心能力

- **双架构原生支持（Win ARM64 / x64）**：纯 Rust + Win32/COM/CFAPI 实现，无特定 CPU 指令集限制，支持 `aarch64-pc-windows-msvc` 与 `x86_64-pc-windows-msvc` 双目标构建与打包。
- **Direct-IP + AEAD/ECDH 同步协议**：完整实现 `fnOS` 登录认证、`/sync/event/register` Protobuf WebSocket 实时事件推送、`/sync/*` HTTP 传输与 `POST /sync/event/pull` 增量拉取路由（`x-magic` 校验、Token 自动刷新、网络断线自动重连）。
- **Windows Cloud Files (CFAPI) 按需同步**：基于 `cldapi.dll` + 稀疏/水合代理实现占位符创建、按需水合/脱水、`PinState` / `InSyncState` 自愈与 `CfSetInSyncState` 回退，以及本地修改/远端更新与未水合占位符冲突保护。
- **三路对账与同步策略**：支持双向同步、仅上传、仅下载、单向镜像同步（`open_mirror`）、冲突策略配置（`sync_prefer`: `remote` / `local`）、文件占用等待提示（`LockedWaiting`）与磁盘根目录防护。
- **原生桌面端与外壳扩展**：内置 `fnsync-app` 后台守护与本地控制 HTTP/SSE 服务、Tauri v2 `fnsync-gui` 主界面与 `400×516` 托盘浮窗、`fnsync-ctl` CLI、COM Shell 状态图标叠加扩展（`trim_ext.dll`）和右键菜单扩展（`trim_menu_ext.dll`）。

## 仓库结构

```text
fnsync-neo/
├── crates/
│   ├── fnsync-proto/     # 线协议、Protobuf 定义、Auth 加密、HTTP/WS 契约与共享数据模型
│   ├── fnsync-core/      # SQLite 状态存储、3-way 调度、文件过滤、rsync/分片传输与同步引擎
│   ├── fnsync-cfapi/     # Windows Cloud Files API (CFAPI) 占位符、水合与 Shell 通知封装
│   ├── fnsync-app/       # 守护进程、CFAPI 桥接、系统托盘动画与本地 Axum 控制接口
│   ├── fnsync-gui/       # Tauri v2 桌面端（主界面 + 托盘状态浮窗）及前端资源
│   ├── provider/         # CFAPI 身份/回调辅助可执行程序
│   ├── trim-ext/         # Explorer 文件状态图标叠加扩展 DLL
│   └── trim-menu-ext/    # Explorer 右键菜单扩展 DLL（命名管道通信）
├── packaging/            # Windows ARM64 / x64 发布打包、Sparse MSIX 身份包与安装/卸载脚本
├── docs/                 # 官方客户端逆向分析规格文档（00 ~ 05）
└── scripts/re/           # Ghidra 12.2 无头反编译与函数导出脚本
```

## 构建、测试与打包

> 需在 Windows 环境安装 Rust（`aarch64-pc-windows-msvc` / `x86_64-pc-windows-msvc`）与 MSVC/Windows SDK 工具链。

```powershell
# 运行本机目标单元测试（ARM64 / x64）
cargo test --target aarch64-pc-windows-msvc
cargo test --target x86_64-pc-windows-msvc

# Clippy 严格检查
cargo clippy --workspace --all-targets --target aarch64-pc-windows-msvc -- -D warnings
cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings

# 构建并打包发布归档到 dist/（支持 arm64 / x64 / all）
.\packaging\build-release.ps1 -Arch arm64
.\packaging\build-release.ps1 -Arch x64
.\packaging\build-release.ps1 -Arch all
```

## 逆向规格文档

- [00-toolchain.md](docs/00-toolchain.md)：Headless Ghidra 12.2 + JDK 25 ARM64 工具链与大型 PE 优化参数
- [01-frontend-and-db.md](docs/01-frontend-and-db.md)：前端状态、配置项与本地 SQLite 表结构说明
- [02-shell-and-provider.md](docs/02-shell-and-provider.md)：Explorer Shell 扩展、`provider.exe` 与 MSIX 身份绑定机制
- [03-auth-and-sync-protocol.md](docs/03-auth-and-sync-protocol.md)：登录认证、ECDH/AEAD framing、HTTP `/sync/*` 与错误码映射
- [04-cfapi-sync-engine.md](docs/04-cfapi-sync-engine.md)：CFAPI 占位符状态机、水合调度与同步引擎架构
- [05-gui-spec.md](docs/05-gui-spec.md)：主窗口与托盘浮窗交互及视觉规范
