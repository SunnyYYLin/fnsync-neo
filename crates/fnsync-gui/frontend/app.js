(function () {
  "use strict";

  const FALLBACK_DAEMON_URL = "http://127.0.0.1:18765";

  const ERROR_CODE_TEXT = {
    1: "操作不被允许",
    2: "原文件或路径不存在",
    3: "原文件或路径不存在",
    5: "存储空间异常",
    17: "文件已存在",
    28: "磁盘空间不足",
    66: "目录已经存在",
    112: "磁盘空间不足",
    122: "磁盘空间不足",
    123: "文件名或路径语法不正确",
    1001: "操作失败",
    1002: "操作失败",
    1003: "删除远程文件失败",
    1004: "连接失败",
    1005: "NAS连接异常",
    1006: "创建目录失败",
    1008: "原文件不存在",
    1009: "权限不足",
    1010: "存储空间已满",
    1011: "文件系统只读",
    1012: "无机器ID",
    1013: "任务已存在",
    1014: "移除任务失败",
    1016: "NAS连接异常",
    1017: "版本不正确",
    1018: "文件名过长或不规范",
    1021: "用户登录信息失效",
    1024: "文件冲突",
    9999: "未知错误",
    1000031: "客户端重复创建",
    1000039: "NAS存储空间已满",
    1000041: "NAS连接异常-502",
    1000042: "文件目录不存在",
    1000045: "NAS存储卷不支持ACL",
    1000046: "NAS目录无权限，请联系管理员"
  };

  const ACTION_CODE_TEXT = {
    1: "上传",
    2: "下载",
    3: "删除",
    4: "重命名",
    5: "同步异常",
    6: "云端占位",
    7: "移动"
  };

  const BAR_ACTION_LABEL = {
    1: "已上传",
    2: "已下载",
    3: "删除",
    4: "重命名",
    5: "同步异常",
    6: "云端占位",
    7: "移动"
  };

  const FILETYPE_EXTENSIONS = [
    ["image.png", [
      "png", "jpg", "jpeg", "jpe", "gif", "ico", "bmp", "webp", "jfif", "svg",
      "tif", "tiff", "heic", "heif", "dng", "cr2", "crw", "dcr", "erf", "k25",
      "kdc", "mef", "mos", "mrw", "nef", "orf", "pef", "ptx", "raf", "raw",
      "rw2", "sr2", "srf", "x3f", "ufo", "3fr", "arw", "cr3", "livp", "nrw", "srw"
    ]],
    ["video.png", [
      "mp4", "mov", "mkv", "avi", "wmv", "flv", "rm", "rmvb", "3gp", "mpg",
      "mpeg", "webm", "ogv", "ts", "mts", "m2ts", "m2t", "vob", "ifo", "vdr",
      "trp", "tp", "dat", "psb", "dvr-ms", "smi", "divx", "xvid", "m4v", "f4v",
      "asf", "qt", "3g2"
    ]],
    ["audio.png", [
      "mp3", "m4a", "ogg", "wma", "ram", "wav", "aac", "opus", "amr", "flac",
      "ape", "dff", "dsf", "aiff", "aif", "m3u", "pls", "wpl", "m4b", "m4p",
      "ac3", "pcm", "mp1", "mp2", "mpa"
    ]],
    ["pdf.png", ["pdf"]],
    ["word.png", ["doc", "docx", "pages", "odoc"]],
    ["xlsx.png", ["xls", "xlsx", "xlt", "xlsm", "csv", "numbers", "osheet"]],
    ["ppt.png", ["ppt", "pptx", "pps", "ppsx", "key", "oslides"]],
    ["xmind.png", ["xmind", "mindnode"]],
    ["txt.png", [
      "txt", "text", "lst", "log", "nfo", "rtf", "json", "xml", "sml", "yaml",
      "yml", "toml", "md", "markdown", "mdown", "mkdn", "js", "py", "php", "sh",
      "erl", "ini", "conf", "patch", "diff", "srt", "ssa", "ass", "vtt", "strm",
      "lrc", "cue"
    ]],
    ["zip.png", ["zip", "rar", "7z", "gz", "gzip", "bz2", "xz", "tar", "tgz", "tbz", "txz", "wim", "z", "apm"]],
    ["iso.png", ["iso", "img", "bin", "mds", "nrg", "daa", "dmg", "vhd", "vdi", "qcow2"]],
    ["html.png", ["html", "htm"]],
    ["exe.png", ["exe", "msi"]],
    ["fpk.png", ["fpk"]],
    ["apk.png", ["apk"]],
    ["bt.png", ["torrent", "bt"]]
  ];

  const FILETYPE_EXT_MAP = (() => {
    const map = new Map();
    for (const [icon, exts] of FILETYPE_EXTENSIONS) {
      for (const ext of exts) {
        map.set(ext, `./assets/filetypes/${icon}`);
      }
    }
    return map;
  })();

  const MODE_LABEL = {
    bisynchronous: "双向同步",
    uploadonly: "仅上传",
    downloadonly: "仅下载"
  };

  const MODE_TIPS = {
    bisynchronous: "双向同步：电脑与 NAS 保持完全一致，任一端的新增、修改或删除都会同步到另一端。",
    uploadonly: "仅上传：仅将电脑文件夹的更改同步到 NAS；NAS 端的新增或修改不会下载到电脑。",
    downloadonly: "仅下载：仅将 NAS 文件夹的更改同步到电脑；电脑端的更改不会上传到 NAS。"
  };

  const MAX_FILTER_SIZE_BYTES = 100 * 1024 * 1024 * 1024;

  const DEFAULT_FILTER_RULE = () => ({
    ignore_dotfiles: true,
    enable_ignore_ext: true,
    ignore_extensions: ["lnk", "pst", "swp"],
    enable_size_lower: false,
    size_lower_bound: 10240,
    enable_size_upper: false,
    size_upper_bound: 10737418240
  });

  const state = {
    daemonUrl: FALLBACK_DAEMON_URL,
    daemonOnline: true,
    mode: "main",
    route: "task",
    themePref: localStorage.getItem("fnsync_theme") || "dark",
    tasks: [],
    accounts: [],
    status: null,
    extendedLogs: [],
    barLogs: [],
    lockedFiles: [],
    barActionBusy: false,
    barLogReloadTimer: null,
    barLogsInFlight: false,
    barLogsPending: false,
    barDataReloadTimer: null,
    barDataInFlight: false,
    barDataPending: false,
    barRenderTimer: null,
    lastBarRenderAt: 0,
    barTickTimer: null,
    settings: null,
    systemInfo: null,
    logs: { total: 0, list: [], page: 1, pageSize: 50, taskId: "", status: "", actionCode: "", keyword: "" },
    logsReqSeq: 0,
    logsReloadTimer: null,
    logsInFlightCount: 0,
    logsPending: false,
    openMenuTaskId: null,
    eventSource: null,
    fallbackTimer: null,
    fallbackInFlight: false,
    sseReconnectTimer: null,
    refreshTimer: null,
    wizard: null,
    editModal: null,
    loginModal: null,
    oauthUnsub: null
  };

  // ---------------------------------------------------------------------------
  // Tauri IPC bridge
  // ---------------------------------------------------------------------------

  function hasTauri() {
    return Boolean(window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke);
  }

  async function tauriInvoke(cmd, args) {
    if (!hasTauri()) {
      throw new Error("Tauri IPC 不可用");
    }
    return window.__TAURI__.core.invoke(cmd, args || {});
  }

  async function tauriListen(eventName, handler) {
    if (window.__TAURI__ && window.__TAURI__.event && window.__TAURI__.event.listen) {
      return window.__TAURI__.event.listen(eventName, handler);
    }
    return () => {};
  }

  // ---------------------------------------------------------------------------
  // Formatting & Helpers
  // ---------------------------------------------------------------------------

  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function fmtSpeed(bps) {
    return `${fmtBytes(bps)}/s`;
  }

  function fmtTime(ms) {
    if (!ms) return "-";
    const d = new Date(Number(ms));
    if (Number.isNaN(d.getTime())) return "-";
    const pad = (x) => String(x).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function formatRelativeTime(ms) {
    const ts = Number(ms);
    if (!ts || Number.isNaN(ts)) return "";
    const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
    if (diffSec < 60) return "刚刚";
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
    return `${Math.floor(diffSec / 86400)} 天前`;
  }

  function avatarInitial(username) {
    const first = Array.from(String(username || "N"))[0];
    return (first || "N").toUpperCase();
  }

  function fileIconForName(name, isDir) {
    if (isDir === 1 || isDir === true) {
      return "./assets/filetypes/folder.png";
    }
    const raw = String(name || "").trim();
    const dotIdx = raw.lastIndexOf(".");
    if (dotIdx > 0 && dotIdx < raw.length - 1) {
      const ext = raw.slice(dotIdx + 1).toLowerCase();
      const icon = FILETYPE_EXT_MAP.get(ext);
      if (icon) return icon;
    }
    return "./assets/filetypes/other.png";
  }

  function middleEllipsis(name, maxUnits = 26) {
    const str = String(name || "");
    const charWidth = (ch) => (ch.charCodeAt(0) > 255 ? 1.8 : 1);
    let total = 0;
    for (const ch of str) total += charWidth(ch);
    if (total <= maxUnits) return str;

    const chars = Array.from(str);
    const tailUnitsTarget = Math.max(6, Math.floor(maxUnits * 0.38));
    let tailUnits = 0;
    let tailStart = chars.length;
    while (tailStart > 0 && tailUnits < tailUnitsTarget) {
      tailStart -= 1;
      tailUnits += charWidth(chars[tailStart]);
    }

    const headUnitsTarget = Math.max(6, maxUnits - tailUnits - 2);
    let headUnits = 0;
    let headEnd = 0;
    while (headEnd < tailStart && headUnits < headUnitsTarget) {
      headUnits += charWidth(chars[headEnd]);
      headEnd += 1;
    }

    if (headEnd >= tailStart) return str;
    return `${chars.slice(0, headEnd).join("")}...${chars.slice(tailStart).join("")}`;
  }

  function isPrivateIp(address) {
    const host = String(address || "").split(":")[0].replace(/^\[|\]$/g, "");
    if (host.startsWith("10.") || host.startsWith("192.168.") || host === "127.0.0.1") return true;
    const m = /^172\.(\d+)\./.exec(host);
    if (m) {
      const oct = Number(m[1]);
      return oct >= 16 && oct <= 31;
    }
    return false;
  }

  function getAddrTypeLabel(connType, address) {
    if (connType === "host") return "域名";
    if (connType === "fnid") return "FN ID";
    return isPrivateIp(address) ? "局域网" : "IP";
  }

  function isTaskErrorStatus(st) {
    return [5, 7, 9, 10, 11, 12, 14, 15, 16, 17].includes(Number(st));
  }

  function getTaskStatusMeta(task) {
    const st = Number(task.runtime_status ?? task.status);
    switch (st) {
      case 1:
        return { kind: "syncing", label: "正在连接", isError: false };
      case 2:
        return { kind: "syncing", label: "正在同步", isError: false };
      case 3:
        return { kind: "paused", label: "已暂停", isError: false };
      case 4:
      case 8:
        return { kind: "ok", label: "已完成", isError: false };
      case 6:
        return { kind: "partial", label: "部分完成", isError: false };
      case 5:
      case 7:
        return { kind: "error", label: "同步失败", isError: true };
      case 9:
        return { kind: "error", label: "账号异常，请更新连接", isError: true };
      case 10:
        return { kind: "error", label: "本地目录异常", isError: true };
      case 11:
        return { kind: "error", label: "NAS目录异常", isError: true };
      case 12:
        return { kind: "error", label: "客户端版本不匹配", isError: true };
      case 14:
        return { kind: "error", label: "NAS存储卷不支持ACL", isError: true };
      case 15:
        return { kind: "error", label: "NAS目录无权限", isError: true };
      case 16:
        return { kind: "error", label: "NAS路径不存在", isError: true };
      case 17:
        return { kind: "error", label: "访问码异常", isError: true };
      default:
        return { kind: "ok", label: "空闲", isError: false };
    }
  }

  function isDarkTheme() {
    return document.body.getAttribute("theme-mode") === "dark";
  }

  function applyTheme(pref) {
    state.themePref = pref || "dark";
    localStorage.setItem("fnsync_theme", state.themePref);
    let dark = true;
    if (state.themePref === "light") {
      dark = false;
    } else if (state.themePref === "system") {
      dark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
    }
    if (dark) {
      document.body.setAttribute("theme-mode", "dark");
    } else {
      document.body.removeAttribute("theme-mode");
    }
    if (state.mode === "bar") {
      renderBarView();
      return;
    }
    if (state.route === "task") renderTasksView();
    if (state.route === "log") renderLogsView();
    if (state.wizard) renderWizardModal();
    if (state.editModal) renderEditTaskModal();
  }

  function showToast(msg, kind = "info") {
    const stack = document.getElementById("toastStack");
    const el = document.createElement("div");
    el.className = `toast ${kind === "err" ? "err" : kind === "ok" ? "ok" : ""}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 3400);
  }

  // ---------------------------------------------------------------------------
  // HTTP API Client
  // ---------------------------------------------------------------------------

  async function api(path, opts = {}) {
    const url = `${state.daemonUrl}${path}`;
    const init = {
      method: opts.method || "GET",
      headers: { ...(opts.headers || {}) }
    };
    if (opts.body !== undefined) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(opts.body);
    }

    let resp;
    try {
      resp = await fetch(url, init);
    } catch (err) {
      setDaemonOnline(false);
      throw new Error(`无法连接守护进程 (${state.daemonUrl})`);
    }
    setDaemonOnline(true);

    const text = await resp.text();
    let data = null;
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (_) {
        data = text;
      }
    }
    if (!resp.ok) {
      const msg = (data && (data.message || data.error)) || `请求失败 (${resp.status})`;
      const err = new Error(msg);
      err.status = resp.status;
      err.code = data && data.error;
      throw err;
    }
    return data;
  }

  function setDaemonOnline(online) {
    if (state.daemonOnline === online) return;
    state.daemonOnline = online;
    const banner = document.getElementById("offlineBanner");
    const urlEl = document.getElementById("offlineDaemonUrl");
    if (urlEl) urlEl.textContent = state.daemonUrl;
    if (banner) banner.classList.toggle("hidden", online);
    if (state.mode === "bar") renderBarView();
  }

  // ---------------------------------------------------------------------------
  // Realtime SSE + Fallback Polling
  // ---------------------------------------------------------------------------

  function connectSse() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    clearTimeout(state.sseReconnectTimer);

    try {
      const es = new EventSource(`${state.daemonUrl}/api/events`);
      state.eventSource = es;

      es.addEventListener("open", () => {
        setDaemonOnline(true);
      });

      es.addEventListener("status", (ev) => {
        const snap = safeParseJson(ev.data);
        if (!snap) return;
        state.status = snap;
        state.extendedLogs = Array.isArray(snap.extended_logs) ? snap.extended_logs : [];
        syncTransferFallbackPolling();
        if (state.mode === "bar") {
          renderBarView();
        } else {
          updateHeaderSpeed();
          if (state.route === "log") renderLogsActiveTransfers();
        }
      });

      es.addEventListener("global_status", (ev) => {
        const payload = safeParseJson(ev.data);
        if (!payload) return;
        const prev = state.status || {};
        state.status = {
          ...prev,
          ...payload,
          traffic: payload.traffic
            ? { ...(prev.traffic || { tx: 0, rx: 0 }), ...payload.traffic }
            : (prev.traffic || { tx: 0, rx: 0 })
        };
        if (Array.isArray(payload.extended_logs)) {
          state.extendedLogs = payload.extended_logs;
        }
        syncTransferFallbackPolling();
        if (state.mode === "bar") {
          renderBarView();
        } else {
          updateHeaderSpeed();
          if (state.route === "log") renderLogsActiveTransfers();
          scheduleTasksRefresh();
        }
      });

      es.addEventListener("task_status", () => {
        if (state.mode === "bar") {
          scheduleBarDataReload(400);
        } else {
          scheduleTasksRefresh();
        }
      });

      es.addEventListener("progress", (ev) => {
        const payload = safeParseJson(ev.data);
        if (!payload) return;
        if (Array.isArray(payload.extended_logs)) {
          state.extendedLogs = payload.extended_logs;
        } else if (payload.extended_logs === null) {
          state.extendedLogs = [];
        }
        const prev = state.status || {};
        const nextStatus = { ...prev };
        if (payload.traffic && typeof payload.traffic === "object") {
          nextStatus.traffic = { ...(prev.traffic || { tx: 0, rx: 0 }), ...payload.traffic };
        }
        if (payload.total_status !== undefined && payload.total_status !== null) {
          nextStatus.total_status = payload.total_status;
        }
        state.status = nextStatus;
        syncTransferFallbackPolling();
        if (state.mode === "bar") {
          scheduleBarRender(250);
        } else {
          updateHeaderSpeed();
          if (state.route === "log") renderLogsActiveTransfers();
          if (state.route === "task") scheduleTasksRefresh(400);
        }
      });

      es.addEventListener("log_added", () => {
        if (state.mode === "bar") {
          scheduleBarLogsReload();
        } else if (state.route === "log") {
          scheduleLogsReload(350);
        }
      });

      es.addEventListener("auth_expired", (ev) => {
        const payload = safeParseJson(ev.data);
        showToast(payload?.reason || "NAS 登录凭证已过期，请更新连接", "err");
        scheduleTasksRefresh();
      });

      es.onerror = () => {
        es.close();
        state.eventSource = null;
        clearTimeout(state.sseReconnectTimer);
        state.sseReconnectTimer = setTimeout(connectSse, 3000);
      };
    } catch (_) {
      clearTimeout(state.sseReconnectTimer);
      state.sseReconnectTimer = setTimeout(connectSse, 3000);
    }
  }

  function safeParseJson(str) {
    try {
      return JSON.parse(str);
    } catch (_) {
      return null;
    }
  }

  function scheduleTasksRefresh(delay = 180) {
    clearTimeout(state.refreshTimer);
    state.refreshTimer = setTimeout(async () => {
      await loadTasksAndAccounts();
    }, delay);
  }

  function syncTransferFallbackPolling() {
    const isSyncing =
      (state.status && Number(state.status.total_status) === 1) ||
      state.extendedLogs.length > 0 ||
      state.tasks.some((t) => [1, 2].includes(Number(t.runtime_status ?? t.status)));

    if (isSyncing && !state.fallbackTimer) {
      state.fallbackTimer = setInterval(async () => {
        if (state.fallbackInFlight) return;
        state.fallbackInFlight = true;
        try {
          const [snap, tasks] = await Promise.all([api("/api/status"), api("/api/tasks")]);
          state.status = snap;
          state.extendedLogs = Array.isArray(snap.extended_logs) ? snap.extended_logs : [];
          state.tasks = Array.isArray(tasks) ? tasks : [];
          if (state.mode === "bar") {
            renderBarView();
          } else {
            updateHeaderSpeed();
            if (state.route === "task") renderTasksView();
            if (state.route === "log") renderLogsActiveTransfers();
          }
          syncTransferFallbackPolling();
        } catch (_) {
        } finally {
          state.fallbackInFlight = false;
        }
      }, 2000);
    } else if (!isSyncing && state.fallbackTimer) {
      clearInterval(state.fallbackTimer);
      state.fallbackTimer = null;
    }
  }

  function updateHeaderSpeed() {
    const pill = document.getElementById("speedPill");
    const traffic = state.status && state.status.traffic;
    const isSyncing =
      (state.status && Number(state.status.total_status) === 1) ||
      (traffic && (traffic.tx > 0 || traffic.rx > 0));
    if (isSyncing && traffic) {
      pill.classList.remove("hidden");
      document.getElementById("speedUpText").textContent = fmtSpeed(traffic.tx || 0);
      document.getElementById("speedDownText").textContent = fmtSpeed(traffic.rx || 0);
    } else {
      pill.classList.add("hidden");
    }
  }

  // ---------------------------------------------------------------------------
  // Data Loaders
  // ---------------------------------------------------------------------------

  async function loadTasksAndAccounts() {
    try {
      const [accounts, tasks, status] = await Promise.all([
        api("/api/accounts"),
        api("/api/tasks"),
        api("/api/status")
      ]);
      state.accounts = Array.isArray(accounts) ? accounts : [];
      state.tasks = Array.isArray(tasks) ? tasks : [];
      state.status = status;
      state.extendedLogs = Array.isArray(status?.extended_logs) ? status.extended_logs : [];
      if (Number(status?.summary?.locked_waiting_count || 0) > 0 || Number(status?.total_status) === 10) {
        try {
          const locked = await api("/api/locked-files");
          state.lockedFiles = Array.isArray(locked) ? locked : [];
        } catch (_) {
          state.lockedFiles = [];
        }
      } else {
        state.lockedFiles = [];
      }
      updateHeaderSpeed();
      syncTransferFallbackPolling();
      populateLogTaskFilter();
      if (state.route === "task") renderTasksView();
      if (state.route === "setting") renderSettingsView();
    } catch (err) {
      if (state.route === "task") renderTasksView();
    }
  }

  function scheduleLogsReload(delay = 350) {
    clearTimeout(state.logsReloadTimer);
    state.logsReloadTimer = setTimeout(() => {
      if (state.logsInFlightCount > 0) {
        state.logsPending = true;
        return;
      }
      loadLogs();
    }, delay);
  }

  async function loadLogs() {
    const reqSeq = (state.logsReqSeq || 0) + 1;
    state.logsReqSeq = reqSeq;
    state.logsInFlightCount += 1;

    const q = new URLSearchParams();
    q.set("page", String(state.logs.page));
    q.set("page_size", String(state.logs.pageSize));
    if (state.logs.keyword.trim()) q.set("keyword", state.logs.keyword.trim());
    if (state.logs.taskId) q.set("task_id", state.logs.taskId);
    if (state.logs.status !== "") q.set("status", state.logs.status);
    if (state.logs.actionCode !== "") q.set("action_code", state.logs.actionCode);

    try {
      const resp = await api(`/api/logs?${q.toString()}`);
      if (reqSeq !== state.logsReqSeq) return;
      state.logs.total = Number(resp?.total || 0);
      state.logs.list = Array.isArray(resp?.list) ? resp.list : [];
    } catch (err) {
      if (reqSeq !== state.logsReqSeq) return;
      showToast(err.message, "err");
    } finally {
      state.logsInFlightCount = Math.max(0, state.logsInFlightCount - 1);
      if (state.logsInFlightCount === 0 && state.logsPending) {
        state.logsPending = false;
        scheduleLogsReload(100);
      }
    }
    if (reqSeq === state.logsReqSeq && state.route === "log") renderLogsView();
  }

  async function loadSettingsAndSystemInfo() {
    try {
      const [settings, sysInfo, accounts] = await Promise.all([
        api("/api/settings"),
        api("/api/system/info"),
        api("/api/accounts")
      ]);
      state.settings = settings;
      state.systemInfo = sysInfo;
      state.accounts = Array.isArray(accounts) ? accounts : [];
      const serverTheme = settings?.settings?.theme;
      if (serverTheme && ["system", "dark", "light"].includes(serverTheme)) {
        applyTheme(serverTheme);
      }
    } catch (err) {
      showToast(err.message, "err");
    }
    if (state.route === "setting") renderSettingsView();
  }

  // ---------------------------------------------------------------------------
  // Routing
  // ---------------------------------------------------------------------------

  function switchRoute(route, opts = {}) {
    state.route = route;
    state.openMenuTaskId = null;

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.route === route);
    });

    document.getElementById("view-task").classList.toggle("hidden", route !== "task");
    document.getElementById("view-log").classList.toggle("hidden", route !== "log");
    document.getElementById("view-setting").classList.toggle("hidden", route !== "setting");

    const titleEl = document.getElementById("headerTitle");
    const logToolbar = document.getElementById("logToolbar");
    const headerLeft = document.getElementById("headerLeft");

    if (route === "log") {
      titleEl.classList.add("hidden");
      logToolbar.classList.remove("hidden");
      headerLeft.removeAttribute("data-tauri-drag-region");
      if (opts.taskId !== undefined) {
        state.logs.taskId = String(opts.taskId);
        state.logs.page = 1;
        document.getElementById("logTaskFilter").value = state.logs.taskId;
      }
      loadLogs();
    } else {
      logToolbar.classList.add("hidden");
      titleEl.classList.remove("hidden");
      titleEl.textContent = route === "task" ? "同步任务" : "设置";
      headerLeft.setAttribute("data-tauri-drag-region", "");
      if (route === "task") {
        loadTasksAndAccounts();
      } else {
        loadSettingsAndSystemInfo();
      }
    }
  }

  // ---------------------------------------------------------------------------
  // View 1: Sync Tasks
  // ---------------------------------------------------------------------------

  function renderTasksView() {
    const root = document.getElementById("view-task");
    if (!state.tasks.length) {
      const img = isDarkTheme() ? "./assets/NoDataDark.png" : "./assets/NoDataLight.png";
      root.innerHTML = `
        <div class="empty-state">
          <img src="${img}" alt="暂无同步任务" />
          <div class="empty-title">暂无同步任务</div>
          <div class="empty-desc">连接你的飞牛 NAS 设备，即可将本地文件夹与 NAS 目录进行双向或单向实时同步，支持按需同步 (Cloud Files)。</div>
          <div style="display:flex;gap:10px;margin-top:6px;">
            <button class="btn primary" id="btnEmptyCreateTask" type="button">+ 创建同步任务</button>
            <button class="btn" id="btnEmptyLearnMore" type="button">了解更多</button>
          </div>
        </div>
      `;
      document.getElementById("btnEmptyCreateTask").onclick = openCreateWizard;
      document.getElementById("btnEmptyLearnMore").onclick = () => {
        tauriInvoke("open_external_url", { url: "https://help.fnnas.com/articles/fnosV1/sync/create.md" }).catch((e) =>
          showToast(e.message || String(e), "err")
        );
      };
      return;
    }

    const accById = new Map(state.accounts.map((a) => [a.id, a]));
    const groups = new Map();
    for (const t of state.tasks) {
      if (!groups.has(t.nas_acc_id)) groups.set(t.nas_acc_id, []);
      groups.get(t.nas_acc_id).push(t);
    }

    let html = "";
    if (state.lockedFiles.length > 0) {
      const sample = state.lockedFiles.slice(0, 3).map((f) => escapeHtml(f.relative || "")).filter(Boolean).join("、");
      const more = state.lockedFiles.length > 3 ? ` 等 ${state.lockedFiles.length} 个文件` : "";
      html += `
        <div class="locked-banner">
          <div>
            <strong>有文件被本地程序占用，等待释放后自动继续同步：</strong>
            <span>${sample}${more}</span>
          </div>
        </div>
      `;
    }
    for (const [accId, list] of groups.entries()) {
      const acc = accById.get(accId);
      const nasName = acc?.nas_name || list[0]?.nas_name || `NAS #${accId}`;
      const connType = acc?.conn_type || list[0]?.conn_type || "ip";
      const address = acc?.address || list[0]?.address || "";
      const addrLabel = getAddrTypeLabel(connType, address);

      html += `
        <div class="nas-group">
          <div class="nas-group-header">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" style="color:var(--primary);flex-shrink:0;">
              <rect x="3" y="4" width="18" height="16" rx="2"/><line x1="7" y1="8" x2="7.01" y2="8"/><line x1="7" y1="12" x2="7.01" y2="12"/><line x1="11" y1="16" x2="17" y2="16"/>
            </svg>
            <span class="nas-name">${escapeHtml(nasName)}</span>
            <span class="nas-meta">${escapeHtml(addrLabel)}</span>
            <span class="nas-sep"></span>
            <span class="nas-meta">${escapeHtml(address)}</span>
            <button class="icon-btn sm" data-edit-conn="${accId}" type="button" title="更新连接方式">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/>
              </svg>
            </button>
          </div>
          ${list.map((t) => renderTaskCard(t)).join("")}
        </div>
      `;
    }

    root.innerHTML = html;

    root.querySelectorAll("[data-edit-conn]").forEach((btn) => {
      btn.onclick = () => openEditConnectionModal(Number(btn.dataset.editConn));
    });
    root.querySelectorAll("[data-toggle-task]").forEach((btn) => {
      btn.onclick = () => handleTaskPrimaryAction(Number(btn.dataset.toggleTask));
    });
    root.querySelectorAll("[data-menu-btn]").forEach((btn) => {
      btn.onclick = (ev) => {
        ev.stopPropagation();
        const tid = Number(btn.dataset.menuBtn);
        state.openMenuTaskId = state.openMenuTaskId === tid ? null : tid;
        renderTasksView();
      };
    });
    root.querySelectorAll("[data-reveal-path]").forEach((el) => {
      el.onclick = () => revealPath(el.dataset.revealPath);
    });
    root.querySelectorAll("[data-view-log]").forEach((el) => {
      el.onclick = () => switchRoute("log", { taskId: el.dataset.viewLog });
    });
    root.querySelectorAll("[data-menu-action]").forEach((btn) => {
      btn.onclick = (ev) => {
        ev.stopPropagation();
        const tid = Number(btn.dataset.taskId);
        const act = btn.dataset.menuAction;
        state.openMenuTaskId = null;
        handleTaskMenuAction(tid, act);
      };
    });
  }

  function renderStatusBadgeSvg(kind) {
    if (kind === "syncing") {
      return `<svg class="spin" viewBox="0 0 24 24" fill="none" stroke="#2173DF" stroke-width="2.4"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>`;
    }
    if (kind === "paused") {
      return `<svg viewBox="0 0 24 24" fill="#DD6B20"><circle cx="12" cy="12" r="10"/><rect x="9" y="8" width="2.2" height="8" fill="white"/><rect x="12.8" y="8" width="2.2" height="8" fill="white"/></svg>`;
    }
    if (kind === "partial") {
      return `<svg viewBox="0 0 24 24" fill="#DD6B20"><circle cx="12" cy="12" r="10"/><path d="M8 12.5l2.5 2.5L16 9.5" stroke="white" stroke-width="2.2" fill="none" stroke-linecap="round"/></svg>`;
    }
    if (kind === "error") {
      return `<svg viewBox="0 0 24 24" fill="#FF0420"><circle cx="12" cy="12" r="10"/><line x1="12" y1="7" x2="12" y2="13" stroke="white" stroke-width="2.4" stroke-linecap="round"/><circle cx="12" cy="16.5" r="1.3" fill="white"/></svg>`;
    }
    return `<svg viewBox="0 0 24 24" fill="#5BA85A"><circle cx="12" cy="12" r="10"/><path d="M8 12.5l2.5 2.5L16 9.5" stroke="white" stroke-width="2.2" fill="none" stroke-linecap="round"/></svg>`;
  }

  function renderTaskCard(task) {
    const st = Number(task.runtime_status ?? task.status);
    const meta = getTaskStatusMeta(task);
    const title = task.name || `同步任务 ${task.id}`;
    const totalBytes = Number(task.processing_file_size || 0);
    const doneBytes = Number(task.completed_file_size || 0);
    const pct = totalBytes > 0 ? Math.min(Math.round((doneBytes / totalBytes) * 100), 100) : 0;

    let statusExtra = "";
    if (st === 2) {
      statusExtra = `
        ${totalBytes > 0 ? `<span class="task-pct">${pct}%</span>` : ""}
        <span class="nas-meta">共 ${task.processing_file_count || 0} 项 (${fmtBytes(totalBytes)}) - 传输完成 ${task.completed_file_count || 0} 项 (${fmtBytes(doneBytes)})</span>
      `;
    } else if (meta.isError || st === 6) {
      const errCnt = Number(task.sync_error_count || 0);
      statusExtra = `
        ${errCnt > 0 ? `<span class="nas-meta">失败 ${errCnt} 项</span>` : ""}
        <button class="link-btn" data-view-log="${task.id}" type="button">查看详情</button>
      `;
    }

    const isPaused = st === 3;
    const isErr = isTaskErrorStatus(st);
    const actionTitle = isPaused ? "启动任务" : isErr ? "重试任务" : "暂停任务";
    const actionSvg = isPaused
      ? `<svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor"><polygon points="7,5 19,12 7,19"/></svg>`
      : isErr
      ? `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>`
      : `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><rect x="9" y="9" width="2" height="6" fill="currentColor"/><rect x="13" y="9" width="2" height="6" fill="currentColor"/></svg>`;

    const menuOpen = state.openMenuTaskId === task.id;
    const localBroken = st === 10;
    const nasBroken = st === 11 || st === 16;
    const modeName = MODE_LABEL[task.mode] || task.mode;

    return `
      <div class="task-card">
        <div class="task-card-header">
          <div class="task-identity">
            <div class="task-icon-wrap">
              <img class="task-folder-img" src="./assets/folder.png" alt="" />
              <span class="task-status-badge">${renderStatusBadgeSvg(meta.kind)}</span>
            </div>
            <div class="task-title-block">
              <div class="task-title" title="${escapeHtml(title)}">${escapeHtml(title)}</div>
              <div class="task-status-line ${meta.isError ? "is-error" : ""}">
                <span>${escapeHtml(meta.label)}</span>
                ${statusExtra}
              </div>
            </div>
          </div>

          <div class="task-actions">
            <button class="icon-btn" data-toggle-task="${task.id}" type="button" title="${actionTitle}">
              ${actionSvg}
            </button>
            <button class="icon-btn" data-menu-btn="${task.id}" type="button" title="更多操作">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor">
                <circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/>
              </svg>
            </button>
            ${
              menuOpen
                ? `
              <div class="dropdown-menu">
                <button class="dropdown-item" data-menu-action="reload" data-task-id="${task.id}" type="button">立即同步</button>
                <button class="dropdown-item" data-menu-action="open_local" data-task-id="${task.id}" type="button">打开本地文件夹</button>
                <button class="dropdown-item" data-menu-action="edit_task" data-task-id="${task.id}" type="button">任务与过滤设置</button>
                <button class="dropdown-item" data-menu-action="edit_folders" data-task-id="${task.id}" type="button">选择性同步</button>
                <button class="dropdown-item" data-menu-action="logs" data-task-id="${task.id}" type="button">同步日志</button>
                <button class="dropdown-item danger" data-menu-action="delete" data-task-id="${task.id}" type="button">删除</button>
              </div>
            `
                : ""
            }
          </div>
        </div>

        <div class="task-card-grid">
          <div class="meta-col">
            <div class="meta-label">电脑文件路径</div>
            <div class="meta-value">
              ${
                localBroken
                  ? `<span class="meta-path meta-error" title="${escapeHtml(task.pc_path)}">本地目录丢失或没权限</span>`
                  : `<span class="meta-path meta-clickable" data-reveal-path="${escapeHtml(task.pc_path)}" title="${escapeHtml(task.pc_path)}">${escapeHtml(task.pc_path)}</span>`
              }
            </div>
          </div>
          <div class="meta-col">
            <div class="meta-label">NAS 文件路径</div>
            <div class="meta-value">
              ${
                nasBroken
                  ? `<span class="meta-path meta-error" title="${escapeHtml(task.nas_path)}">NAS目录丢失或没权限</span>`
                  : `<span class="meta-path" title="${escapeHtml(task.nas_path)}">${escapeHtml(task.nas_path)}</span>`
              }
            </div>
          </div>
          <div class="meta-col">
            <div class="meta-label">规则设置</div>
            <div class="meta-value">
              <span>${escapeHtml(modeName)}</span>
              ${
                task.open_mirror
                  ? `<span class="status-pill" style="margin-left:6px;background:var(--warning-soft);color:var(--warning);border:1px solid rgba(221,107,32,0.28);">镜像同步</span>`
                  : ""
              }
              ${
                task.open_cloud
                  ? `<span title="按需同步 (Cloud Files)" style="display:inline-flex;align-items:center;color:var(--primary);">
                      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M18 10h-1.26A8 8 0 1 0 9 20h9a5 5 0 0 0 0-10z"/>
                      </svg>
                    </span>`
                  : ""
              }
            </div>
          </div>
        </div>
      </div>
    `;
  }

  async function handleTaskPrimaryAction(taskId) {
    const task = state.tasks.find((t) => t.id === taskId);
    if (!task) return;
    const st = Number(task.runtime_status ?? task.status);
    try {
      if (st === 3) {
        await api(`/api/tasks/${taskId}/resume`, { method: "POST" });
        showToast("任务已启动", "ok");
      } else if (isTaskErrorStatus(st)) {
        await api(`/api/tasks/${taskId}/reload`, { method: "POST" });
        showToast("正在重试任务", "ok");
      } else {
        await api(`/api/tasks/${taskId}/pause`, { method: "POST" });
        showToast("任务已暂停");
      }
      await loadTasksAndAccounts();
    } catch (err) {
      showToast(err.message, "err");
    }
  }

  async function handleTaskMenuAction(taskId, action) {
    const task = state.tasks.find((t) => t.id === taskId);
    if (!task) return;
    if (action === "reload") {
      try {
        await api(`/api/tasks/${taskId}/reload`, { method: "POST" });
        showToast("已触发立即同步", "ok");
        await loadTasksAndAccounts();
      } catch (err) {
        showToast(err.message, "err");
      }
    } else if (action === "open_local") {
      revealPath(task.pc_path);
    } else if (action === "edit_task") {
      if (Number(task.runtime_status ?? task.status) === 2) {
        showToast("任务正在同步，请先暂停任务再修改设置", "err");
        return;
      }
      openEditTaskModal(task, "task");
    } else if (action === "edit_folders") {
      if (Number(task.runtime_status ?? task.status) === 2) {
        showToast("任务正在同步，请先暂停任务再修改设置", "err");
        return;
      }
      openEditTaskModal(task, "folders");
    } else if (action === "logs") {
      switchRoute("log", { taskId });
    } else if (action === "delete") {
      confirmModal({
        title: "删除同步任务",
        message: task.open_cloud
          ? `确定删除按需同步任务“${task.name}”吗？将注销本地 Cloud Files 同步根目录，NAS 端文件不会被删除。`
          : `确定删除同步任务“${task.name}”吗？仅移除同步配置，本地与 NAS 文件不会被删除。`,
        confirmText: "删除",
        danger: true,
        onConfirm: async () => {
          await api(`/api/tasks/${taskId}`, { method: "DELETE" });
          showToast("任务已删除", "ok");
          await loadTasksAndAccounts();
        }
      });
    }
  }

  function joinWinPath(base, rel) {
    const b = String(base || "").trim().replace(/[\\/]+$/, "");
    const r = String(rel || "").trim().replace(/^[/\\]+/, "").replace(/\//g, "\\");
    if (!b) return r;
    if (!r) return b;
    return `${b}\\${r}`;
  }

  function isAbsoluteWinPath(p) {
    const s = String(p || "").trim();
    return /^[A-Za-z]:[\\/]/.test(s) || /^\\\\/.test(s);
  }

  function resolveLocalPath(item) {
    if (!item) return "";
    if (typeof item === "string") return item;
    if (item.local_path && String(item.local_path).trim()) {
      return String(item.local_path).trim();
    }
    const rawPath = String(item.path || "").trim();
    if (isAbsoluteWinPath(rawPath)) {
      return rawPath;
    }
    const tid = item.task_id !== undefined && item.task_id !== null ? Number(item.task_id) : null;
    let task = tid !== null && !Number.isNaN(tid)
      ? state.tasks.find((t) => Number(t.id) === tid)
      : null;
    if (!task && state.tasks.length === 1) {
      task = state.tasks[0];
    }
    const base = task ? (task.local_path || task.pc_path) : "";
    if (base) {
      return joinWinPath(base, rawPath);
    }
    return rawPath;
  }

  function revealPath(path) {
    const target = String(path || "").trim();
    if (!target) return;
    tauriInvoke("reveal_in_explorer", { path: target }).catch((e) => showToast(e.message || String(e), "err"));
  }

  function getTransferDisplayMeta(item, traffic) {
    const rawProgress = Math.max(0, Math.min(1, Number(item.progress) || 0));
    const pct = Math.max(0, Math.min(100, Math.round(rawProgress * 100)));
    const totalSize = Math.max(0, Number(item.file_size) || 0);
    const transferredSize = item.transferred_bytes !== undefined
      ? Math.max(0, Number(item.transferred_bytes) || 0)
      : Math.round(totalSize * rawProgress);
    const isDownload = Number(item.action_code) === 2;
    const actVerb = isDownload ? "下载中" : "上传中";
    const actShort = ACTION_CODE_TEXT[item.action_code] || (isDownload ? "下载" : "上传");
    const sizeText = totalSize > 0 ? `${fmtBytes(transferredSize)} / ${fmtBytes(totalSize)}` : "";
    const dirSpeed = isDownload ? Number(traffic?.rx || 0) : Number(traffic?.tx || 0);
    const rowSpeed = Number(item.speed_bps ?? dirSpeed) || 0;
    const speedText = rowSpeed > 0 ? `${isDownload ? "↓" : "↑"} ${fmtSpeed(rowSpeed)}` : "";
    const revealTarget = resolveLocalPath(item);
    return { pct, totalSize, transferredSize, isDownload, actVerb, actShort, sizeText, rowSpeed, speedText, revealTarget };
  }

  // ---------------------------------------------------------------------------
  // View 2: Sync Logs
  // ---------------------------------------------------------------------------

  function populateLogTaskFilter() {
    const sel = document.getElementById("logTaskFilter");
    if (!sel) return;
    const prev = state.logs.taskId;
    sel.innerHTML = `<option value="">全部任务</option>` +
      state.tasks.map((t) => `<option value="${t.id}">${escapeHtml(t.name || `同步任务 ${t.id}`)}</option>`).join("");
    sel.value = prev;
  }

  function renderLogsActiveTransfers() {
    const box = document.getElementById("activeTransfersHost");
    if (!box) return;
    const traffic = (state.status && state.status.traffic) || { tx: 0, rx: 0 };
    if (!state.extendedLogs.length) {
      box.innerHTML = "";
      return;
    }
    box.innerHTML = `
      <div class="active-transfers">
        <div class="active-transfers-head">
          <span>正在传输 (${state.extendedLogs.length})</span>
          <span class="active-transfers-speeds">
            <span class="speed-up">↑ ${escapeHtml(fmtSpeed(traffic.tx || 0))}</span>
            <span class="speed-down">↓ ${escapeHtml(fmtSpeed(traffic.rx || 0))}</span>
          </span>
        </div>
        ${state.extendedLogs
          .map((item) => {
            const m = getTransferDisplayMeta(item, traffic);
            return `
              <div class="transfer-row">
                <img class="log-file-icon" src="${fileIconForName(item.name, item.is_dir)}" alt="" />
                <button class="transfer-name meta-clickable" data-log-path="${escapeHtml(m.revealTarget)}" title="${escapeHtml(m.revealTarget || item.path)}" type="button">${escapeHtml(middleEllipsis(item.name, 36))}</button>
                <span class="transfer-meta">${escapeHtml(m.actShort)}${m.sizeText ? ` · ${escapeHtml(m.sizeText)}` : ""}</span>
                ${m.speedText ? `<span class="transfer-speed-badge ${m.isDownload ? "rx" : "tx"}">${escapeHtml(m.speedText)}</span>` : ""}
                <div class="progress-track"><div class="progress-fill" style="width:${m.pct}%"></div></div>
                <span class="transfer-pct">${m.pct}%</span>
              </div>
            `;
          })
          .join("")}
      </div>
    `;
    box.querySelectorAll("[data-log-path]").forEach((el) => {
      el.onclick = () => revealPath(el.dataset.logPath);
    });
  }

  function renderLogsView() {
    const root = document.getElementById("view-log");
    const taskNameMap = new Map(state.tasks.map((t) => [t.id, t.name || `同步任务 ${t.id}`]));
    const totalPages = Math.max(1, Math.ceil(state.logs.total / state.logs.pageSize));

    let bodyHtml = "";
    if (!state.logs.list.length) {
      const img = isDarkTheme() ? "./assets/NoLogDark.png" : "./assets/NoLogLight.png";
      bodyHtml = `
        <div class="empty-state">
          <img src="${img}" alt="暂无日志" />
          <div class="empty-title">暂无日志</div>
          <div class="empty-desc">当同步任务发生上传、下载或异常事件时，相关记录会显示在这里。</div>
        </div>
      `;
    } else {
      bodyHtml = `
        <div class="log-table-wrap">
          <table class="log-table">
            <thead>
              <tr>
                <th style="width:28%;">文件名称</th>
                <th style="width:16%;">任务</th>
                <th style="width:18%;">时间</th>
                <th style="width:10%;">状态</th>
                <th style="width:28%;">事件</th>
              </tr>
            </thead>
            <tbody>
              ${state.logs.list
                .map((row) => {
                  const ok = Number(row.status) === 1;
                  const taskName = taskNameMap.get(row.task_id) || `同步任务 ${row.task_id}`;
                  const actLabel = ACTION_CODE_TEXT[row.action_code] || `事件(${row.action_code})`;
                  let eventText = actLabel;
                  if (!ok) {
                    const errDesc = ERROR_CODE_TEXT[row.failed_code] || "同步异常";
                    eventText = row.failed_text ? `${actLabel}-${errDesc}: ${row.failed_text}` : `${actLabel}-${errDesc}`;
                  }
                  const rowPath = resolveLocalPath(row);
                  return `
                    <tr>
                      <td>
                        <span class="log-file-cell">
                          <img class="log-file-icon" src="${fileIconForName(row.name, row.is_dir)}" alt="" />
                          <span class="meta-clickable" data-log-path="${escapeHtml(rowPath)}" title="${escapeHtml(rowPath || row.path)}">${escapeHtml(middleEllipsis(row.name, 34))}</span>
                        </span>
                      </td>
                      <td title="${escapeHtml(taskName)}">${escapeHtml(taskName)}</td>
                      <td>${fmtTime(row.created_at)}</td>
                      <td><span class="status-pill ${ok ? "ok" : "err"}">${ok ? "成功" : "失败"}</span></td>
                      <td title="${escapeHtml(eventText)}">${escapeHtml(eventText)}</td>
                    </tr>
                  `;
                })
                .join("")}
            </tbody>
          </table>
        </div>
        <div class="pagination-bar">
          <span>共 ${state.logs.total} 条记录 · 第 ${state.logs.page} / ${totalPages} 页</span>
          <div style="display:flex;gap:8px;">
            <button class="btn sm" id="btnLogPrev" ${state.logs.page <= 1 ? "disabled" : ""} type="button">上一页</button>
            <button class="btn sm" id="btnLogNext" ${state.logs.page >= totalPages ? "disabled" : ""} type="button">下一页</button>
          </div>
        </div>
      `;
    }

    root.innerHTML = `<div id="activeTransfersHost"></div>${bodyHtml}`;
    renderLogsActiveTransfers();

    root.querySelectorAll("[data-log-path]").forEach((el) => {
      el.onclick = () => revealPath(el.dataset.logPath);
    });
    const prevBtn = document.getElementById("btnLogPrev");
    const nextBtn = document.getElementById("btnLogNext");
    if (prevBtn) {
      prevBtn.onclick = () => {
        if (state.logs.page > 1) {
          state.logs.page -= 1;
          loadLogs();
        }
      };
    }
    if (nextBtn) {
      nextBtn.onclick = () => {
        if (state.logs.page < totalPages) {
          state.logs.page += 1;
          loadLogs();
        }
      };
    }
  }

  // ---------------------------------------------------------------------------
  // View 3: Settings
  // ---------------------------------------------------------------------------

  function renderSettingsView() {
    const root = document.getElementById("view-setting");
    const s = state.settings || {};
    const map = s.settings || {};
    const upVal = Number(s.upload_limit_kbps ?? -1);
    const downVal = Number(s.download_limit_kbps ?? -1);
    const logDays = map.log_save_day || "0";
    const logSize = map.log_save_size || "0";
    const syncPrefer = map.sync_prefer === "local" ? "local" : "remote";
    const sys = state.systemInfo || {};
    const dataDir = sys.data_dir || s.data_dir || "";
    const logPath = sys.log_path || s.log_path || (dataDir ? joinWinPath(dataDir, "fnsync.log") : "");

    root.innerHTML = `
      <div class="settings-wrap">
        <div class="settings-section">
          <h3 class="settings-title">常规设置</h3>
          <div class="setting-row">
            <label class="checkbox-label">
              <input id="setAutostart" type="checkbox" ${s.autostart ? "checked" : ""} ${s.isolated ? "disabled" : ""} />
              <span>开机时自动启动 ${s.isolated ? "(隔离测试模式已禁用)" : ""}</span>
            </label>
          </div>
          <div class="setting-row">
            <span class="setting-label">外观主题</span>
            <select id="setThemeSelect" class="select" style="width:180px;">
              <option value="system" ${state.themePref === "system" ? "selected" : ""}>跟随系统</option>
              <option value="dark" ${state.themePref === "dark" ? "selected" : ""}>深色</option>
              <option value="light" ${state.themePref === "light" ? "selected" : ""}>浅色</option>
            </select>
          </div>
        </div>

        <div class="settings-section">
          <h3 class="settings-title">同步日志清理规则</h3>
          <div class="setting-row">
            <span class="setting-label">日志保存数量</span>
            <select id="setLogSize" class="select" style="width:180px;">
              <option value="0" ${logSize === "0" ? "selected" : ""}>不限制</option>
              <option value="1000000" ${logSize === "1000000" ? "selected" : ""}>100 万条</option>
              <option value="3000000" ${logSize === "3000000" ? "selected" : ""}>300 万条</option>
              <option value="5000000" ${logSize === "5000000" ? "selected" : ""}>500 万条</option>
            </select>
          </div>
          <div class="setting-row">
            <span class="setting-label">日志保存时间</span>
            <select id="setLogDays" class="select" style="width:180px;">
              <option value="0" ${logDays === "0" ? "selected" : ""}>不限制</option>
              <option value="30" ${logDays === "30" ? "selected" : ""}>30 天</option>
              <option value="90" ${logDays === "90" ? "selected" : ""}>90 天</option>
              <option value="180" ${logDays === "180" ? "selected" : ""}>180 天</option>
              <option value="360" ${logDays === "360" ? "selected" : ""}>360 天</option>
            </select>
          </div>
          <div class="setting-row" style="align-items:flex-start;">
            <div>
              <div class="setting-label">文件冲突策略</div>
              <div class="field-hint" style="margin-top:4px;max-width:460px;">当本地与 NAS 两端同时修改同一文件时，“优先云端”保留本地冲突副本，“优先本地”将直接覆盖 NAS 文件。</div>
            </div>
            <div style="display:flex;gap:14px;align-items:center;padding-top:2px;">
              <label class="checkbox-label" style="margin:0;">
                <input type="radio" name="setSyncPrefer" value="remote" ${syncPrefer === "remote" ? "checked" : ""} />
                <span>优先云端</span>
              </label>
              <label class="checkbox-label" style="margin:0;">
                <input type="radio" name="setSyncPrefer" value="local" ${syncPrefer === "local" ? "checked" : ""} />
                <span>优先本地</span>
              </label>
            </div>
          </div>
        </div>

        <div class="settings-section">
          <h3 class="settings-title">全局限速设置</h3>
          <div class="setting-row">
            <label class="checkbox-label">
              <input id="setUpLimitEnabled" type="checkbox" ${upVal >= 0 ? "checked" : ""} />
              <span>限制最大上传速度</span>
            </label>
            <div class="setting-control">
              <input id="setUpLimitVal" class="input" type="number" min="0" max="9999999" style="width:130px;" value="${upVal >= 0 ? upVal : 1024}" ${upVal < 0 ? "disabled" : ""} />
              <span class="nas-meta">KB/s</span>
            </div>
          </div>
          <div class="setting-row">
            <label class="checkbox-label">
              <input id="setDownLimitEnabled" type="checkbox" ${downVal >= 0 ? "checked" : ""} />
              <span>限制最大下载速度</span>
            </label>
            <div class="setting-control">
              <input id="setDownLimitVal" class="input" type="number" min="0" max="9999999" style="width:130px;" value="${downVal >= 0 ? downVal : 2048}" ${downVal < 0 ? "disabled" : ""} />
              <span class="nas-meta">KB/s</span>
            </div>
          </div>
        </div>

        <div class="settings-section">
          <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;">
            <h3 class="settings-title" style="margin:0;">已连接的 NAS 设备</h3>
            <button class="btn outline-primary sm" id="btnSettingsAddNas" type="button">+ 连接 NAS</button>
          </div>
          ${
            state.accounts.length
              ? state.accounts
                  .map(
                    (acc) => `
                <div class="account-card">
                  <div class="account-info">
                    <div class="account-avatar">${escapeHtml(avatarInitial(acc.username))}</div>
                    <div style="min-width:0;">
                      <div style="font-weight:600;color:var(--text-0);">${escapeHtml(acc.nas_name || acc.address)} <span class="nas-meta">(${escapeHtml(acc.username)})</span></div>
                      <div class="nas-meta">${escapeHtml(getAddrTypeLabel(acc.conn_type, acc.address))} · ${escapeHtml(acc.address)}</div>
                    </div>
                  </div>
                  <div style="display:flex;gap:6px;">
                    <button class="btn sm" data-set-edit-conn="${acc.id}" type="button">编辑连接</button>
                    <button class="btn sm outline-danger" data-set-del-acc="${acc.id}" type="button">移除</button>
                  </div>
                </div>
              `
                  )
                  .join("")
              : `<div class="nas-meta">暂未连接任何 NAS 设备</div>`
          }
        </div>

        <div class="settings-section">
          <h3 class="settings-title">关于 飞牛同步 ARM64</h3>
          <div class="info-grid">
            <span class="info-key">守护进程版本</span>
            <span class="info-val">V${escapeHtml(sys.version || "-")} (${escapeHtml(sys.arch || "-")})</span>
            <span class="info-key">守护进程地址</span>
            <span class="info-val">${escapeHtml(state.daemonUrl)}</span>
            <span class="info-key">命名管道</span>
            <span class="info-val">${escapeHtml(sys.pipe_name || s.pipe_name || "-")}</span>
            <span class="info-key">数据目录</span>
            <span class="info-val">${escapeHtml(dataDir || "-")}</span>
            <span class="info-key">日志文件</span>
            <span class="info-val">${escapeHtml(logPath || "-")}</span>
          </div>
          <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;">
            <button class="btn sm" id="btnOpenDataDir" type="button" ${dataDir ? "" : "disabled"}>打开数据目录</button>
            <button class="btn sm" id="btnOpenLogFile" type="button" ${(logPath || dataDir) ? "" : "disabled"}>打开日志文件</button>
          </div>
        </div>
      </div>
    `;

    document.getElementById("setAutostart").onchange = async (e) => {
      try {
        await api("/api/settings", { method: "PUT", body: { autostart: e.target.checked } });
        showToast("自启动设置已更新", "ok");
      } catch (err) {
        showToast(err.message, "err");
        await loadSettingsAndSystemInfo();
      }
    };

    document.getElementById("setThemeSelect").onchange = async (e) => {
      const theme = e.target.value;
      applyTheme(theme);
      try {
        await api("/api/settings", { method: "PUT", body: { theme } });
      } catch (_) {}
    };

    document.getElementById("setLogSize").onchange = async (e) => {
      try {
        await api("/api/settings", { method: "PUT", body: { log_save_size: Number(e.target.value) } });
        showToast("日志保留数量已更新", "ok");
      } catch (err) {
        showToast(err.message, "err");
      }
    };

    document.getElementById("setLogDays").onchange = async (e) => {
      try {
        await api("/api/settings", { method: "PUT", body: { log_save_day: Number(e.target.value) } });
        showToast("日志保留天数已更新", "ok");
      } catch (err) {
        showToast(err.message, "err");
      }
    };
    let curSyncPrefer = syncPrefer;
    document.querySelectorAll('input[name="setSyncPrefer"]').forEach((el) => {
      el.onchange = async (e) => {
        if (!e.target.checked) return;
        const nextPrefer = e.target.value === "local" ? "local" : "remote";
        try {
          await api("/api/settings", { method: "PUT", body: { sync_prefer: nextPrefer } });
          curSyncPrefer = nextPrefer;
          showToast("文件冲突策略已更新", "ok");
        } catch (err) {
          showToast(err.message, "err");
          const prevEl = document.querySelector(`input[name="setSyncPrefer"][value="${curSyncPrefer}"]`);
          if (prevEl) prevEl.checked = true;
        }
      };
    });

    const saveSpeed = async () => {
      const upOn = document.getElementById("setUpLimitEnabled").checked;
      const downOn = document.getElementById("setDownLimitEnabled").checked;
      const upInput = document.getElementById("setUpLimitVal");
      const downInput = document.getElementById("setDownLimitVal");
      upInput.disabled = !upOn;
      downInput.disabled = !downOn;
      const up = upOn ? Math.max(0, Math.min(9999999, Math.floor(Number(upInput.value) || 0))) : -1;
      const down = downOn ? Math.max(0, Math.min(9999999, Math.floor(Number(downInput.value) || 0))) : -1;
      try {
        await api("/api/settings", {
          method: "PUT",
          body: { upload_limit_kbps: up, download_limit_kbps: down }
        });
        showToast("限速设置已生效", "ok");
      } catch (err) {
        showToast(err.message, "err");
      }
    };

    document.getElementById("setUpLimitEnabled").onchange = saveSpeed;
    document.getElementById("setDownLimitEnabled").onchange = saveSpeed;
    document.getElementById("setUpLimitVal").onblur = saveSpeed;
    document.getElementById("setDownLimitVal").onblur = saveSpeed;

    document.getElementById("btnSettingsAddNas").onclick = () => {
      openLoginModal(async () => {
        await loadSettingsAndSystemInfo();
      });
    };

    root.querySelectorAll("[data-set-edit-conn]").forEach((btn) => {
      btn.onclick = () => openEditConnectionModal(Number(btn.dataset.setEditConn));
    });

    root.querySelectorAll("[data-set-del-acc]").forEach((btn) => {
      btn.onclick = () => handleRemoveAccount(Number(btn.dataset.setDelAcc));
    });

    document.getElementById("btnOpenDataDir").onclick = () => {
      if (dataDir) revealPath(dataDir);
    };

    document.getElementById("btnOpenLogFile").onclick = () => {
      const target = logPath || dataDir;
      if (target) revealPath(target);
    };
  }

  async function handleRemoveAccount(accId) {
    try {
      await api("/api/logout", { method: "POST", body: { nas_acc_id: accId, force: false } });
      showToast("NAS 账号已移除", "ok");
      await loadTasksAndAccounts();
      if (state.route === "setting") renderSettingsView();
    } catch (err) {
      if (err.status === 409 || err.code === "exists_task_failed") {
        confirmModal({
          title: "移除 NAS 账号",
          message: "该 NAS 账号下仍有同步任务。强制移除将同时删除关联任务（不删除文件），是否继续？",
          confirmText: "强制移除",
          danger: true,
          onConfirm: async () => {
            await api("/api/logout", { method: "POST", body: { nas_acc_id: accId, force: true } });
            showToast("账号及关联任务已移除", "ok");
            await loadTasksAndAccounts();
            if (state.route === "setting") renderSettingsView();
          }
        });
      } else {
        showToast(err.message, "err");
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Modal Engine & Confirmation
  // ---------------------------------------------------------------------------

  function closeModal() {
    state.wizard = null;
    state.editModal = null;
    state.loginModal = null;
    if (state.oauthUnsub) {
      state.oauthUnsub();
      state.oauthUnsub = null;
    }
    document.getElementById("modalRoot").innerHTML = "";
  }

  function confirmModal({ title, message, confirmText = "确定", danger = false, onConfirm }) {
    const root = document.getElementById("modalRoot");
    root.innerHTML = `
      <div class="modal-backdrop">
        <div class="modal sm">
          <div class="modal-header">
            <h3 class="modal-title">${escapeHtml(title)}</h3>
            <button class="icon-btn sm" id="btnCloseConfirm" type="button">✕</button>
          </div>
          <div class="modal-body" style="line-height:1.6;color:var(--text-1);">${escapeHtml(message)}</div>
          <div class="modal-footer">
            <div class="modal-footer-right">
              <button class="btn" id="btnCancelConfirm" type="button">取消</button>
              <button class="btn ${danger ? "danger" : "primary"}" id="btnOkConfirm" type="button">${escapeHtml(confirmText)}</button>
            </div>
          </div>
        </div>
      </div>
    `;
    document.getElementById("btnCloseConfirm").onclick = closeModal;
    document.getElementById("btnCancelConfirm").onclick = closeModal;
    const okBtn = document.getElementById("btnOkConfirm");
    let confirming = false;
    okBtn.onclick = async () => {
      if (confirming) return;
      confirming = true;
      okBtn.disabled = true;
      try {
        await onConfirm();
        closeModal();
      } catch (err) {
        confirming = false;
        if (okBtn.isConnected) {
          okBtn.disabled = false;
        }
        showToast(err.message, "err");
      }
    };
  }

  // ---------------------------------------------------------------------------
  // NAS Login Modal (Direct IP/Host + 2FA + OAuth Window)
  // ---------------------------------------------------------------------------

  function openLoginModal(onSuccess) {
    state.loginModal = {
      tab: "password", // "password" | "oauth"
      address: "",
      connType: "ip",
      useTls: true,
      insecure: true,
      username: "",
      password: "",
      twofa: null, // { challenge_id, host_name, secure_email }
      twofaCode: "",
      trustDevice: true,
      oauthManualJson: "",
      loading: false,
      error: "",
      onSuccess
    };
    renderLoginModal();
  }

  function renderLoginModal() {
    const lm = state.loginModal;
    if (!lm) return;
    const root = document.getElementById("modalRoot");

    const bodyHtml = lm.twofa
      ? `
        <div class="field">
          <div style="font-weight:600;margin-bottom:6px;">需要二次验证 (2FA)</div>
          <div class="field-hint" style="margin-bottom:12px;">
            设备: ${escapeHtml(lm.twofa.host_name || lm.address)}
            ${lm.twofa.secure_email ? ` · 安全邮箱: ${escapeHtml(lm.twofa.secure_email)}` : ""}
          </div>
          <label class="field-label">6 位验证码</label>
          <input id="login2faCode" class="input full" maxlength="8" placeholder="请输入动态验证码" value="${escapeHtml(lm.twofaCode)}" />
        </div>
        <label class="checkbox-label">
          <input id="loginTrustDevice" type="checkbox" ${lm.trustDevice ? "checked" : ""} />
          <span>信任此设备</span>
        </label>
      `
      : `
        <div class="tabs-bar">
          <button class="tab-btn ${lm.tab === "password" ? "active" : ""}" data-login-tab="password" type="button">账号密码登录</button>
          <button class="tab-btn ${lm.tab === "oauth" ? "active" : ""}" data-login-tab="oauth" type="button">浏览器 OAuth 授权</button>
        </div>

        <div class="field">
          <label class="field-label">NAS 地址 (IP / 域名)</label>
          <input id="loginAddress" class="input full" placeholder="例如 192.0.2.10:5667 或 nas.example.com:5667" value="${escapeHtml(lm.address)}" />
          <div class="field-hint">支持局域网 / EasyTier 组网 IP 或域名直连（默认端口 5667 HTTPS / 5666 HTTP）</div>
        </div>

        <div class="field">
          <label class="field-label">连接方式</label>
          <select id="loginConnType" class="select full">
            <option value="ip" ${lm.connType === "ip" ? "selected" : ""}>IP 直连 (局域网 / EasyTier)</option>
            <option value="host" ${lm.connType === "host" ? "selected" : ""}>域名连接</option>
          </select>
        </div>

        ${
          lm.tab === "password"
            ? `
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;">
            <div class="field">
              <label class="field-label">用户名</label>
              <input id="loginUsername" class="input full" placeholder="admin" value="${escapeHtml(lm.username)}" />
            </div>
            <div class="field">
              <label class="field-label">密码</label>
              <input id="loginPassword" class="input full" type="password" value="${escapeHtml(lm.password)}" />
            </div>
          </div>
          <div style="display:flex;gap:16px;flex-wrap:wrap;">
            <label class="checkbox-label">
              <input id="loginUseTls" type="checkbox" ${lm.useTls ? "checked" : ""} />
              <span>使用 HTTPS / WSS 加密</span>
            </label>
            <label class="checkbox-label">
              <input id="loginInsecure" type="checkbox" ${lm.insecure ? "checked" : ""} />
              <span>允许自签名证书</span>
            </label>
          </div>
        `
            : `
          <div class="field">
            <div class="field-hint" style="margin-bottom:10px;">
              将打开内置授权窗口访问 NAS Web 登录页，授权完成后自动保存凭据；也可在下方粘贴手动导出的 OAuth 结果 JSON。
            </div>
            <button id="btnOpenOauthWin" class="btn outline-primary" type="button">打开飞牛 NAS 授权窗口</button>
          </div>
          <div class="field">
            <label class="field-label">可选：手动导入 OAuth 结果 JSON</label>
            <textarea id="loginOauthJson" class="input full" style="height:68px;padding:8px;" placeholder='{"machineId":"...","uid":1000,"user":"...","token":"...","longToken":"...","secret":"..."}'>${escapeHtml(lm.oauthManualJson)}</textarea>
          </div>
        `
        }
      `;

    root.innerHTML = `
      <div class="modal-backdrop">
        <div class="modal sm" style="width:480px;">
          <div class="modal-header">
            <h3 class="modal-title">连接 NAS 设备</h3>
            <button class="icon-btn sm" id="btnCloseLogin" type="button">✕</button>
          </div>
          <div class="modal-body">
            ${bodyHtml}
            ${lm.error ? `<div class="error-box">${escapeHtml(lm.error)}</div>` : ""}
          </div>
          <div class="modal-footer">
            ${
              lm.twofa
                ? `<button class="btn" id="btnBack2fa" type="button">返回</button>`
                : ""
            }
            <div class="modal-footer-right">
              <button class="btn" id="btnCancelLogin" type="button">取消</button>
              <button class="btn primary" id="btnSubmitLogin" ${lm.loading ? "disabled" : ""} type="button">
                ${lm.loading ? "连接中..." : lm.twofa ? "验证并连接" : lm.tab === "oauth" ? "保存授权" : "连接 NAS"}
              </button>
            </div>
          </div>
        </div>
      </div>
    `;

    document.getElementById("btnCloseLogin").onclick = closeModal;
    document.getElementById("btnCancelLogin").onclick = closeModal;

    if (lm.twofa) {
      document.getElementById("login2faCode").oninput = (e) => (lm.twofaCode = e.target.value);
      document.getElementById("loginTrustDevice").onchange = (e) => (lm.trustDevice = e.target.checked);
      document.getElementById("btnBack2fa").onclick = () => {
        lm.twofa = null;
        lm.error = "";
        renderLoginModal();
      };
      document.getElementById("btnSubmitLogin").onclick = submit2faVerify;
      return;
    }

    root.querySelectorAll("[data-login-tab]").forEach((btn) => {
      btn.onclick = () => {
        lm.tab = btn.dataset.loginTab;
        lm.error = "";
        renderLoginModal();
      };
    });

    document.getElementById("loginAddress").oninput = (e) => {
      lm.address = e.target.value;
      const v = lm.address.trim();
      if (v && !/^\d+\.\d+\.\d+\.\d+/.test(v) && !v.startsWith("[")) {
        lm.connType = "host";
      } else if (/^\d+\.\d+\.\d+\.\d+/.test(v)) {
        lm.connType = "ip";
      }
    };
    document.getElementById("loginConnType").onchange = (e) => (lm.connType = e.target.value);

    if (lm.tab === "password") {
      document.getElementById("loginUsername").oninput = (e) => (lm.username = e.target.value);
      document.getElementById("loginPassword").oninput = (e) => (lm.password = e.target.value);
      document.getElementById("loginUseTls").onchange = (e) => (lm.useTls = e.target.checked);
      document.getElementById("loginInsecure").onchange = (e) => (lm.insecure = e.target.checked);
      document.getElementById("btnSubmitLogin").onclick = submitPasswordLogin;
    } else {
      document.getElementById("loginOauthJson").oninput = (e) => (lm.oauthManualJson = e.target.value);
      document.getElementById("btnOpenOauthWin").onclick = startOauthWindowFlow;
      document.getElementById("btnSubmitLogin").onclick = submitManualOauth;
    }
  }

  async function submitPasswordLogin() {
    const lm = state.loginModal;
    if (!lm) return;
    lm.error = "";
    if (!lm.address.trim() || !lm.username.trim() || !lm.password) {
      lm.error = "请填写 NAS 地址、用户名和密码";
      renderLoginModal();
      return;
    }
    lm.loading = true;
    renderLoginModal();
    try {
      const resp = await api("/api/login", {
        method: "POST",
        body: {
          address: lm.address.trim(),
          username: lm.username.trim(),
          password: lm.password,
          conn_type: lm.connType,
          use_tls: lm.useTls,
          danger_accept_invalid_certs: lm.insecure
        }
      });
      if (resp.twofa_required) {
        lm.twofa = {
          challenge_id: resp.challenge_id,
          host_name: resp.host_name,
          secure_email: resp.secure_email
        };
        lm.loading = false;
        renderLoginModal();
        return;
      }
      await finishLoginSuccess(resp.account);
    } catch (err) {
      lm.loading = false;
      lm.error = err.message;
      renderLoginModal();
    }
  }

  async function submit2faVerify() {
    const lm = state.loginModal;
    if (!lm || !lm.twofa) return;
    lm.error = "";
    if (!lm.twofaCode.trim()) {
      lm.error = "请输入 2FA 验证码";
      renderLoginModal();
      return;
    }
    lm.loading = true;
    renderLoginModal();
    try {
      const resp = await api("/api/login/verify-2fa", {
        method: "POST",
        body: {
          challenge_id: lm.twofa.challenge_id,
          code: lm.twofaCode.trim(),
          trust_device: lm.trustDevice
        }
      });
      await finishLoginSuccess(resp.account);
    } catch (err) {
      lm.loading = false;
      lm.error = err.message;
      renderLoginModal();
    }
  }

  async function startOauthWindowFlow() {
    const lm = state.loginModal;
    if (!lm) return;
    lm.error = "";
    let raw = lm.address.trim();
    if (!raw) {
      lm.error = "请先输入 NAS 地址";
      renderLoginModal();
      return;
    }
    if (!/^https?:\/\//i.test(raw)) {
      const hasPort = raw.startsWith("[") ? raw.includes("]:") : raw.includes(":");
      raw = `https://${hasPort ? raw : `${raw}:5667`}`;
    }

    if (state.oauthUnsub) {
      state.oauthUnsub();
      state.oauthUnsub = null;
    }
    const unsub = await tauriListen("oauth-result", async (event) => {
      const payload = event?.payload;
      if (!payload || payload.code !== 0 || !payload.data) {
        return;
      }
      await persistOauthPayload(payload.data);
    });
    if (!state.loginModal) {
      unsub();
      return;
    }
    if (state.oauthUnsub) {
      state.oauthUnsub();
    }
    state.oauthUnsub = unsub;

    try {
      await tauriInvoke("open_oauth_window", { url: raw });
    } catch (err) {
      lm.error = err.message || String(err);
      renderLoginModal();
    }
  }

  async function submitManualOauth() {
    const lm = state.loginModal;
    if (!lm) return;
    lm.error = "";
    if (!lm.oauthManualJson.trim()) {
      lm.error = "请先通过授权窗口登录或粘贴授权结果 JSON";
      renderLoginModal();
      return;
    }
    let parsed;
    try {
      parsed = JSON.parse(lm.oauthManualJson);
    } catch (_) {
      lm.error = "JSON 格式无效";
      renderLoginModal();
      return;
    }
    const data = parsed.data || parsed;
    await persistOauthPayload(data);
  }

  async function persistOauthPayload(data) {
    const lm = state.loginModal;
    if (!lm) return;
    const addr = lm.address.trim().replace(/^https?:\/\//i, "").replace(/\/.*$/, "");
    if (!addr) {
      lm.error = "缺少 NAS 地址";
      renderLoginModal();
      return;
    }
    lm.loading = true;
    renderLoginModal();
    try {
      const resp = await api("/api/accounts/oauth", {
        method: "POST",
        body: {
          conn_type: lm.connType,
          address: addr,
          token: data.token || "",
          secret: data.secret || "",
          long_token: data.longToken || data.long_token || "",
          cookie: data.cookie || "",
          uid: Number(data.uid || 1000),
          username: data.user || data.username || "",
          machine_id: data.machineId || data.machine_id || "",
          nas_name: data.hostName || data.nas_name || null
        }
      });
      await finishLoginSuccess(resp.account);
    } catch (err) {
      lm.loading = false;
      lm.error = err.message;
      renderLoginModal();
    }
  }

  async function finishLoginSuccess(account) {
    const cb = state.loginModal?.onSuccess;
    showToast(`已连接 ${account?.nas_name || account?.address || "NAS"}`, "ok");
    closeModal();
    await loadTasksAndAccounts();
    if (cb) await cb(account);
  }

  function openEditConnectionModal(accId) {
    const acc = state.accounts.find((a) => a.id === accId);
    if (!acc) return;
    const root = document.getElementById("modalRoot");
    let connType = acc.conn_type === "host" ? "host" : "ip";
    let address = acc.address || "";

    root.innerHTML = `
      <div class="modal-backdrop">
        <div class="modal sm">
          <div class="modal-header">
            <h3 class="modal-title">更新连接方式 (${escapeHtml(acc.nas_name || acc.address)})</h3>
            <button class="icon-btn sm" id="btnCloseConn" type="button">✕</button>
          </div>
          <div class="modal-body">
            <div class="field">
              <label class="field-label">连接方式</label>
              <select id="editConnType" class="select full">
                <option value="ip" ${connType === "ip" ? "selected" : ""}>IP 直连</option>
                <option value="host" ${connType === "host" ? "selected" : ""}>域名</option>
              </select>
            </div>
            <div class="field">
              <label class="field-label">NAS 地址</label>
              <input id="editConnAddr" class="input full" value="${escapeHtml(address)}" />
            </div>
            <div id="editConnErr" class="error-box hidden"></div>
          </div>
          <div class="modal-footer">
            <div class="modal-footer-right">
              <button class="btn" id="btnCancelConn" type="button">取消</button>
              <button class="btn primary" id="btnSaveConn" type="button">更新</button>
            </div>
          </div>
        </div>
      </div>
    `;

    document.getElementById("btnCloseConn").onclick = closeModal;
    document.getElementById("btnCancelConn").onclick = closeModal;
    document.getElementById("editConnType").onchange = (e) => (connType = e.target.value);
    document.getElementById("editConnAddr").oninput = (e) => (address = e.target.value);
    document.getElementById("btnSaveConn").onclick = async () => {
      const errBox = document.getElementById("editConnErr");
      errBox.classList.add("hidden");
      try {
        await api(`/api/accounts/${accId}/connection`, {
          method: "PUT",
          body: { conn_type: connType, address: address.trim() }
        });
        showToast("连接方式已更新", "ok");
        closeModal();
        await loadTasksAndAccounts();
      } catch (err) {
        errBox.textContent = err.message;
        errBox.classList.remove("hidden");
      }
    };
  }

  // ---------------------------------------------------------------------------
  // Create Task 3-Step Wizard
  // ---------------------------------------------------------------------------

  function openCreateWizard() {
    if (!state.accounts.length) {
      openLoginModal((account) => {
        startWizardAtStep(2, account?.id || null);
      });
      return;
    }
    startWizardAtStep(1, state.accounts[0]?.id || null);
  }

  function startWizardAtStep(step, accId) {
    state.wizard = {
      step, // 1=Device, 2=Rule, 3=Path
      subModal: null, // null | "filter"
      nas_acc_id: accId,
      name: "",
      mode: "bisynchronous",
      open_cloud: false,
      open_mirror: false,
      pc_path: "",
      nas_path: "",
      filter_rule: DEFAULT_FILTER_RULE(),
      nasBrowser: {
        path: "/",
        items: [],
        loading: false,
        error: ""
      },
      submitting: false,
      error: ""
    };
    renderWizardModal();
    if (step === 3 && accId) {
      loadNasBrowser("/");
    }
  }

  function modeCardImg(mode, selected) {
    const dark = isDarkTheme();
    const prefix = dark ? "dark_" : "";
    const stateStr = selected ? "checked" : "default";
    return `./assets/${prefix}${mode}_${stateStr}.png`;
  }

  function renderWizardModal() {
    const w = state.wizard;
    if (!w) return;
    if (w.subModal === "filter") {
      renderFilterSubModal();
      return;
    }

    const root = document.getElementById("modalRoot");
    const stepIndicator = `
      <div class="step-bar">
        <div class="step-pill ${w.step === 1 ? "active" : w.step > 1 ? "done" : ""}">
          <span class="step-num">1</span><span>同步设备</span>
        </div>
        <span class="nas-meta">›</span>
        <div class="step-pill ${w.step === 2 ? "active" : w.step > 2 ? "done" : ""}">
          <span class="step-num">2</span><span>规则设置</span>
        </div>
        <span class="nas-meta">›</span>
        <div class="step-pill ${w.step === 3 ? "active" : ""}">
          <span class="step-num">3</span><span>同步路径</span>
        </div>
      </div>
    `;

    let stepBody = "";
    if (w.step === 1) {
      stepBody = `
        <div class="field">
          <div class="field-label">选择要同步的飞牛 NAS 设备</div>
          ${state.accounts
            .map(
              (acc) => `
            <div class="device-item ${w.nas_acc_id === acc.id ? "selected" : ""}" data-pick-acc="${acc.id}">
              <div class="account-info">
                <div class="account-avatar">${escapeHtml(avatarInitial(acc.username))}</div>
                <div>
                  <div style="font-weight:600;">${escapeHtml(acc.nas_name || acc.address)} <span class="nas-meta">(${escapeHtml(acc.username)})</span></div>
                  <div class="nas-meta">${escapeHtml(getAddrTypeLabel(acc.conn_type, acc.address))} · ${escapeHtml(acc.address)}</div>
                </div>
              </div>
              <span class="mode-radio" style="${w.nas_acc_id === acc.id ? "border-color:var(--primary);background:var(--primary);" : ""}"></span>
            </div>
          `
            )
            .join("")}
        </div>
      `;
    } else if (w.step === 2) {
      const nameLen = w.name.length;
      stepBody = `
        <div class="field">
          <label class="field-label">任务名称</label>
          <div style="position:relative;">
            <input id="wizTaskName" class="input full" maxlength="32" placeholder="例如：工作文档（留空将自动使用文件夹名称）" value="${escapeHtml(w.name)}" />
            <span class="nas-meta" style="position:absolute;right:10px;top:7px;">${nameLen}/32</span>
          </div>
        </div>

        <div class="field">
          <label class="field-label">同步模式</label>
          <div class="mode-grid">
            ${["bisynchronous", "uploadonly", "downloadonly"]
              .map(
                (m) => `
              <div class="mode-card ${w.mode === m ? "selected" : ""}" data-wiz-mode="${m}">
                <div class="mode-card-top">
                  <span class="mode-card-title">${MODE_LABEL[m]}</span>
                  <span class="mode-radio"></span>
                </div>
                <img src="${modeCardImg(m, w.mode === m)}" alt="${MODE_LABEL[m]}" />
              </div>
            `
              )
              .join("")}
          </div>
          <div class="mode-tips">${escapeHtml(MODE_TIPS[w.mode])}</div>
        </div>

        ${
          w.mode === "bisynchronous"
            ? `
          <label class="checkbox-label">
            <input id="wizOpenCloud" type="checkbox" ${w.open_cloud ? "checked" : ""} />
            <span>启用按需同步 (Windows Cloud Files 占位符模式)</span>
          </label>
          <div class="field-hint">开启后，云端文件默认以占位符呈现以节省本地磁盘空间，打开时按需下载。</div>
        `
            : `
          <label class="checkbox-label">
            <input id="wizOpenMirror" type="checkbox" ${w.open_mirror ? "checked" : ""} />
            <span>启用镜像同步（单向严格一致：删除目标端多余文件）</span>
          </label>
          <div class="field-hint">警告：开启后，目标端多余或源端已删除的文件会被同步删除，请谨慎使用。</div>
        `
        }
      `;
    } else if (w.step === 3) {
      stepBody = `
        <div class="field">
          <label class="field-label">电脑文件路径</label>
          <div class="field-row">
            <input id="wizPcPath" class="input full" placeholder="例如 C:\\Users\\Name\\FnSyncDocs" value="${escapeHtml(w.pc_path)}" />
            <button id="btnPickLocalFolder" class="btn outline-primary" type="button" style="flex-shrink:0;">选择文件夹</button>
          </div>
        </div>

        <div class="field">
          <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px;">
            <label class="field-label" style="margin:0;">NAS 文件路径</label>
            <span class="nas-meta">已选: ${escapeHtml(w.nas_path || "未选择")}</span>
          </div>
          ${renderNasBrowserHtml(w.nasBrowser, w.nas_path)}
        </div>
      `;
    }

    root.innerHTML = `
      <div class="modal-backdrop">
        <div class="modal">
          <div class="modal-header">
            <h3 class="modal-title">创建同步任务</h3>
            <button class="icon-btn sm" id="btnCloseWiz" type="button">✕</button>
          </div>
          <div class="modal-body" style="min-height:420px;">
            ${stepIndicator}
            ${stepBody}
            ${w.error ? `<div class="error-box">${escapeHtml(w.error)}</div>` : ""}
          </div>
          <div class="modal-footer">
            <div>
              ${
                w.step === 1
                  ? `<button class="btn outline-primary" id="btnWizConnectNas" type="button">+ 连接 NAS 设备</button>`
                  : w.step === 3
                  ? `<button class="btn" id="btnWizFilterRules" type="button">过滤规则</button>`
                  : ""
              }
            </div>
            <div class="modal-footer-right">
              ${w.step > 1 ? `<button class="btn" id="btnWizPrev" type="button">上一步</button>` : ""}
              <button class="btn" id="btnWizCancel" type="button">取消</button>
              ${
                w.step < 3
                  ? `<button class="btn primary" id="btnWizNext" type="button">下一步</button>`
                  : `<button class="btn primary" id="btnWizCreate" ${w.submitting ? "disabled" : ""} type="button">${w.submitting ? "创建中..." : "创建"}</button>`
              }
            </div>
          </div>
        </div>
      </div>
    `;

    document.getElementById("btnCloseWiz").onclick = closeModal;
    document.getElementById("btnWizCancel").onclick = closeModal;

    if (w.step === 1) {
      root.querySelectorAll("[data-pick-acc]").forEach((el) => {
        el.onclick = () => {
          w.nas_acc_id = Number(el.dataset.pickAcc);
          renderWizardModal();
        };
      });
      document.getElementById("btnWizConnectNas").onclick = () => {
        const draft = { ...w };
        openLoginModal((acc) => {
          state.wizard = draft;
          state.wizard.nas_acc_id = acc?.id || draft.nas_acc_id;
          state.wizard.step = 2;
          renderWizardModal();
        });
      };
      document.getElementById("btnWizNext").onclick = () => {
        if (!w.nas_acc_id) {
          w.error = "请先选择一个 NAS 设备";
          renderWizardModal();
          return;
        }
        w.error = "";
        w.step = 2;
        renderWizardModal();
      };
    } else if (w.step === 2) {
      document.getElementById("wizTaskName").oninput = (e) => {
        w.name = e.target.value;
        const counter = e.target.nextElementSibling;
        if (counter) counter.textContent = `${w.name.length}/32`;
      };
      root.querySelectorAll("[data-wiz-mode]").forEach((card) => {
        card.onclick = () => {
          w.mode = card.dataset.wizMode;
          if (w.mode !== "bisynchronous") w.open_cloud = false;
          if (w.mode === "bisynchronous") w.open_mirror = false;
          renderWizardModal();
        };
      });
      const oc = document.getElementById("wizOpenCloud");
      if (oc) oc.onchange = (e) => {
        w.open_cloud = e.target.checked;
        if (w.open_cloud) w.open_mirror = false;
      };
      const om = document.getElementById("wizOpenMirror");
      if (om) om.onchange = (e) => {
        w.open_mirror = e.target.checked;
        if (w.open_mirror) w.open_cloud = false;
      };

      document.getElementById("btnWizPrev").onclick = () => {
        w.error = "";
        w.step = 1;
        renderWizardModal();
      };
      document.getElementById("btnWizNext").onclick = () => {
        w.error = "";
        w.step = 3;
        renderWizardModal();
        loadNasBrowser(w.nasBrowser.path || "/");
      };
    } else if (w.step === 3) {
      document.getElementById("wizPcPath").oninput = (e) => (w.pc_path = e.target.value);
      document.getElementById("btnPickLocalFolder").onclick = async () => {
        try {
          const picked = await tauriInvoke("pick_local_folder", {
            initialDir: w.pc_path.trim() || null
          });
          if (picked) {
            w.pc_path = picked;
            renderWizardModal();
          }
        } catch (err) {
          showToast(err.message || String(err), "err");
        }
      };

      bindNasBrowserEvents(root);

      document.getElementById("btnWizFilterRules").onclick = () => {
        w.subModal = "filter";
        renderWizardModal();
      };
      document.getElementById("btnWizPrev").onclick = () => {
        w.error = "";
        w.step = 2;
        renderWizardModal();
      };
      document.getElementById("btnWizCreate").onclick = submitCreateTask;
    }
  }

  function renderNasBrowserHtml(nb, selectedPath) {
    const parts = (nb.path || "/").split("/").filter(Boolean);
    let accPath = "";
    const crumbs = [`<button class="crumb-btn" data-nas-nav="/" type="button">根目录</button>`];
    for (const part of parts) {
      accPath += `/${part}`;
      crumbs.push(`<span class="nas-meta">/</span><button class="crumb-btn" data-nas-nav="${escapeHtml(accPath)}" type="button">${escapeHtml(part)}</button>`);
    }

    const dirs = (nb.items || []).filter((i) => i.is_dir);

    return `
      <div class="browser-box">
        <div class="browser-bar">
          <div class="breadcrumbs">${crumbs.join("")}</div>
          <div style="display:flex;gap:6px;flex-shrink:0;">
            ${
              nb.path && nb.path !== "/"
                ? `<button class="btn sm" id="btnNasSelectCur" type="button">选定当前目录</button>
                   <button class="btn sm" id="btnNasMkdir" type="button">+ 新建文件夹</button>`
                : ""
            }
            <button class="btn sm" id="btnNasRefresh" type="button">刷新</button>
          </div>
        </div>
        <div class="browser-list">
          ${
            nb.loading
              ? `<div class="nas-meta" style="padding:18px;text-align:center;">正在加载 NAS 目录...</div>`
              : nb.error
              ? `<div class="error-box" style="margin:8px;">${escapeHtml(nb.error)}</div>`
              : dirs.length === 0
              ? `<div class="nas-meta" style="padding:18px;text-align:center;">当前目录为空</div>`
              : dirs
                  .map((item) => {
                    const icon =
                      item.source === "team"
                        ? "./assets/team-folder.png"
                        : item.source === "storage"
                        ? "./assets/user-folder.png"
                        : "./assets/folder.png";
                    const isSel = selectedPath === item.path;
                    return `
                      <div class="browser-row ${isSel ? "selected" : ""}" data-nas-item="${escapeHtml(item.path)}">
                        <div class="browser-row-left">
                          <img src="${icon}" alt="" />
                          <span>${escapeHtml(item.name)}</span>
                        </div>
                        <button class="btn sm" data-nas-enter="${escapeHtml(item.path)}" type="button">打开</button>
                      </div>
                    `;
                  })
                  .join("")
          }
        </div>
      </div>
    `;
  }

  function bindNasBrowserEvents(root) {
    const w = state.wizard;
    if (!w) return;
    root.querySelectorAll("[data-nas-nav]").forEach((btn) => {
      btn.onclick = () => loadNasBrowser(btn.dataset.nasNav);
    });
    const refBtn = document.getElementById("btnNasRefresh");
    if (refBtn) refBtn.onclick = () => loadNasBrowser(w.nasBrowser.path || "/");
    const selCurBtn = document.getElementById("btnNasSelectCur");
    if (selCurBtn) {
      selCurBtn.onclick = () => {
        w.nas_path = w.nasBrowser.path;
        renderWizardModal();
      };
    }
    const mkdirBtn = document.getElementById("btnNasMkdir");
    if (mkdirBtn) {
      mkdirBtn.onclick = async () => {
        const folderName = window.prompt("请输入新建文件夹名称");
        if (!folderName || !folderName.trim()) return;
        const clean = folderName.trim();
        if (/[\\/:*?"<>|]/.test(clean)) {
          showToast("文件夹名称不能包含 \\ / : * ? \" < > |", "err");
          return;
        }
        const target = `${w.nasBrowser.path.replace(/\/$/, "")}/${clean}`;
        try {
          await api("/api/nas/mkdir", {
            method: "POST",
            body: { nas_acc_id: w.nas_acc_id, path: target }
          });
          showToast("目录已创建", "ok");
          w.nas_path = target;
          await loadNasBrowser(w.nasBrowser.path);
        } catch (err) {
          showToast(err.message, "err");
        }
      };
    }
    root.querySelectorAll("[data-nas-item]").forEach((row) => {
      row.onclick = () => {
        w.nas_path = row.dataset.nasItem;
        renderWizardModal();
      };
      row.ondblclick = () => loadNasBrowser(row.dataset.nasItem);
    });
    root.querySelectorAll("[data-nas-enter]").forEach((btn) => {
      btn.onclick = (ev) => {
        ev.stopPropagation();
        loadNasBrowser(btn.dataset.nasEnter);
      };
    });
  }

  async function loadNasBrowser(path) {
    const w = state.wizard;
    if (!w || !w.nas_acc_id) return;
    w.nasBrowser.path = path || "/";
    w.nasBrowser.loading = true;
    w.nasBrowser.error = "";
    renderWizardModal();
    try {
      const q = new URLSearchParams({
        nas_acc_id: String(w.nas_acc_id),
        path: w.nasBrowser.path
      });
      const resp = await api(`/api/nas/ls?${q.toString()}`);
      w.nasBrowser.path = resp.path || w.nasBrowser.path;
      w.nasBrowser.items = Array.isArray(resp.items) ? resp.items : [];
      w.nasBrowser.loading = false;
    } catch (err) {
      w.nasBrowser.loading = false;
      w.nasBrowser.error = err.message;
    }
    if (state.wizard) renderWizardModal();
  }

  function normalizeWinPathCmp(p) {
    return String(p || "")
      .trim()
      .replace(/\//g, "\\")
      .replace(/\\+$/, "")
      .toLowerCase();
  }

  function pathsOverlapWindows(a, b) {
    const na = normalizeWinPathCmp(a);
    const nb = normalizeWinPathCmp(b);
    if (!na || !nb) return false;
    if (na === nb) return true;
    return na.startsWith(`${nb}\\`) || nb.startsWith(`${na}\\`);
  }

  function normalizeNasPathCmp(p) {
    return String(p || "")
      .trim()
      .replace(/\\/g, "/")
      .replace(/\/+$/, "");
  }

  async function submitCreateTask() {
    const w = state.wizard;
    if (!w) return;
    w.error = "";
    const pcPath = w.pc_path.trim();
    const nasPath = w.nas_path.trim();
    if (!pcPath) {
      w.error = "请选择电脑本地同步文件夹";
      renderWizardModal();
      return;
    }
    if (/^[a-zA-Z]:[\\/]?$/.test(pcPath) || pcPath === "/") {
      w.error = "请勿选择磁盘根目录作为同步目录";
      renderWizardModal();
      return;
    }
    try {
      const check = await api(`/api/local/check-path?path=${encodeURIComponent(pcPath)}&open_cloud=${w.open_cloud && w.mode === "bisynchronous" ? "true" : "false"}`);
      if (check?.forbidden_drive_root) {
        w.error = "请勿选择磁盘根目录作为同步目录";
        renderWizardModal();
        return;
      }
    } catch (_) {}
    if (!nasPath || nasPath === "/") {
      w.error = "请选择 NAS 目标目录";
      renderWizardModal();
      return;
    }
    const overlapTask = (state.tasks || []).find((t) => pathsOverlapWindows(pcPath, t.pc_path));
    if (overlapTask) {
      w.error = `本地文件夹与已有任务「${overlapTask.name}」（${overlapTask.pc_path}）重叠，请选择其他目录`;
      renderWizardModal();
      return;
    }
    const targetNas = normalizeNasPathCmp(nasPath);
    const dupNasTask = (state.tasks || []).find(
      (t) => t.nas_acc_id === w.nas_acc_id && normalizeNasPathCmp(t.nas_path) === targetNas
    );
    if (dupNasTask) {
      w.error = `NAS 目录已绑定到已有任务「${dupNasTask.name}」（${dupNasTask.nas_path}），请选择其他目录`;
      renderWizardModal();
      return;
    }
    const derivedName = w.name.trim() || pcPath.split(/[\\/]/).filter(Boolean).pop() || "同步任务";

    w.submitting = true;
    renderWizardModal();
    try {
      await api("/api/tasks", {
        method: "POST",
        body: {
          name: derivedName,
          nas_acc_id: w.nas_acc_id,
          mode: w.mode,
          nas_path: nasPath,
          pc_path: pcPath,
          open_cloud: Boolean(w.open_cloud && w.mode === "bisynchronous"),
          open_mirror: Boolean(w.open_mirror && w.mode !== "bisynchronous"),
          filter_rule: w.filter_rule,
          paused: false
        }
      });
      showToast("同步任务已创建并启动", "ok");
      closeModal();
      await loadTasksAndAccounts();
    } catch (err) {
      w.submitting = false;
      w.error = err.message;
      renderWizardModal();
    }
  }

  // ---------------------------------------------------------------------------
  // Filter Rule Helper UI (shared by Create Wizard & Edit Modal)
  // ---------------------------------------------------------------------------

  function splitBytesForUi(bytes) {
    const b = Number(bytes) || 1024;
    if (b >= 1024 ** 3 && b % 1024 ** 3 === 0) return { val: b / 1024 ** 3, unit: 1024 ** 3 };
    if (b >= 1024 ** 2 && b % 1024 ** 2 === 0) return { val: b / 1024 ** 2, unit: 1024 ** 2 };
    if (b >= 1024 && b % 1024 === 0) return { val: b / 1024, unit: 1024 };
    return { val: b, unit: 1 };
  }

  function renderFilterRuleFormHtml(rule) {
    const lower = splitBytesForUi(rule.size_lower_bound);
    const upper = splitBytesForUi(rule.size_upper_bound);
    return `
      <div class="field">
        <label class="checkbox-label">
          <input id="frIgnoreDotfiles" type="checkbox" ${rule.ignore_dotfiles ? "checked" : ""} />
          <span>排除前缀带 “.” 的隐藏文件和文件夹（如 .DS_Store）</span>
        </label>
      </div>

      <div class="field">
        <label class="checkbox-label" style="margin-bottom:8px;">
          <input id="frEnableExt" type="checkbox" ${rule.enable_ignore_ext ? "checked" : ""} />
          <span>排除以下扩展名文件</span>
        </label>
        <div class="tag-box" id="frTagBox">
          ${(rule.ignore_extensions || [])
            .map(
              (ext) => `
            <span class="tag-chip">${escapeHtml(ext)} <button class="tag-remove" data-rm-ext="${escapeHtml(ext)}" type="button">×</button></span>
          `
            )
            .join("")}
          <input id="frExtInput" class="tag-input" placeholder="输入扩展名后按回车 (如 log)" ${!rule.enable_ignore_ext ? "disabled" : ""} />
        </div>
        <div class="field-hint">系统默认始终过滤 tmp 和 temp 临时文件。</div>
      </div>

      <div class="field">
        <label class="checkbox-label" style="margin-bottom:6px;">
          <input id="frEnableLower" type="checkbox" ${rule.enable_size_lower ? "checked" : ""} />
          <span>排除小于指定大小的文件</span>
        </label>
        <div class="field-row">
          <input id="frLowerVal" class="input" type="number" min="1" max="9999" style="width:120px;" value="${lower.val}" ${!rule.enable_size_lower ? "disabled" : ""} />
          <select id="frLowerUnit" class="select" style="width:90px;" ${!rule.enable_size_lower ? "disabled" : ""}>
            <option value="1" ${lower.unit === 1 ? "selected" : ""}>B</option>
            <option value="1024" ${lower.unit === 1024 ? "selected" : ""}>KB</option>
            <option value="1048576" ${lower.unit === 1048576 ? "selected" : ""}>MB</option>
            <option value="1073741824" ${lower.unit === 1073741824 ? "selected" : ""}>GB</option>
          </select>
        </div>
      </div>

      <div class="field">
        <label class="checkbox-label" style="margin-bottom:6px;">
          <input id="frEnableUpper" type="checkbox" ${rule.enable_size_upper ? "checked" : ""} />
          <span>排除大于指定大小的文件</span>
        </label>
        <div class="field-row">
          <input id="frUpperVal" class="input" type="number" min="1" max="9999" style="width:120px;" value="${upper.val}" ${!rule.enable_size_upper ? "disabled" : ""} />
          <select id="frUpperUnit" class="select" style="width:90px;" ${!rule.enable_size_upper ? "disabled" : ""}>
            <option value="1" ${upper.unit === 1 ? "selected" : ""}>B</option>
            <option value="1024" ${upper.unit === 1024 ? "selected" : ""}>KB</option>
            <option value="1048576" ${upper.unit === 1048576 ? "selected" : ""}>MB</option>
            <option value="1073741824" ${upper.unit === 1073741824 ? "selected" : ""}>GB</option>
          </select>
        </div>
      </div>
    `;
  }

  function bindFilterRuleEvents(root, rule, rerender) {
    document.getElementById("frIgnoreDotfiles").onchange = (e) => (rule.ignore_dotfiles = e.target.checked);
    document.getElementById("frEnableExt").onchange = (e) => {
      rule.enable_ignore_ext = e.target.checked;
      rerender();
    };
    root.querySelectorAll("[data-rm-ext]").forEach((btn) => {
      btn.onclick = () => {
        const target = btn.dataset.rmExt;
        rule.ignore_extensions = rule.ignore_extensions.filter((x) => x !== target);
        rerender();
      };
    });
    const extInput = document.getElementById("frExtInput");
    const addExtToken = () => {
      const raw = extInput.value.trim().replace(/^\./, "").toLowerCase();
      if (!raw) return;
      if (!/^[a-zA-Z0-9\-_]+$/.test(raw)) {
        showToast("扩展名仅支持字母、数字、- 和 _", "err");
        return;
      }
      if (!rule.ignore_extensions.includes(raw)) {
        rule.ignore_extensions.push(raw);
      }
      extInput.value = "";
      rerender();
    };
    extInput.onkeydown = (e) => {
      if (e.key === "Enter" || e.key === ",") {
        e.preventDefault();
        addExtToken();
      }
    };
    extInput.onblur = addExtToken;

    const syncLower = () => {
      const val = Math.max(1, Math.min(9999, Math.floor(Number(document.getElementById("frLowerVal").value) || 1)));
      const unit = Number(document.getElementById("frLowerUnit").value);
      rule.size_lower_bound = val * unit;
    };
    const syncUpper = () => {
      const val = Math.max(1, Math.min(9999, Math.floor(Number(document.getElementById("frUpperVal").value) || 1)));
      const unit = Number(document.getElementById("frUpperUnit").value);
      rule.size_upper_bound = val * unit;
    };

    document.getElementById("frEnableLower").onchange = (e) => {
      rule.enable_size_lower = e.target.checked;
      rerender();
    };
    document.getElementById("frEnableUpper").onchange = (e) => {
      rule.enable_size_upper = e.target.checked;
      rerender();
    };
    document.getElementById("frLowerVal").oninput = syncLower;
    document.getElementById("frLowerUnit").onchange = syncLower;
    document.getElementById("frUpperVal").oninput = syncUpper;
    document.getElementById("frUpperUnit").onchange = syncUpper;
  }

  function validateFilterRule(rule) {
    if (rule.enable_size_lower && rule.size_lower_bound >= MAX_FILTER_SIZE_BYTES) {
      return "最小文件大小过滤阈值必须小于 100 GB";
    }
    if (rule.enable_size_upper && rule.size_upper_bound >= MAX_FILTER_SIZE_BYTES) {
      return "最大文件大小过滤阈值必须小于 100 GB";
    }
    if (
      rule.enable_size_lower &&
      rule.enable_size_upper &&
      rule.size_lower_bound > rule.size_upper_bound
    ) {
      return "最小文件大小不能大于最大文件大小";
    }
    return null;
  }

  function renderFilterSubModal() {
    const w = state.wizard;
    const root = document.getElementById("modalRoot");
    root.innerHTML = `
      <div class="modal-backdrop">
        <div class="modal">
          <div class="modal-header">
            <h3 class="modal-title">过滤规则设置</h3>
            <button class="icon-btn sm" id="btnCloseFrSub" type="button">✕</button>
          </div>
          <div class="modal-body">
            ${renderFilterRuleFormHtml(w.filter_rule)}
          </div>
          <div class="modal-footer">
            <div class="modal-footer-right">
              <button class="btn primary" id="btnDoneFrSub" type="button">完成</button>
            </div>
          </div>
        </div>
      </div>
    `;
    document.getElementById("btnCloseFrSub").onclick = () => {
      w.subModal = null;
      renderWizardModal();
    };
    document.getElementById("btnDoneFrSub").onclick = () => {
      const errMsg = validateFilterRule(w.filter_rule);
      if (errMsg) {
        showToast(errMsg, "err");
        return;
      }
      w.subModal = null;
      renderWizardModal();
    };
    bindFilterRuleEvents(root, w.filter_rule, renderFilterSubModal);
  }

  // ---------------------------------------------------------------------------
  // Edit Task Modal (Task Settings / Filter Rules / Selective Sync)
  // ---------------------------------------------------------------------------

  function openEditTaskModal(task, tab = "task") {
    state.editModal = {
      task,
      tab,
      name: task.name || "",
      mode: task.mode || "bisynchronous",
      open_cloud: Boolean(task.open_cloud),
      open_mirror: Boolean(task.open_mirror),
      filter_rule: JSON.parse(JSON.stringify(task.filter_rule || DEFAULT_FILTER_RULE())),
      excludedSet: new Set(Array.isArray(task.excluded_folders) ? task.excluded_folders : []),
      treeNodes: new Map(), // parentRel -> FolderLayerInfo[]
      expandedSet: new Set([""]),
      loadingTree: false,
      saving: false,
      error: ""
    };
    renderEditTaskModal();
    if (tab === "folders") {
      loadSelectiveFolders("");
    }
  }

  async function loadSelectiveFolders(parentRel) {
    const em = state.editModal;
    if (!em) return;
    em.loadingTree = true;
    em.error = "";
    renderEditTaskModal();
    try {
      const q = parentRel ? `?parent=${encodeURIComponent(parentRel)}` : "";
      const list = await api(`/api/tasks/${em.task.id}/remote-folders${q}`);
      em.treeNodes.set(parentRel, Array.isArray(list) ? list : []);
      em.expandedSet.add(parentRel);
    } catch (err) {
      em.error = err.message;
    }
    em.loadingTree = false;
    if (state.editModal) renderEditTaskModal();
  }

  function renderTreeChildren(parentRel, depth = 0, visited = new Set([parentRel])) {
    if (depth >= 32) return "";
    const em = state.editModal;
    if (!em) return "";
    const list = em.treeNodes.get(parentRel) || [];
    if (!list.length) {
      return depth === 1 ? `<div class="nas-meta" style="padding:12px 24px;">该目录下暂无子文件夹</div>` : "";
    }
    return list
      .map((node) => {
        const rel = String(node.relative_path || "");
        const excluded = em.excludedSet.has(rel);
        const expanded = em.expandedSet.has(rel);
        const loadedChildren = em.treeNodes.has(rel);
        let childrenHtml = "";
        if (expanded && loadedChildren && rel !== "" && !visited.has(rel) && depth + 1 < 32) {
          const nextVisited = new Set(visited);
          nextVisited.add(rel);
          childrenHtml = renderTreeChildren(rel, depth + 1, nextVisited);
        }
        return `
          <div class="tree-row" style="padding-left:${depth * 20}px;">
            <button class="tree-toggle" data-tree-expand="${escapeHtml(rel)}" type="button" title="展开子文件夹">
              ${expanded ? "▾" : "▸"}
            </button>
            <label class="checkbox-label" style="flex:1;min-width:0;">
              <input type="checkbox" data-tree-check="${escapeHtml(rel)}" ${!excluded ? "checked" : ""} />
              <img src="./assets/folder.png" style="width:16px;height:16px;object-fit:contain;" alt="" />
              <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(node.name)}</span>
            </label>
          </div>
          ${childrenHtml}
        `;
      })
      .join("");
  }

  function renderEditTaskModal() {
    const em = state.editModal;
    if (!em) return;
    const root = document.getElementById("modalRoot");
    const wasCloud = Boolean(em.task.open_cloud);

    let tabBody = "";
    if (em.tab === "task") {
      tabBody = `
        <div class="field">
          <label class="field-label">任务名称</label>
          <input id="edTaskName" class="input full" maxlength="32" value="${escapeHtml(em.name)}" />
        </div>
        <div class="field">
          <label class="field-label">同步模式</label>
          <div class="mode-grid">
            ${["bisynchronous", "uploadonly", "downloadonly"]
              .map(
                (m) => `
              <div class="mode-card ${em.mode === m ? "selected" : ""}" data-ed-mode="${m}">
                <div class="mode-card-top">
                  <span class="mode-card-title">${MODE_LABEL[m]}</span>
                  <span class="mode-radio"></span>
                </div>
                <img src="${modeCardImg(m, em.mode === m)}" alt="${MODE_LABEL[m]}" />
              </div>
            `
              )
              .join("")}
          </div>
          <div class="mode-tips">${escapeHtml(MODE_TIPS[em.mode])}</div>
        </div>
        ${
          em.mode === "bisynchronous"
            ? `
          <label class="checkbox-label">
            <input id="edOpenCloud" type="checkbox" ${em.open_cloud ? "checked" : ""} ${wasCloud ? "disabled" : ""} />
            <span>按需同步 (Cloud Files)${wasCloud ? "（创建时已开启，不可取消）" : ""}</span>
          </label>
        `
            : `
          <label class="checkbox-label">
            <input id="edOpenMirror" type="checkbox" ${em.open_mirror ? "checked" : ""} />
            <span>镜像同步（删除目标端多余文件）</span>
          </label>
          <div class="field-hint">警告：开启后，目标端多余或源端已删除的文件会被同步删除，修改模式后将重算基线。</div>
        `
        }
      `;
    } else if (em.tab === "filter") {
      tabBody = renderFilterRuleFormHtml(em.filter_rule);
    } else if (em.tab === "folders") {
      tabBody = `
        <div class="field-hint" style="margin-bottom:8px;">勾选需要同步的 NAS 文件夹；取消勾选的文件夹将被排除同步。</div>
        <div class="tree-box">
          <div class="tree-row">
            <span class="tree-toggle">▾</span>
            <img src="./assets/folder.png" style="width:16px;height:16px;object-fit:contain;" alt="" />
            <strong>${escapeHtml(em.task.nas_path)}</strong>
            <span class="nas-meta">(${MODE_LABEL[em.task.mode] || em.task.mode})</span>
          </div>
          ${
            em.loadingTree && !em.treeNodes.has("")
              ? `<div class="nas-meta" style="padding:18px;text-align:center;">正在获取 NAS 文件夹列表...</div>`
              : renderTreeChildren("", 1)
          }
        </div>
      `;
    }

    root.innerHTML = `
      <div class="modal-backdrop">
        <div class="modal">
          <div class="modal-header">
            <h3 class="modal-title">编辑任务 · ${escapeHtml(em.task.name || `同步任务 ${em.task.id}`)}</h3>
            <button class="icon-btn sm" id="btnCloseEdit" type="button">✕</button>
          </div>
          <div class="modal-body" style="min-height:380px;">
            <div class="tabs-bar">
              <button class="tab-btn ${em.tab === "task" ? "active" : ""}" data-ed-tab="task" type="button">任务设置</button>
              <button class="tab-btn ${em.tab === "filter" ? "active" : ""}" data-ed-tab="filter" type="button">过滤规则</button>
              <button class="tab-btn ${em.tab === "folders" ? "active" : ""}" data-ed-tab="folders" type="button">选择性同步</button>
            </div>
            ${tabBody}
            ${em.error ? `<div class="error-box">${escapeHtml(em.error)}</div>` : ""}
          </div>
          <div class="modal-footer">
            <div class="modal-footer-right">
              <button class="btn" id="btnCancelEdit" type="button">取消</button>
              <button class="btn primary" id="btnSaveEdit" ${em.saving ? "disabled" : ""} type="button">${em.saving ? "保存中..." : "保存"}</button>
            </div>
          </div>
        </div>
      </div>
    `;

    document.getElementById("btnCloseEdit").onclick = closeModal;
    document.getElementById("btnCancelEdit").onclick = closeModal;

    root.querySelectorAll("[data-ed-tab]").forEach((btn) => {
      btn.onclick = () => {
        em.tab = btn.dataset.edTab;
        em.error = "";
        renderEditTaskModal();
        if (em.tab === "folders" && !em.treeNodes.has("")) {
          loadSelectiveFolders("");
        }
      };
    });

    if (em.tab === "task") {
      document.getElementById("edTaskName").oninput = (e) => (em.name = e.target.value);
      root.querySelectorAll("[data-ed-mode]").forEach((card) => {
        card.onclick = () => {
          em.mode = card.dataset.edMode;
          if (em.mode !== "bisynchronous") em.open_cloud = false;
          if (em.mode === "bisynchronous") em.open_mirror = false;
          renderEditTaskModal();
        };
      });
      const oc = document.getElementById("edOpenCloud");
      if (oc) oc.onchange = (e) => {
        em.open_cloud = e.target.checked;
        if (em.open_cloud) em.open_mirror = false;
      };
      const om = document.getElementById("edOpenMirror");
      if (om) om.onchange = (e) => {
        em.open_mirror = e.target.checked;
        if (em.open_mirror) em.open_cloud = false;
      };
    } else if (em.tab === "filter") {
      bindFilterRuleEvents(root, em.filter_rule, renderEditTaskModal);
    } else if (em.tab === "folders") {
      root.querySelectorAll("[data-tree-expand]").forEach((btn) => {
        btn.onclick = () => {
          const rel = btn.dataset.treeExpand;
          if (em.expandedSet.has(rel)) {
            em.expandedSet.delete(rel);
            renderEditTaskModal();
          } else if (em.treeNodes.has(rel)) {
            em.expandedSet.add(rel);
            renderEditTaskModal();
          } else {
            loadSelectiveFolders(rel);
          }
        };
      });
      root.querySelectorAll("[data-tree-check]").forEach((chk) => {
        chk.onchange = (e) => {
          const rel = chk.dataset.treeCheck;
          if (e.target.checked) {
            em.excludedSet.delete(rel);
          } else {
            em.excludedSet.add(rel);
          }
        };
      });
    }

    document.getElementById("btnSaveEdit").onclick = saveEditTask;
  }

  async function saveEditTask() {
    const em = state.editModal;
    if (!em) return;
    em.error = "";
    if (!em.name.trim()) {
      em.error = "任务名称不能为空";
      renderEditTaskModal();
      return;
    }
    const filterErr = validateFilterRule(em.filter_rule);
    if (filterErr) {
      em.error = filterErr;
      renderEditTaskModal();
      return;
    }

    em.saving = true;
    renderEditTaskModal();
    try {
      const excluded = Array.from(em.excludedSet);
      await api(`/api/tasks/${em.task.id}`, {
        method: "PUT",
        body: {
          name: em.name.trim(),
          mode: em.mode,
          open_cloud: em.mode === "bisynchronous" ? em.open_cloud : false,
          open_mirror: em.mode !== "bisynchronous" ? Boolean(em.open_mirror) : false,
          filter_rule: em.filter_rule,
          excluded_folders: excluded
        }
      });
      showToast("任务设置已保存", "ok");
      closeModal();
      await loadTasksAndAccounts();
    } catch (err) {
      em.saving = false;
      em.error = err.message;
      renderEditTaskModal();
    }
  }

  // ---------------------------------------------------------------------------
  // Tray Flyout (/bar-page, 400 x 516)
  // ---------------------------------------------------------------------------

  function scheduleBarLogsReload(delay = 220) {
    clearTimeout(state.barLogReloadTimer);
    state.barLogReloadTimer = setTimeout(async () => {
      if (state.barLogsInFlight) {
        state.barLogsPending = true;
        return;
      }
      state.barLogsInFlight = true;
      try {
        const resp = await api("/api/logs?page=1&page_size=50");
        state.barLogs = Array.isArray(resp?.list) ? resp.list : [];
        if (state.mode === "bar") renderBarView();
      } catch (_) {
      } finally {
        state.barLogsInFlight = false;
        if (state.barLogsPending) {
          state.barLogsPending = false;
          scheduleBarLogsReload(100);
        }
      }
    }, delay);
  }

  function scheduleBarDataReload(delay = 400) {
    clearTimeout(state.barDataReloadTimer);
    state.barDataReloadTimer = setTimeout(() => {
      if (state.barDataInFlight) {
        state.barDataPending = true;
        return;
      }
      loadBarData();
    }, delay);
  }

  function scheduleBarRender(intervalMs = 250) {
    const now = Date.now();
    const elapsed = now - (state.lastBarRenderAt || 0);
    if (elapsed >= intervalMs && !state.barRenderTimer) {
      state.lastBarRenderAt = now;
      renderBarView();
      return;
    }
    if (!state.barRenderTimer) {
      const wait = Math.max(16, intervalMs - elapsed);
      state.barRenderTimer = setTimeout(() => {
        state.barRenderTimer = null;
        if (state.mode === "bar") renderBarView();
      }, wait);
    }
  }

  async function loadBarData() {
    state.barDataInFlight = true;
    try {
      const [snap, logsResp, tasksResp] = await Promise.all([
        api("/api/status"),
        api("/api/logs?page=1&page_size=50"),
        api("/api/tasks").catch(() => null)
      ]);
      state.status = snap;
      state.extendedLogs = Array.isArray(snap?.extended_logs) ? snap.extended_logs : [];
      state.barLogs = Array.isArray(logsResp?.list) ? logsResp.list : [];
      if (Array.isArray(tasksResp)) {
        state.tasks = tasksResp;
      }
      syncTransferFallbackPolling();
    } catch (_) {
    } finally {
      state.barDataInFlight = false;
      if (state.barDataPending) {
        state.barDataPending = false;
        scheduleBarDataReload(100);
      }
    }
    if (state.mode === "bar") renderBarView();
  }

  function barStatusVisual(snap) {
    if (!state.daemonOnline) {
      return {
        label: "未连接守护进程",
        cls: "err",
        icon: `<svg viewBox="0 0 24 24" fill="#FF0420"><circle cx="12" cy="12" r="10"/><line x1="12" y1="7" x2="12" y2="13" stroke="white" stroke-width="2.4" stroke-linecap="round"/><circle cx="12" cy="16.5" r="1.3" fill="white"/></svg>`,
        showSpeeds: false,
        quickAction: null
      };
    }

    const totalStatus = Number(snap?.total_status ?? 0);
    if (totalStatus === 1) {
      return {
        label: "同步中",
        cls: "",
        icon: `<svg class="spin" viewBox="0 0 24 24" fill="none" stroke="#2173DF" stroke-width="2.4"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>`,
        showSpeeds: true,
        quickAction: { kind: "pause", label: "暂停任务" }
      };
    }
    if (totalStatus === 8) {
      return {
        label: "正在连接...",
        cls: "",
        icon: `<svg class="spin" viewBox="0 0 24 24" fill="none" stroke="#2173DF" stroke-width="2.4"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>`,
        showSpeeds: false,
        quickAction: null
      };
    }
    if (totalStatus === 10) {
      return {
        label: "文件被占用，等待释放",
        cls: "muted",
        icon: `<svg viewBox="0 0 24 24" fill="#DD6B20"><circle cx="12" cy="12" r="10"/><line x1="12" y1="7" x2="12" y2="12.5" stroke="white" stroke-width="2.4" stroke-linecap="round"/><circle cx="12" cy="16.5" r="1.3" fill="white"/></svg>`,
        showSpeeds: false,
        quickAction: null
      };
    }
    if (totalStatus === 3 || snap?.paused_all) {
      return {
        label: "已暂停",
        cls: "muted",
        icon: `<svg viewBox="0 0 24 24" fill="#8496AE"><circle cx="12" cy="12" r="10"/><rect x="9" y="8" width="2.2" height="8" fill="white"/><rect x="12.8" y="8" width="2.2" height="8" fill="white"/></svg>`,
        showSpeeds: false,
        quickAction: { kind: "resume", label: "继续" }
      };
    }
    if ([5, 6, 7, 9].includes(totalStatus)) {
      return {
        label: "同步异常",
        cls: "err",
        icon: `<svg viewBox="0 0 24 24" fill="#FF0420"><circle cx="12" cy="12" r="10"/><line x1="12" y1="7" x2="12" y2="13" stroke="white" stroke-width="2.4" stroke-linecap="round"/><circle cx="12" cy="16.5" r="1.3" fill="white"/></svg>`,
        showSpeeds: false,
        quickAction: null
      };
    }
    if (totalStatus === 2) {
      return {
        label: "同步完成",
        cls: "",
        icon: `<svg viewBox="0 0 24 24" fill="#5BA85A"><circle cx="12" cy="12" r="10"/><path d="M7.5 12.2l3 3 6-6" stroke="white" stroke-width="2.2" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
        showSpeeds: false,
        quickAction: null
      };
    }
    return {
      label: "暂无同步任务",
      cls: "muted",
      icon: `<svg viewBox="0 0 24 24" fill="#8496AE"><circle cx="12" cy="12" r="10"/><path d="M8.5 13.5h7a2.5 2.5 0 0 0 .3-4.98 3.5 3.5 0 0 0-6.7-.9A2.8 2.8 0 0 0 8.5 13.5z" fill="white"/></svg>`,
      showSpeeds: false,
      quickAction: null
    };
  }

  async function handleBarQuickAction(kind) {
    if (state.barActionBusy) return;
    state.barActionBusy = true;
    renderBarView();
    try {
      if (kind === "pause") {
        await api("/api/tasks/pause-all", { method: "POST" });
      } else if (kind === "resume") {
        await api("/api/tasks/resume-all", { method: "POST" });
      }
      await loadBarData();
    } catch (err) {
      showToast(err.message || String(err), "err");
    } finally {
      state.barActionBusy = false;
      if (state.mode === "bar") renderBarView();
    }
  }

  function renderBarView() {
    const host = document.getElementById("barShell");
    if (!host) return;
    state.lastBarRenderAt = Date.now();
    const prevBody = host.querySelector(".bar-body");
    const prevScrollTop = prevBody ? prevBody.scrollTop : 0;

    const snap = state.status || {};
    const vis = barStatusVisual(snap);
    const traffic = snap.traffic || { tx: 0, rx: 0 };

    const activeHtml = state.extendedLogs
      .map((item) => {
        const m = getTransferDisplayMeta(item, traffic);
        const statusLabel = m.pct <= 0 && m.rowSpeed <= 0 ? "准备中..." : m.actVerb;
        return `
          <div class="bar-item bar-item-active">
            <img class="bar-item-icon" src="${fileIconForName(item.name, item.is_dir)}" alt="" />
            <div class="bar-item-main">
              <div class="bar-item-top">
                <button class="bar-item-name" data-bar-path="${escapeHtml(m.revealTarget)}" title="${escapeHtml(m.revealTarget || item.path)}" type="button">${escapeHtml(middleEllipsis(item.name, 22))}</button>
                <span class="bar-item-pct">${m.pct}%</span>
              </div>
              <div class="bar-progress-row">
                <div class="bar-progress-track"><div class="bar-progress-fill" style="width:${m.pct}%"></div></div>
              </div>
              <div class="bar-item-sub bar-item-transfer-meta">
                <span class="bar-transfer-badge ${m.isDownload ? "rx" : "tx"}">${escapeHtml(statusLabel)}</span>
                ${m.sizeText ? `<span class="bar-transfer-size">${escapeHtml(m.sizeText)}</span>` : ""}
                ${m.speedText ? `<span class="bar-speed-badge ${m.isDownload ? "rx" : "tx"}">${escapeHtml(m.speedText)}</span>` : ""}
              </div>
            </div>
          </div>
        `;
      })
      .join("");

    const recentHtml = state.barLogs
      .map((row) => {
        const isErr = Number(row.status) === 0 || Number(row.action_code) === 5;
        let actLabel;
        if (isErr) {
          const codeDesc = ERROR_CODE_TEXT[row.failed_code];
          const textDesc = row.failed_text ? String(row.failed_text).trim() : "";
          const reason = textDesc
            ? (codeDesc ? `${codeDesc} (${textDesc})` : textDesc)
            : (codeDesc || "同步异常");
          actLabel = `失败: ${reason}`;
        } else {
          actLabel = BAR_ACTION_LABEL[row.action_code] || "已完成";
        }
        const relTime = formatRelativeTime(row.created_at);
        const rowPath = resolveLocalPath(row);
        return `
          <div class="bar-item">
            <img class="bar-item-icon" src="${fileIconForName(row.name, row.is_dir)}" alt="" />
            <div class="bar-item-main">
              <button class="bar-item-name" data-bar-path="${escapeHtml(rowPath)}" title="${escapeHtml(rowPath || row.path)}" type="button">${escapeHtml(middleEllipsis(row.name, 25))}</button>
              <div class="bar-item-sub">
                <span class="bar-item-action ${isErr ? "err" : ""}" title="${escapeHtml(actLabel)}">${escapeHtml(actLabel)}</span>
              </div>
            </div>
            <div class="bar-item-time" title="${escapeHtml(fmtTime(row.created_at))}">${escapeHtml(relTime)}</div>
          </div>
        `;
      })
      .join("");

    let bodyContent = activeHtml + recentHtml;
    if (!bodyContent) {
      const emptyImg = isDarkTheme() ? "./assets/NoDataDark.png" : "./assets/NoDataLight.png";
      const emptyText = Number(snap?.total_status ?? 0) === 0 ? "暂无同步任务" : "暂无同步记录";
      bodyContent = `
        <div class="bar-empty">
          <img src="${emptyImg}" alt="${emptyText}" />
          <span>${emptyText}</span>
        </div>
      `;
    }

    const quickBtnHtml = vis.quickAction
      ? `<button id="btnBarQuick" class="bar-quick-btn" type="button" ${state.barActionBusy ? "disabled" : ""}>
          ${
            vis.quickAction.kind === "pause"
              ? `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><rect x="9" y="9" width="2" height="6" fill="currentColor"/><rect x="13" y="9" width="2" height="6" fill="currentColor"/></svg>`
              : `<svg viewBox="0 0 24 24" fill="currentColor"><polygon points="7,5 19,12 7,19"/></svg>`
          }
          <span>${escapeHtml(vis.quickAction.label)}</span>
        </button>`
      : "";

    host.innerHTML = `
      <header class="bar-header">
        <div class="bar-status-wrap">
          <span class="bar-status-icon">${vis.icon}</span>
          <div class="bar-status-info">
            <span class="bar-status-title ${vis.cls}">${escapeHtml(vis.label)}</span>
            ${
              vis.showSpeeds
                ? `<div class="bar-speeds">
                    <div class="bar-speed-row"><span class="speed-up">↑</span><span>${escapeHtml(fmtSpeed(traffic.tx || 0))}</span></div>
                    <div class="bar-speed-row"><span class="speed-down">↓</span><span>${escapeHtml(fmtSpeed(traffic.rx || 0))}</span></div>
                  </div>`
                : ""
            }
          </div>
        </div>
        ${quickBtnHtml}
      </header>
      <main class="bar-body">${bodyContent}</main>
      <footer class="bar-footer">
        <div class="bar-footer-left">
          <button id="btnBarSettings" class="bar-footer-link" type="button">设置</button>
          <span class="bar-footer-sep"></span>
          <button id="btnBarOpenApp" class="bar-footer-link" type="button">打开应用</button>
        </div>
        <button id="btnBarQuit" class="bar-footer-link danger" type="button">退出</button>
      </footer>
    `;

    const nextBody = host.querySelector(".bar-body");
    if (nextBody && prevScrollTop > 0) {
      nextBody.scrollTop = prevScrollTop;
    }

    const quickBtn = document.getElementById("btnBarQuick");
    if (quickBtn && vis.quickAction) {
      quickBtn.onclick = () => handleBarQuickAction(vis.quickAction.kind);
    }

    host.querySelectorAll("[data-bar-path]").forEach((el) => {
      el.onclick = () => revealPath(el.dataset.barPath);
    });

    document.getElementById("btnBarSettings").onclick = () => {
      tauriInvoke("open_main_gui", { tab: "setting" }).catch((e) => showToast(e.message || String(e), "err"));
    };

    document.getElementById("btnBarOpenApp").onclick = () => {
      tauriInvoke("open_main_gui", { tab: "task" }).catch((e) => showToast(e.message || String(e), "err"));
    };

    document.getElementById("btnBarQuit").onclick = async () => {
      try {
        await api("/api/system/quit", { method: "POST" });
      } catch (_) {}
      tauriInvoke("window_close").catch(() => window.close());
    };
  }

  // ---------------------------------------------------------------------------
  // Window Controls & Initialization
  // ---------------------------------------------------------------------------

  async function syncMaximizeIcon() {
    if (!hasTauri()) return;
    try {
      const max = await tauriInvoke("window_is_maximized");
      document.getElementById("iconWinMaximize").classList.toggle("hidden", max);
      document.getElementById("iconWinRestore").classList.toggle("hidden", !max);
    } catch (_) {}
  }

  function bindGlobalUiEvents() {
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.onclick = () => switchRoute(btn.dataset.route);
    });

    document.getElementById("btnSidebarCreateTask").onclick = openCreateWizard;
    document.getElementById("btnRetryDaemon").onclick = () => {
      loadTasksAndAccounts();
      connectSse();
    };

    // Log filters
    document.getElementById("logTaskFilter").onchange = (e) => {
      state.logs.taskId = e.target.value;
      state.logs.page = 1;
      loadLogs();
    };
    document.getElementById("logStatusFilter").onchange = (e) => {
      state.logs.status = e.target.value;
      state.logs.page = 1;
      loadLogs();
    };
    document.getElementById("logActionFilter").onchange = (e) => {
      state.logs.actionCode = e.target.value;
      state.logs.page = 1;
      loadLogs();
    };
    let searchDebounce = null;
    document.getElementById("logKeywordInput").oninput = (e) => {
      state.logs.keyword = e.target.value;
      state.logs.page = 1;
      clearTimeout(searchDebounce);
      searchDebounce = setTimeout(loadLogs, 280);
    };
    document.getElementById("btnClearLogs").onclick = () => {
      confirmModal({
        title: "清空所有日志",
        message: "确定要清空全部同步日志记录吗？此操作不可撤销。",
        confirmText: "清空",
        danger: true,
        onConfirm: async () => {
          await api("/api/logs", { method: "DELETE" });
          showToast("日志已清空", "ok");
          state.logs.page = 1;
          await loadLogs();
        }
      });
    };

    // Window caption controls
    document.getElementById("btnWinMinimize").onclick = () => {
      tauriInvoke("window_minimize").catch(() => {});
    };
    document.getElementById("btnWinMaximize").onclick = async () => {
      await tauriInvoke("window_toggle_maximize").catch(() => {});
      syncMaximizeIcon();
    };
    document.getElementById("btnWinClose").onclick = () => {
      tauriInvoke("window_close").catch(() => window.close());
    };

    window.addEventListener("resize", syncMaximizeIcon);
    window.addEventListener("click", () => {
      if (state.openMenuTaskId !== null) {
        state.openMenuTaskId = null;
        if (state.route === "task") renderTasksView();
      }
    });

    if (window.matchMedia) {
      window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
        if (state.themePref === "system") applyTheme("system");
      });
    }
  }

  async function bootstrap() {
    let initialTab = null;

    if (hasTauri()) {
      try {
        const cfg = await tauriInvoke("get_launch_config");
        if (cfg) {
          if (cfg.daemon_url) state.daemonUrl = String(cfg.daemon_url).replace(/\/+$/, "");
          if (cfg.mode === "bar") state.mode = "bar";
          if (cfg.initial_tab) initialTab = String(cfg.initial_tab).trim();
        }
      } catch (_) {
        try {
          const url = await tauriInvoke("get_daemon_url");
          if (url) state.daemonUrl = url.replace(/\/+$/, "");
        } catch (_) {}
      }
    } else {
      const params = new URLSearchParams(window.location.search);
      if (params.get("mode") === "bar") state.mode = "bar";
      if (params.get("tab")) initialTab = params.get("tab");
    }

    const appShell = document.getElementById("appShell");
    const barShell = document.getElementById("barShell");
    if (appShell) appShell.classList.toggle("hidden", state.mode === "bar");
    if (barShell) barShell.classList.toggle("hidden", state.mode !== "bar");

    applyTheme(state.themePref);

    if (state.mode === "bar") {
      if (window.matchMedia) {
        window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
          if (state.themePref === "system") applyTheme("system");
        });
      }
      window.addEventListener("keydown", (ev) => {
        if (ev.key === "Escape") {
          tauriInvoke("window_close").catch(() => window.close());
        }
      });

      renderBarView();
      try {
        const settings = await api("/api/settings");
        state.settings = settings;
        if (settings?.settings?.theme && ["system", "dark", "light"].includes(settings.settings.theme)) {
          applyTheme(settings.settings.theme);
        }
      } catch (_) {}
      await loadBarData();
      state.barTickTimer = setInterval(() => {
        if (state.mode === "bar") renderBarView();
      }, 60000);
      connectSse();
      return;
    }

    bindGlobalUiEvents();
    if (hasTauri()) {
      syncMaximizeIcon();
    }

    const targetTab = ["task", "log", "setting"].includes(initialTab) ? initialTab : "task";
    if (targetTab !== "task") {
      await loadTasksAndAccounts();
      switchRoute(targetTab);
    } else {
      await loadTasksAndAccounts();
    }

    try {
      const settings = await api("/api/settings");
      state.settings = settings;
      if (settings?.settings?.theme && ["system", "dark", "light"].includes(settings.settings.theme)) {
        applyTheme(settings.settings.theme);
      }
    } catch (_) {}

    connectSse();
  }

  window.addEventListener("DOMContentLoaded", bootstrap);
})();
