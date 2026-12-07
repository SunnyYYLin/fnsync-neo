mod matcher;

use std::collections::HashSet;
use std::path::PathBuf;
use std::process::ExitCode;

use matcher::{
    canonical_clsid, extract_task_ids, matches_brand_display_name, matches_brand_icon_resource,
    matches_sync_root, normalize_guid, parse_cli_args, parse_multi_sz, parse_utf16_sz, CliMode,
    SyncRootMetadata, APPDATA_FOLDERS, PROVIDER_GUID_STR,
};
use windows::core::{HSTRING, PCWSTR};
use windows::Storage::Provider::StorageProviderSyncRootManager;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
    ERROR_PATH_NOT_FOUND, FreeLibrary, HMODULE, WIN32_ERROR,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteTreeW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WRITE, REG_EXPAND_SZ,
    REG_MULTI_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::WinRT::{RoInitialize, RoUninitialize, RO_INIT_MULTITHREADED};
use windows_core::HRESULT;

const SYNC_ROOT_MANAGER_PATH: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager";
const DESKTOP_NAMESPACE_PATH: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace";

type CfUnregisterSyncRootFn = unsafe extern "system" fn(PCWSTR) -> HRESULT;

struct OwnedKey(HKEY);

impl Drop for OwnedKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

struct CldApi {
    module: HMODULE,
    unregister: CfUnregisterSyncRootFn,
}

impl CldApi {
    fn load() -> Option<Self> {
        let dll_name = to_wide("cldapi.dll");
        let module = unsafe { LoadLibraryW(PCWSTR(dll_name.as_ptr())) }.ok()?;
        let proc_addr = unsafe { GetProcAddress(module, windows::core::s!("CfUnregisterSyncRoot")) };
        match proc_addr {
            Some(f) => {
                let unregister: CfUnregisterSyncRootFn = unsafe { std::mem::transmute(f) };
                Some(Self { module, unregister })
            }
            None => {
                unsafe {
                    let _ = FreeLibrary(module);
                }
                None
            }
        }
    }

    fn unregister_sync_root(&self, path: &str) -> HRESULT {
        if path.contains('\0') {
            return HRESULT(0x80070057u32 as i32); // E_INVALIDARG
        }
        let wide = to_wide(path);
        unsafe { (self.unregister)(PCWSTR(wide.as_ptr())) }
    }
}

impl Drop for CldApi {
    fn drop(&mut self) {
        if !self.module.is_invalid() {
            unsafe {
                let _ = FreeLibrary(self.module);
            }
        }
    }
}

struct WinRtScope(bool);

impl WinRtScope {
    fn init() -> Self {
        let ok = unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.is_ok();
        Self(ok)
    }
}

impl Drop for WinRtScope {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                RoUninitialize();
            }
        }
    }
}

#[derive(Clone, Copy)]
enum RootHive {
    Hklm,
    Hkcu,
    Hku,
}

impl RootHive {
    fn handle(self) -> HKEY {
        match self {
            RootHive::Hklm => HKEY_LOCAL_MACHINE,
            RootHive::Hkcu => HKEY_CURRENT_USER,
            RootHive::Hku => HKEY_USERS,
        }
    }

    fn label(self) -> &'static str {
        match self {
            RootHive::Hklm => "HKLM",
            RootHive::Hkcu => "HKCU",
            RootHive::Hku => "HKU",
        }
    }
}

#[derive(Clone)]
struct RegTarget {
    hive: RootHive,
    parent_path: String,
    key_name: String,
}

impl RegTarget {
    fn full_display(&self) -> String {
        if self.parent_path.is_empty() {
            format!("{}\\{}", self.hive.label(), self.key_name)
        } else {
            format!("{}\\{}\\{}", self.hive.label(), self.parent_path, self.key_name)
        }
    }
}

struct SyncRootMatch {
    target: RegTarget,
    sync_root_id: String,
    paths: Vec<String>,
}

struct ClsidRoot {
    hive: RootHive,
    subpath: String,
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn open_key(root: HKEY, subkey: &str, access: u32) -> Result<OwnedKey, WIN32_ERROR> {
    let wide = to_wide(subkey);
    let mut out = HKEY::default();
    let err = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(wide.as_ptr()),
            0,
            windows::Win32::System::Registry::REG_SAM_FLAGS(access),
            &mut out,
        )
    };
    if err.is_ok() {
        Ok(OwnedKey(out))
    } else {
        Err(err)
    }
}

fn enum_subkeys(key: HKEY) -> Vec<String> {
    let mut names = Vec::new();
    let mut idx = 0u32;
    let mut buf = vec![0u16; 512];
    loop {
        let mut len = buf.len() as u32;
        let err = unsafe {
            RegEnumKeyExW(
                key,
                idx,
                windows::core::PWSTR(buf.as_mut_ptr()),
                &mut len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            )
        };
        if err == ERROR_NO_MORE_ITEMS {
            break;
        }
        if err == ERROR_MORE_DATA {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if err.is_ok() {
            names.push(String::from_utf16_lossy(&buf[..len as usize]));
            idx += 1;
        } else {
            break;
        }
    }
    names
}

fn utf16_le_bytes_to_words(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect()
}

fn read_string_value(key: HKEY, value_name: Option<&str>) -> Option<String> {
    let wide_name = value_name.map(to_wide);
    let name_ptr = wide_name
        .as_ref()
        .map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr()));
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut byte_len = 0u32;
    let err = unsafe { RegQueryValueExW(key, name_ptr, None, Some(&mut reg_type), None, Some(&mut byte_len)) };
    if err.is_err() || byte_len == 0 {
        return None;
    }
    if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
        return None;
    }
    let mut buf = vec![0u8; byte_len as usize];
    let err = unsafe {
        RegQueryValueExW(
            key,
            name_ptr,
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr()),
            Some(&mut byte_len),
        )
    };
    if err.is_err() {
        return None;
    }
    let words = utf16_le_bytes_to_words(&buf[..byte_len as usize]);
    let parsed = parse_utf16_sz(&words);
    if parsed.is_empty() {
        None
    } else {
        Some(parsed)
    }
}

fn read_paths_value(key: HKEY, value_name: &str) -> Vec<String> {
    let wide_name = to_wide(value_name);
    let mut reg_type = REG_VALUE_TYPE::default();
    let mut byte_len = 0u32;
    let err = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut reg_type),
            None,
            Some(&mut byte_len),
        )
    };
    if err.is_err() || byte_len == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; byte_len as usize];
    let err = unsafe {
        RegQueryValueExW(
            key,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut reg_type),
            Some(buf.as_mut_ptr()),
            Some(&mut byte_len),
        )
    };
    if err.is_err() {
        return Vec::new();
    }
    let words = utf16_le_bytes_to_words(&buf[..byte_len as usize]);
    if reg_type == REG_MULTI_SZ {
        parse_multi_sz(&words)
    } else if reg_type == REG_SZ || reg_type == REG_EXPAND_SZ {
        let s = parse_utf16_sz(&words);
        if s.is_empty() {
            Vec::new()
        } else {
            vec![s]
        }
    } else {
        Vec::new()
    }
}

fn collect_sync_root_metadata(sync_key: HKEY) -> SyncRootMetadata {
    let mut meta = SyncRootMetadata {
        display_name: read_string_value(sync_key, Some("DisplayNameResource")),
        aumid: read_string_value(sync_key, Some("AUMID")),
        icon_resource: read_string_value(sync_key, Some("IconResource")),
        namespace_clsid: read_string_value(sync_key, Some("NamespaceCLSID")),
        provider_id: read_string_value(sync_key, Some("ProviderId")),
        paths: Vec::new(),
    };

    let mut seen_paths = HashSet::new();
    let mut push_path = |p: String| {
        let trimmed = p.trim().to_string();
        if !trimmed.is_empty() && seen_paths.insert(trimmed.to_ascii_lowercase()) {
            meta.paths.push(trimmed);
        }
    };

    for p in read_paths_value(sync_key, "UserSyncRootPath") {
        push_path(p);
    }
    for p in read_paths_value(sync_key, "UserSyncRoots") {
        push_path(p);
    }

    // Windows also stores per-user sync root paths under subkeys (e.g. UserSyncRoots\<SID> or <SID>).
    for sub in enum_subkeys(sync_key) {
        if let Ok(sub_key) = open_key(sync_key, &sub, KEY_READ.0) {
            for p in read_paths_value(sub_key.0, "UserSyncRootPath") {
                push_path(p);
            }
            for p in read_paths_value(sub_key.0, "UserSyncRoots") {
                push_path(p);
            }
            if sub.eq_ignore_ascii_case("UserSyncRoots") {
                for sid in enum_subkeys(sub_key.0) {
                    if let Ok(sid_key) = open_key(sub_key.0, &sid, KEY_READ.0) {
                        for p in read_paths_value(sid_key.0, "UserSyncRootPath") {
                            push_path(p);
                        }
                        if let Some(def_val) = read_string_value(sid_key.0, None) {
                            push_path(def_val);
                        }
                    }
                }
            }
        }
    }

    meta
}

fn hku_user_sids() -> Vec<String> {
    let mut out = Vec::new();
    for name in enum_subkeys(HKEY_USERS) {
        if name.ends_with("_Classes") {
            continue;
        }
        out.push(name);
    }
    out
}

fn delete_registry_subkey(target: &RegTarget, tag: &str, open_err_prefix: &str, ok_prefix: &str) {
    match open_key(target.hive.handle(), &target.parent_path, KEY_WRITE.0) {
        Ok(parent) => {
            let wide_child = to_wide(&target.key_name);
            let err = unsafe { RegDeleteTreeW(parent.0, PCWSTR(wide_child.as_ptr())) };
            if err.is_ok() {
                println!("{ok_prefix} {}", target.full_display());
            } else if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
                println!("[{tag}] Already absent: {}", target.full_display());
            } else if err == ERROR_ACCESS_DENIED {
                println!("{open_err_prefix} {} (access denied)", target.full_display());
            } else {
                println!("[{tag}] Delete failed ({}): {}", err.0, target.full_display());
            }
        }
        Err(err) if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND => {}
        Err(err) => {
            println!("{open_err_prefix} {} (err={})", target.full_display(), err.0);
        }
    }
}

fn log_cf_unregister_result(path: &str, hr: HRESULT) {
    let code = hr.0 as u32;
    if hr.is_ok() {
        println!("[CfUnregister] OK: {path}");
    } else if code == 0x80070005 {
        println!("[CfUnregister] Access denied, will rely on registry cleanup: {path}");
    } else if matches!(code, 0x80070002 | 0x80070003 | 0x80070490 | 0x80071126 | 0x80070177) {
        println!("[CfUnregister] Already absent: {path} (0x{code:08x})");
    } else if matches!(code, 0x80070057 | 0x8007007B) {
        println!("[CfUnregister] Bad path string: {path} (0x{code:08x})");
    } else {
        println!("[CfUnregister] Failed: {path} (0x{code:08x})");
    }
}

fn log_winrt_unregister_result(sync_root_id: &str, hr: HRESULT) {
    let code = hr.0 as u32;
    if hr.is_ok() {
        println!("[WinRT Unregister] OK: {sync_root_id}");
    } else if code == 0x80070005 {
        println!("[WinRT Unregister] Access denied, will rely on registry cleanup: {sync_root_id}");
    } else if matches!(code, 0x80070490 | 0x80070002 | 0x80070003) {
        println!("[WinRT Unregister] Already absent: {sync_root_id}");
    } else {
        println!("[WinRT Unregister] Failed: {sync_root_id} (0x{code:08x})");
    }
}

fn discover_sync_roots(
    task_ids: &mut HashSet<String>,
    matched_clsids: &mut HashSet<String>,
) -> Vec<SyncRootMatch> {
    let mut results = Vec::new();
    let mut parents: Vec<(RootHive, String)> = vec![
        (RootHive::Hklm, SYNC_ROOT_MANAGER_PATH.to_string()),
        (RootHive::Hkcu, SYNC_ROOT_MANAGER_PATH.to_string()),
    ];
    for sid in hku_user_sids() {
        parents.push((RootHive::Hku, format!(r"{sid}\{SYNC_ROOT_MANAGER_PATH}")));
    }

    for (hive, parent_path) in parents {
        let Ok(manager_key) = open_key(hive.handle(), &parent_path, KEY_READ.0) else {
            continue;
        };
        for sync_root_id in enum_subkeys(manager_key.0) {
            let Ok(sub_key) = open_key(manager_key.0, &sync_root_id, KEY_READ.0) else {
                continue;
            };
            let meta = collect_sync_root_metadata(sub_key.0);
            if matches_sync_root(&sync_root_id, &meta) {
                extract_task_ids(&sync_root_id, task_ids);
                if let Some(clsid) = meta.namespace_clsid.as_deref() {
                    let norm = canonical_clsid(clsid);
                    if !norm.is_empty() {
                        matched_clsids.insert(norm);
                    }
                }
                results.push(SyncRootMatch {
                    target: RegTarget {
                        hive,
                        parent_path: parent_path.clone(),
                        key_name: sync_root_id.clone(),
                    },
                    sync_root_id,
                    paths: meta.paths,
                });
            }
        }
    }

    results
}

fn discover_winrt_sync_roots(task_ids: &mut HashSet<String>) -> Vec<(String, Option<String>)> {
    let mut found = Vec::new();
    let Ok(roots) = StorageProviderSyncRootManager::GetCurrentSyncRoots() else {
        return found;
    };
    let count = roots.Size().unwrap_or(0);
    for idx in 0..count {
        let Ok(info) = roots.GetAt(idx) else {
            continue;
        };
        let id = info.Id().map(|s| s.to_string_lossy()).unwrap_or_default();
        let display_name = info
            .DisplayNameResource()
            .ok()
            .map(|s| s.to_string_lossy());
        let icon_resource = info.IconResource().ok().map(|s| s.to_string_lossy());
        let provider_id = info.ProviderId().ok().map(|g| format!("{g:?}"));
        let path = info
            .Path()
            .ok()
            .and_then(|folder| folder.Path().ok())
            .map(|p| p.to_string_lossy())
            .filter(|p| !p.is_empty());

        let meta = SyncRootMetadata {
            display_name,
            icon_resource,
            provider_id: provider_id
                .as_deref()
                .filter(|g| normalize_guid(g).eq_ignore_ascii_case(PROVIDER_GUID_STR))
                .map(str::to_string),
            ..Default::default()
        };

        if matches_sync_root(&id, &meta) {
            extract_task_ids(&id, task_ids);
            found.push((id, path));
        }
    }
    found
}

fn discover_desktop_namespaces(matched_clsids: &mut HashSet<String>) -> Vec<RegTarget> {
    let mut parents: Vec<(RootHive, String)> = vec![
        (RootHive::Hklm, DESKTOP_NAMESPACE_PATH.to_string()),
        (RootHive::Hkcu, DESKTOP_NAMESPACE_PATH.to_string()),
    ];
    for sid in hku_user_sids() {
        parents.push((RootHive::Hku, format!(r"{sid}\{DESKTOP_NAMESPACE_PATH}")));
    }

    let mut matched = Vec::new();
    for (hive, parent_path) in parents {
        let Ok(ns_key) = open_key(hive.handle(), &parent_path, KEY_READ.0) else {
            continue;
        };
        for clsid_raw in enum_subkeys(ns_key.0) {
            let Ok(entry_key) = open_key(ns_key.0, &clsid_raw, KEY_READ.0) else {
                continue;
            };
            let def_name = read_string_value(entry_key.0, None);
            let norm = canonical_clsid(&clsid_raw);
            let is_match = def_name.as_deref().is_some_and(matches_brand_display_name)
                || (!norm.is_empty() && matched_clsids.contains(&norm));
            if is_match {
                if !norm.is_empty() {
                    matched_clsids.insert(norm);
                }
                matched.push(RegTarget {
                    hive,
                    parent_path: parent_path.clone(),
                    key_name: clsid_raw,
                });
            }
        }
    }
    matched
}

fn build_clsid_roots() -> Vec<ClsidRoot> {
    let mut roots = vec![
        ClsidRoot {
            hive: RootHive::Hklm,
            subpath: r"Software\Classes\CLSID".to_string(),
        },
        ClsidRoot {
            hive: RootHive::Hklm,
            subpath: r"Software\Classes\WOW6432Node\CLSID".to_string(),
        },
        ClsidRoot {
            hive: RootHive::Hkcu,
            subpath: r"Software\Classes\CLSID".to_string(),
        },
        ClsidRoot {
            hive: RootHive::Hkcu,
            subpath: r"Software\Classes\WOW6432Node\CLSID".to_string(),
        },
    ];
    for sub in enum_subkeys(HKEY_USERS) {
        if sub.ends_with("_Classes") {
            roots.push(ClsidRoot {
                hive: RootHive::Hku,
                subpath: format!(r"{sub}\CLSID"),
            });
            roots.push(ClsidRoot {
                hive: RootHive::Hku,
                subpath: format!(r"{sub}\WOW6432Node\CLSID"),
            });
        }
    }
    roots
}

fn discover_clsids(matched_clsids: &mut HashSet<String>) -> Vec<RegTarget> {
    let mut matched = Vec::new();
    for root in build_clsid_roots() {
        let Ok(clsid_root) = open_key(root.hive.handle(), &root.subpath, KEY_READ.0) else {
            continue;
        };
        for clsid_raw in enum_subkeys(clsid_root.0) {
            let Ok(entry_key) = open_key(clsid_root.0, &clsid_raw, KEY_READ.0) else {
                continue;
            };
            let def_name = read_string_value(entry_key.0, None);
            let default_icon = open_key(entry_key.0, "DefaultIcon", KEY_READ.0)
                .ok()
                .and_then(|k| read_string_value(k.0, None));
            let norm = canonical_clsid(&clsid_raw);

            let is_match = default_icon
                .as_deref()
                .is_some_and(matches_brand_icon_resource)
                || def_name.as_deref().is_some_and(matches_brand_display_name)
                || (!norm.is_empty() && matched_clsids.contains(&norm));

            if is_match {
                if !norm.is_empty() {
                    matched_clsids.insert(norm);
                }
                matched.push(RegTarget {
                    hive: root.hive,
                    parent_path: root.subpath.clone(),
                    key_name: clsid_raw,
                });
            }
        }
    }
    matched
}

fn discover_index_dirs(task_ids: &HashSet<String>) -> Result<Vec<PathBuf>, &'static str> {
    let Ok(appdata) = std::env::var("APPDATA") else {
        return Err("missing_appdata");
    };
    if task_ids.is_empty() {
        return Err("no_task_ids");
    }
    let mut dirs = Vec::new();
    for folder in APPDATA_FOLDERS {
        let base = PathBuf::from(&appdata).join(folder);
        for task_id in task_ids {
            let candidate = base.join(format!("file_index_task_{task_id}"));
            if candidate.exists() {
                dirs.push(candidate);
            }
        }
    }
    Ok(dirs)
}

fn run_status() -> ExitCode {
    let _winrt = WinRtScope::init();
    let mut task_ids = HashSet::new();
    let mut matched_clsids = HashSet::new();

    let winrt_roots = discover_winrt_sync_roots(&mut task_ids);
    let sync_roots = discover_sync_roots(&mut task_ids, &mut matched_clsids);
    let _ = discover_clsids(&mut matched_clsids);
    let ns_entries = discover_desktop_namespaces(&mut matched_clsids);
    let clsid_entries = discover_clsids(&mut matched_clsids);

    println!("[Status] WinRT SyncRoots: {}", winrt_roots.len());
    for (id, path) in &winrt_roots {
        println!("  - {id} (path: {})", path.as_deref().unwrap_or("<none>"));
    }
    println!("[Status] Registry SyncRoots: {}", sync_roots.len());
    for sr in &sync_roots {
        println!(
            "  - {} (paths: {:?})",
            sr.target.full_display(),
            sr.paths
        );
    }
    println!("[Status] Desktop\\NameSpace entries: {}", ns_entries.len());
    for ns in &ns_entries {
        println!("  - {}", ns.full_display());
    }
    println!("[Status] CLSID entries: {}", clsid_entries.len());
    for clsid in &clsid_entries {
        println!("  - {}", clsid.full_display());
    }
    match discover_index_dirs(&task_ids) {
        Ok(dirs) => {
            println!("[Status] Task index dirs: {}", dirs.len());
            for dir in dirs {
                println!("  - {}", dir.display());
            }
        }
        Err("missing_appdata") => println!("[IndexDir] APPDATA not found, skipping."),
        Err(_) => println!("[IndexDir] No provider task ids found, skipping."),
    }

    ExitCode::SUCCESS
}

fn run_uninstall() -> ExitCode {
    let _winrt = WinRtScope::init();
    let cldapi = CldApi::load();
    if cldapi.is_none() {
        println!("[WARN] cldapi.dll not available, will only use WinRT and registry cleanup.");
    }

    let mut task_ids = HashSet::new();
    let mut matched_clsids = HashSet::new();

    let winrt_roots = discover_winrt_sync_roots(&mut task_ids);
    let sync_roots = discover_sync_roots(&mut task_ids, &mut matched_clsids);

    // Track which IDs/paths have already been unregistered to avoid duplicate work.
    let mut seen_winrt_ids = HashSet::new();
    let mut seen_paths = HashSet::new();

    // 1. Registry-discovered SyncRoots: CfUnregisterSyncRoot -> WinRT Unregister -> RegDeleteTreeW.
    for sr in &sync_roots {
        if sr.paths.is_empty() {
            println!("[CfUnregister] No sync root path found, skipping: {}", sr.sync_root_id);
        } else if let Some(ref api) = cldapi {
            for path in &sr.paths {
                if seen_paths.insert(path.to_ascii_lowercase()) {
                    let hr = api.unregister_sync_root(path);
                    log_cf_unregister_result(path, hr);
                }
            }
        }

        if seen_winrt_ids.insert(sr.sync_root_id.clone()) {
            let hstr = HSTRING::from(&sr.sync_root_id);
            let hr = match StorageProviderSyncRootManager::Unregister(&hstr) {
                Ok(()) => HRESULT(0),
                Err(e) => e.code(),
            };
            log_winrt_unregister_result(&sr.sync_root_id, hr);
        }

        delete_registry_subkey(
            &sr.target,
            "Registry",
            "[Registry] Cannot open SyncRootManager for write:",
            "[Registry] Deleted sync root key:",
        );
    }

    // 1b. Any remaining WinRT-only sync roots not present in enumerated registry branches.
    for (id, path_opt) in &winrt_roots {
        if let (Some(api), Some(path)) = (&cldapi, path_opt) {
            if seen_paths.insert(path.to_ascii_lowercase()) {
                let hr = api.unregister_sync_root(path);
                log_cf_unregister_result(path, hr);
            }
        }
        if seen_winrt_ids.insert(id.clone()) {
            let hstr = HSTRING::from(id);
            let hr = match StorageProviderSyncRootManager::Unregister(&hstr) {
                Ok(()) => HRESULT(0),
                Err(e) => e.code(),
            };
            log_winrt_unregister_result(id, hr);
        }
    }

    // 2 & 3. Cross-propagate matched CLSIDs between Desktop\NameSpace and Classes\CLSID.
    let _ = discover_clsids(&mut matched_clsids);
    let ns_entries = discover_desktop_namespaces(&mut matched_clsids);
    let clsid_entries = discover_clsids(&mut matched_clsids);

    for ns in &ns_entries {
        delete_registry_subkey(
            ns,
            "NameSpace",
            "[NameSpace] Cannot open for write:",
            "[NameSpace] Deleted:",
        );
    }

    for clsid in &clsid_entries {
        delete_registry_subkey(
            clsid,
            "CLSID",
            "[CLSID] Cannot open for write:",
            "[CLSID] Deleted:",
        );
    }

    // 4. Clean %APPDATA% task index directories.
    match discover_index_dirs(&task_ids) {
        Ok(dirs) => {
            for dir in dirs {
                match std::fs::remove_dir_all(&dir) {
                    Ok(()) => println!("[IndexDir] Deleted: {}", dir.display()),
                    Err(err) => println!("[IndexDir] Failed: {} ({err})", dir.display()),
                }
            }
        }
        Err("missing_appdata") => println!("[IndexDir] APPDATA not found, skipping."),
        Err(_) => println!("[IndexDir] No provider task ids found, skipping."),
    }

    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    match parse_cli_args(std::env::args()) {
        CliMode::Uninstall => run_uninstall(),
        CliMode::Status => run_status(),
        CliMode::MissingGuard => {
            eprintln!("[Guard] Missing required invoke flag '--from-uninstall', refuse to run.");
            ExitCode::from(1)
        }
    }
}
