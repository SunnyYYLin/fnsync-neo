//! SyncRoot WinRT registration (`04` §2.1-§2.2), CFAPI policy construction,
//! Explorer `Desktop\NameSpace` / `CLSID` integration, and multi-layer cleanup (`04` §2.3).

use std::path::{Path, PathBuf};

use fnsync_proto::{
    FALLBACK_AUMID, PROVIDER_ICON_REL_PATH, PROVIDER_ID_BYTES, PROVIDER_ID_STR, PROVIDER_VERSION,
    SYNC_ROOT_CONTEXT, SYNC_ROOT_IN_SYNC_POLICY,
};
use windows::core::{Interface, GUID, HSTRING, PCWSTR};
use windows::Storage::Provider::{
    StorageProviderHardlinkPolicy, StorageProviderHydrationPolicy,
    StorageProviderHydrationPolicyModifier, StorageProviderInSyncPolicy,
    StorageProviderPopulationPolicy, StorageProviderSyncRootInfo,
    StorageProviderSyncRootManager,
};
use windows::Storage::{IStorageFolder, StorageFolder};
use windows::Storage::Streams::{DataWriter, IBuffer};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, RPC_E_CHANGED_MODE};
use windows::Win32::Storage::CloudFilters::{
    CF_HARDLINK_POLICY_NONE, CF_HYDRATION_POLICY, CF_HYDRATION_POLICY_FULL,
    CF_HYDRATION_POLICY_MODIFIER_NONE, CF_INSYNC_POLICY, CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT,
    CF_POPULATION_POLICY, CF_POPULATION_POLICY_FULL, CF_POPULATION_POLICY_MODIFIER_NONE,
    CF_SYNC_POLICIES, CF_SYNC_REGISTRATION,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ,
    KEY_WRITE, REG_DWORD, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, REG_SZ,
    REG_VALUE_TYPE,
};
use windows::Win32::System::WinRT::{RoInitialize, RoUninitialize, RO_INIT_MULTITHREADED};

use crate::cldapi::CldApi;
use crate::error::{CfError, CfResult};
use crate::shell_notify::{notify_assoc_changed, str_to_wide_null};

const SYNC_ROOT_MANAGER_KEY: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager";
const DESKTOP_NAMESPACE_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace";
const ACTIVATABLE_PACKAGES_KEY: &str = r"Software\Classes\ActivatableClasses\Package";
const REPO_PACKAGES_KEY: &str =
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
const PRODUCTION_PACKAGE_PREFIX: &str = "com.fn-sync-client.app";

/// Returns the canonical FnSync `ProviderId` [`GUID`] (`{9f8c2d6e-7b4a-4c5f-9e3b-7a449112582f}`).
pub fn fn_sync_provider_guid() -> GUID {
    let guid = GUID::from_u128(0x9f8c2d6e_7b4a_4c5f_9e3b_7a449112582f);
    debug_assert_eq!(
        unsafe { std::mem::transmute::<GUID, [u8; 16]>(guid) },
        PROVIDER_ID_BYTES
    );
    guid
}

/// Configuration for registering a FnSync Windows Cloud Files SyncRoot (`04` §2.2).
#[derive(Clone, Debug)]
pub struct SyncRootConfig {
    /// Unique SyncRoot identifier (e.g. `tieren.SyncFile-<user>-<addr>` or test ID).
    pub sync_root_id: String,
    /// Display name shown in File Explorer's navigation pane.
    pub display_name: String,
    /// Absolute path to an existing local synchronization directory.
    pub sync_root_path: PathBuf,
    /// Optional explicit path to `.ico` resource (defaults to `<exe_dir>\assets\provider.ico`).
    pub icon_path: Option<PathBuf>,
    /// Provider GUID (defaults to `{9f8c2d6e-7b4a-4c5f-9e3b-7a449112582f}`).
    pub provider_id: GUID,
    /// Provider display name (`CF_SYNC_REGISTRATION::ProviderName`, defaults to `"FnSync"`).
    pub provider_name: String,
    /// Provider version (`"1.0.0"`).
    pub version: String,
    /// SyncRoot context bytes (`b"FnSync State"`).
    pub context: Vec<u8>,
    /// MSIX package family prefix checked before writing fallback `AUMID`.
    pub package_family_prefix: String,
    /// Configurable fallback `AUMID` written when no matching MSIX package is registered.
    ///
    /// Supports both production [`FALLBACK_AUMID`] and isolated test AUMIDs.
    pub fallback_aumid: String,
    /// Optional explicit `AUMID` that, when set, is always written regardless of MSIX prefix checks.
    pub explicit_aumid: Option<String>,
    /// Optional Explorer navigation-pane CLSID (`{...}`) to register under `Desktop\NameSpace` and `Classes\CLSID`.
    pub explorer_clsid: Option<String>,
    /// `StorageProviderSyncRootInfo::AllowPinning` (`true`).
    pub allow_pinning: bool,
    /// `StorageProviderHydrationPolicy` (`2` = `Full`).
    pub hydration_policy: i32,
    /// `StorageProviderHydrationPolicyModifier` (`0` = `None`).
    pub hydration_modifier: u32,
    /// `StorageProviderPopulationPolicy` (`2` = `AlwaysFull`).
    pub population_policy: i32,
    /// `StorageProviderInSyncPolicy` (`0x11` = `FileCreationTime | DirectoryCreationTime`).
    pub in_sync_policy: u32,
    /// `StorageProviderHardlinkPolicy` (`0` = `None`).
    pub hardlink_policy: u32,
    /// `StorageProviderSyncRootInfo::ShowSiblingsAsGroup` (`false`).
    pub show_siblings_as_group: bool,
}

impl SyncRootConfig {
    /// Creates a [`SyncRootConfig`] pre-populated with all verified FnSync defaults (`04` §2.1-§2.2).
    pub fn new(
        sync_root_id: impl Into<String>,
        display_name: impl Into<String>,
        sync_root_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            sync_root_id: sync_root_id.into(),
            display_name: display_name.into(),
            sync_root_path: sync_root_path.into(),
            icon_path: None,
            provider_id: fn_sync_provider_guid(),
            provider_name: "FnSync".to_string(),
            version: PROVIDER_VERSION.to_string(),
            context: SYNC_ROOT_CONTEXT.to_vec(),
            package_family_prefix: PRODUCTION_PACKAGE_PREFIX.to_string(),
            fallback_aumid: FALLBACK_AUMID.to_string(),
            explicit_aumid: None,
            explorer_clsid: None,
            allow_pinning: true,
            hydration_policy: StorageProviderHydrationPolicy::Full.0,
            hydration_modifier: StorageProviderHydrationPolicyModifier::None.0,
            population_policy: StorageProviderPopulationPolicy::AlwaysFull.0,
            in_sync_policy: SYNC_ROOT_IN_SYNC_POLICY,
            hardlink_policy: StorageProviderHardlinkPolicy::None.0,
            show_siblings_as_group: false,
        }
    }

    /// Validates preconditions (`04` §2.2 step 1).
    pub fn validate(&self) -> CfResult<()> {
        if self.sync_root_id.trim().is_empty() {
            return Err(CfError::InvalidArgument(
                "Sync root ID cannot be empty.".to_string(),
            ));
        }
        if self.display_name.trim().is_empty() {
            return Err(CfError::InvalidArgument(
                "Display name cannot be empty.".to_string(),
            ));
        }
        if !self.sync_root_path.is_absolute() {
            return Err(CfError::InvalidArgument(
                "Sync root path must be an absolute path.".to_string(),
            ));
        }
        if !self.sync_root_path.exists() {
            return Err(CfError::PathNotFound(
                self.sync_root_path.display().to_string(),
            ));
        }
        Ok(())
    }

    /// Resolves the icon resource path (`<exe_dir>\assets\provider.ico` when `icon_path` is `None`).
    pub fn resolved_icon_path(&self) -> PathBuf {
        if let Some(ref p) = self.icon_path {
            return normalize_win_separators(p);
        }
        let base = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(Path::to_path_buf));
        resolve_icon_path_from_base(base.as_deref())
    }
}

fn normalize_win_separators(path: &Path) -> PathBuf {
    PathBuf::from(path.to_string_lossy().replace('/', "\\"))
}

fn resolve_icon_path_from_base(base_dir: Option<&Path>) -> PathBuf {
    let mut path = base_dir.map(normalize_win_separators).unwrap_or_default();
    for segment in PROVIDER_ICON_REL_PATH
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
    {
        path.push(segment);
    }
    normalize_win_separators(&path)
}

/// Owned backing buffers for [`CF_SYNC_REGISTRATION`] and [`CF_SYNC_POLICIES`].
pub struct CfSyncRegistrationSpec {
    provider_name_w: Vec<u16>,
    provider_version_w: Vec<u16>,
    context: Vec<u8>,
    provider_id: GUID,
    in_sync_policy: u32,
    /// Populated `CF_SYNC_POLICIES` struct matching FnSync (`Hydration=Full`, `Population=Full`, `InSync=0x11`).
    pub policies: CF_SYNC_POLICIES,
}

impl CfSyncRegistrationSpec {
    /// Constructs a [`CF_SYNC_REGISTRATION`] whose pointers reference the owned buffers in `self`.
    pub fn registration(&self) -> CF_SYNC_REGISTRATION {
        CF_SYNC_REGISTRATION {
            StructSize: std::mem::size_of::<CF_SYNC_REGISTRATION>() as u32,
            ProviderName: PCWSTR(self.provider_name_w.as_ptr()),
            ProviderVersion: PCWSTR(self.provider_version_w.as_ptr()),
            SyncRootIdentity: if self.context.is_empty() {
                std::ptr::null()
            } else {
                self.context.as_ptr().cast()
            },
            SyncRootIdentityLength: self.context.len() as u32,
            FileIdentity: std::ptr::null(),
            FileIdentityLength: 0,
            ProviderId: self.provider_id,
        }
    }

    /// Returns the configured in-sync policy flags.
    pub const fn in_sync_policy(&self) -> u32 {
        self.in_sync_policy
    }
}

/// Builds exact [`CfSyncRegistrationSpec`] and [`CF_SYNC_POLICIES`] values from [`SyncRootConfig`].
pub fn build_cf_sync_registration(cfg: &SyncRootConfig) -> CfSyncRegistrationSpec {
    let provider_name_w = str_to_wide_null(&cfg.provider_name);
    let provider_version_w = str_to_wide_null(&cfg.version);
    let context = cfg.context.clone();

    let policies = CF_SYNC_POLICIES {
        StructSize: std::mem::size_of::<CF_SYNC_POLICIES>() as u32,
        Hydration: CF_HYDRATION_POLICY {
            Primary: CF_HYDRATION_POLICY_FULL,
            Modifier: CF_HYDRATION_POLICY_MODIFIER_NONE,
        },
        Population: CF_POPULATION_POLICY {
            Primary: CF_POPULATION_POLICY_FULL,
            Modifier: CF_POPULATION_POLICY_MODIFIER_NONE,
        },
        InSync: CF_INSYNC_POLICY(cfg.in_sync_policy),
        HardLink: CF_HARDLINK_POLICY_NONE,
        PlaceholderManagement: CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT,
    };

    CfSyncRegistrationSpec {
        provider_name_w,
        provider_version_w,
        context,
        provider_id: cfg.provider_id,
        in_sync_policy: cfg.in_sync_policy,
        policies,
    }
}

/// Result returned by [`register_sync_root`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisterResult {
    /// Whether the SyncRoot was newly registered on this folder (false when updating an existing matching registration).
    pub was_newly_registered: bool,
    /// Whether WinRT query verification succeeded (`false` is tolerated when elevated).
    pub verified_via_winrt: bool,
    /// Whether fallback `AUMID` was written to the registry.
    pub wrote_fallback_aumid: bool,
    /// Whether Explorer `Desktop\NameSpace` / `CLSID` keys were written.
    pub registered_explorer_clsid: bool,
}

struct WinRtApartment(bool);

impl WinRtApartment {
    fn enter() -> CfResult<Self> {
        match unsafe { RoInitialize(RO_INIT_MULTITHREADED) } {
            Ok(()) => Ok(Self(true)),
            Err(e) if e.code() == RPC_E_CHANGED_MODE => {
                // Already initialized on this thread (e.g. STA); reuse existing apartment.
                Ok(Self(false))
            }
            Err(e) => Err(CfError::from_windows_error("RoInitialize", e)),
        }
    }
}

impl Drop for WinRtApartment {
    fn drop(&mut self) {
        if self.0 {
            unsafe { RoUninitialize() };
        }
    }
}

fn run_in_mta<F, R>(f: F) -> CfResult<R>
where
    F: FnOnce() -> CfResult<R> + Send + 'static,
    R: Send + 'static,
{
    match unsafe { RoInitialize(RO_INIT_MULTITHREADED) } {
        Ok(()) => {
            let _guard = WinRtApartment(true);
            f()
        }
        Err(e) if e.code() == RPC_E_CHANGED_MODE => {
            let handle = std::thread::Builder::new()
                .name("fnsync-winrt-mta".to_string())
                .spawn(move || {
                    unsafe { RoInitialize(RO_INIT_MULTITHREADED) }
                        .map_err(|err| CfError::from_windows_error("RoInitialize(MTA)", err))?;
                    let _guard = WinRtApartment(true);
                    f()
                })?;
            handle
                .join()
                .map_err(|_| CfError::Delegate("WinRT MTA helper thread panicked".to_string()))?
        }
        Err(e) => Err(CfError::from_windows_error("RoInitialize", e)),
    }
}

struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

fn bytes_to_ibuffer(bytes: &[u8]) -> CfResult<IBuffer> {
    let writer = DataWriter::new().map_err(|e| CfError::from_windows_error("DataWriter::new", e))?;
    writer
        .WriteBytes(bytes)
        .map_err(|e| CfError::from_windows_error("DataWriter::WriteBytes", e))?;
    writer
        .DetachBuffer()
        .map_err(|e| CfError::from_windows_error("DataWriter::DetachBuffer", e))
}

fn package_full_name_matches_family(full_name: &str, family_name: &str) -> bool {
    let full = full_name.trim().to_ascii_lowercase();
    let family = family_name.trim().to_ascii_lowercase();
    if full.is_empty() || family.is_empty() {
        return false;
    }
    if let Some((pkg_name, pub_id)) = family.rsplit_once('_') {
        if !pkg_name.is_empty() && !pub_id.is_empty() {
            let prefix = format!("{pkg_name}_");
            let suffix = format!("_{pub_id}");
            return full.starts_with(&prefix) && full.ends_with(&suffix);
        }
    }
    full == family || full.starts_with(&format!("{family}_"))
}

fn any_installed_msix_package(mut predicate: impl FnMut(&str) -> bool) -> bool {
    for subkey in [ACTIVATABLE_PACKAGES_KEY, REPO_PACKAGES_KEY] {
        let wide = str_to_wide_null(subkey);
        let mut hkey = HKEY::default();
        let err = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(wide.as_ptr()), 0, KEY_READ, &mut hkey) };
        if err.is_err() {
            continue;
        }
        let _guard = OwnedRegKey(hkey);
        let mut idx = 0u32;
        let mut buf = vec![0u16; 512];
        loop {
            let mut len = buf.len() as u32;
            let enum_err = unsafe {
                RegEnumKeyExW(
                    hkey,
                    idx,
                    windows::core::PWSTR(buf.as_mut_ptr()),
                    &mut len,
                    None,
                    windows::core::PWSTR::null(),
                    None,
                    None,
                )
            };
            if enum_err == ERROR_NO_MORE_ITEMS {
                break;
            }
            if enum_err.is_ok() {
                let name = String::from_utf16_lossy(&buf[..len as usize]);
                if predicate(&name) {
                    return true;
                }
                idx += 1;
            } else {
                break;
            }
        }
    }
    false
}

fn has_msix_package_prefix(prefix: &str) -> bool {
    !prefix.is_empty() && any_installed_msix_package(|name| name.starts_with(prefix))
}

fn is_aumid_package_installed(aumid: &str) -> bool {
    let family = aumid.split('!').next().unwrap_or("").trim();
    !family.is_empty()
        && any_installed_msix_package(|name| package_full_name_matches_family(name, family))
}

fn reg_read_sz(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = str_to_wide_null(subkey);
    let mut hkey = HKEY::default();
    let open_err = unsafe { RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_READ, &mut hkey) };
    if open_err.is_err() {
        return None;
    }
    let _guard = OwnedRegKey(hkey);
    let name_w = str_to_wide_null(value_name);
    let mut val_type = REG_VALUE_TYPE::default();
    let mut byte_len = 0u32;
    let query_err = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(name_w.as_ptr()),
            None,
            Some(&mut val_type),
            None,
            Some(&mut byte_len),
        )
    };
    if query_err.is_err() || byte_len == 0 || (val_type != REG_SZ && val_type != REG_EXPAND_SZ) {
        return None;
    }
    let mut wide = vec![0u16; (byte_len as usize).div_ceil(2)];
    let mut actual_bytes = (wide.len() * std::mem::size_of::<u16>()) as u32;
    let read_err = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(name_w.as_ptr()),
            None,
            Some(&mut val_type),
            Some(wide.as_mut_ptr().cast::<u8>()),
            Some(&mut actual_bytes),
        )
    };
    if read_err.is_err() {
        return None;
    }
    let u16_len = (actual_bytes as usize / 2).min(wide.len());
    let text = String::from_utf16_lossy(&wide[..u16_len]);
    Some(text.trim_end_matches('\0').to_string())
}

fn reg_delete_value_if_present(root: HKEY, subkey: &str, value_name: &str) {
    let subkey_w = str_to_wide_null(subkey);
    let mut hkey = HKEY::default();
    let open_err =
        unsafe { RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_WRITE, &mut hkey) };
    if open_err.is_err() {
        return;
    }
    let _guard = OwnedRegKey(hkey);
    let name_w = str_to_wide_null(value_name);
    let del_err = unsafe { RegDeleteValueW(hkey, PCWSTR(name_w.as_ptr())) };
    if del_err != ERROR_FILE_NOT_FOUND && del_err != ERROR_PATH_NOT_FOUND {
        let _ = del_err;
    }
}

fn sanitize_stale_aumid(sync_root_id: &str) {
    let key_path = format!(r"{SYNC_ROOT_MANAGER_KEY}\{sync_root_id}");
    for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
        if let Some(existing) = reg_read_sz(root, &key_path, "AUMID") {
            if !is_aumid_package_installed(&existing) {
                reg_delete_value_if_present(root, &key_path, "AUMID");
            }
        }
    }
}

fn reg_create_and_set_sz(
    root: HKEY,
    subkey: &str,
    value_name: Option<&str>,
    value_data: &str,
) -> CfResult<()> {
    let subkey_w = str_to_wide_null(subkey);
    let mut hkey = HKEY::default();
    let err = unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
    };
    if err.is_err() {
        return Err(CfError::from_win32("RegCreateKeyExW", err));
    }
    let _guard = OwnedRegKey(hkey);
    let name_w = value_name.map(str_to_wide_null);
    let data_w = str_to_wide_null(value_data);
    let byte_slice = unsafe {
        std::slice::from_raw_parts(data_w.as_ptr().cast::<u8>(), data_w.len() * std::mem::size_of::<u16>())
    };
    let set_err = unsafe {
        RegSetValueExW(
            hkey,
            name_w.as_ref().map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr())),
            0,
            REG_SZ,
            Some(byte_slice),
        )
    };
    if set_err.is_err() {
        return Err(CfError::from_win32("RegSetValueExW", set_err));
    }
    Ok(())
}

fn reg_set_dword(root: HKEY, subkey: &str, value_name: &str, value: u32) -> CfResult<()> {
    let subkey_w = str_to_wide_null(subkey);
    let mut hkey = HKEY::default();
    let err = unsafe {
        RegCreateKeyExW(
            root,
            PCWSTR(subkey_w.as_ptr()),
            0,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
    };
    if err.is_err() {
        return Err(CfError::from_win32("RegCreateKeyExW", err));
    }
    let _guard = OwnedRegKey(hkey);
    let name_w = str_to_wide_null(value_name);
    let bytes = value.to_le_bytes();
    let set_err = unsafe {
        RegSetValueExW(hkey, PCWSTR(name_w.as_ptr()), 0, REG_DWORD, Some(&bytes))
    };
    if set_err.is_err() {
        return Err(CfError::from_win32("RegSetValueExW", set_err));
    }
    Ok(())
}

fn write_fallback_aumid(sync_root_id: &str, aumid: &str) -> CfResult<()> {
    let key_path = format!(r"{SYNC_ROOT_MANAGER_KEY}\{sync_root_id}");
    if reg_create_and_set_sz(HKEY_LOCAL_MACHINE, &key_path, Some("AUMID"), aumid).is_ok() {
        return Ok(());
    }
    reg_create_and_set_sz(HKEY_CURRENT_USER, &key_path, Some("AUMID"), aumid)
}

fn register_explorer_namespace(
    clsid: &str,
    display_name: &str,
    icon_path: &Path,
) -> CfResult<()> {
    let clsid_key = format!(r"Software\Classes\CLSID\{clsid}");
    reg_create_and_set_sz(HKEY_CURRENT_USER, &clsid_key, None, display_name)?;
    reg_set_dword(
        HKEY_CURRENT_USER,
        &clsid_key,
        "System.IsPinnedToNameSpaceTree",
        1,
    )?;

    let icon_key = format!(r"{clsid_key}\DefaultIcon");
    let icon_val = format!("{},0", icon_path.to_string_lossy());
    reg_create_and_set_sz(HKEY_CURRENT_USER, &icon_key, None, &icon_val)?;

    let ns_key = format!(r"{DESKTOP_NAMESPACE_KEY}\{clsid}");
    reg_create_and_set_sz(HKEY_CURRENT_USER, &ns_key, None, display_name)?;
    notify_assoc_changed();
    Ok(())
}

/// Registers a Cloud Files SyncRoot via WinRT `StorageProviderSyncRootManager` (`04` §2.2).
pub fn register_sync_root(cfg: &SyncRootConfig) -> CfResult<RegisterResult> {
    cfg.validate()?;
    let cfg_owned = cfg.clone();
    run_in_mta(move || register_sync_root_in_mta(&cfg_owned))
}

fn register_sync_root_in_mta(cfg: &SyncRootConfig) -> CfResult<RegisterResult> {
    let icon_path = cfg.resolved_icon_path();
    let path_h = HSTRING::from(cfg.sync_root_path.to_string_lossy().as_ref());
    let folder = StorageFolder::GetFolderFromPathAsync(&path_h)
        .map_err(|e| CfError::from_windows_error("StorageFolder::GetFolderFromPathAsync", e))?
        .get()
        .map_err(|e| CfError::from_windows_error("StorageFolder::GetFolderFromPathAsync::get", e))?;

    let folder_iface: IStorageFolder = folder
        .cast()
        .map_err(|e| CfError::from_windows_error("StorageFolder::cast<IStorageFolder>", e))?;

    sanitize_stale_aumid(&cfg.sync_root_id);

    let mut already_registered = false;
    if let Ok(existing) = StorageProviderSyncRootManager::GetSyncRootInformationForFolder(&folder_iface) {
        if let Ok(existing_id_h) = existing.Id() {
            let existing_id = existing_id_h.to_string_lossy();
            if sync_root_id_conflicts(&existing_id, &cfg.sync_root_id) {
                return Err(CfError::InvalidArgument(format!(
                    "Sync root path '{}' is already registered under sync root '{}'",
                    cfg.sync_root_path.display(),
                    existing_id
                )));
            }
            already_registered = existing_id.eq_ignore_ascii_case(&cfg.sync_root_id);
        }
    }
    let was_newly_registered = !already_registered;

    let info = StorageProviderSyncRootInfo::new()
        .map_err(|e| CfError::from_windows_error("StorageProviderSyncRootInfo::new", e))?;

    info.SetId(&HSTRING::from(&cfg.sync_root_id))
        .map_err(|e| CfError::from_windows_error("SetId", e))?;
    info.SetPath(&folder_iface)
        .map_err(|e| CfError::from_windows_error("SetPath", e))?;
    info.SetDisplayNameResource(&HSTRING::from(&cfg.display_name))
        .map_err(|e| CfError::from_windows_error("SetDisplayNameResource", e))?;
    info.SetIconResource(&HSTRING::from(icon_path.to_string_lossy().as_ref()))
        .map_err(|e| CfError::from_windows_error("SetIconResource", e))?;
    info.SetProviderId(cfg.provider_id)
        .map_err(|e| CfError::from_windows_error("SetProviderId", e))?;
    info.SetVersion(&HSTRING::from(&cfg.version))
        .map_err(|e| CfError::from_windows_error("SetVersion", e))?;
    info.SetAllowPinning(cfg.allow_pinning)
        .map_err(|e| CfError::from_windows_error("SetAllowPinning", e))?;
    info.SetHydrationPolicy(StorageProviderHydrationPolicy(cfg.hydration_policy))
        .map_err(|e| CfError::from_windows_error("SetHydrationPolicy", e))?;
    info.SetHydrationPolicyModifier(StorageProviderHydrationPolicyModifier(
        cfg.hydration_modifier,
    ))
    .map_err(|e| CfError::from_windows_error("SetHydrationPolicyModifier", e))?;
    info.SetPopulationPolicy(StorageProviderPopulationPolicy(cfg.population_policy))
        .map_err(|e| CfError::from_windows_error("SetPopulationPolicy", e))?;
    info.SetInSyncPolicy(StorageProviderInSyncPolicy(cfg.in_sync_policy))
        .map_err(|e| CfError::from_windows_error("SetInSyncPolicy", e))?;
    info.SetShowSiblingsAsGroup(cfg.show_siblings_as_group)
        .map_err(|e| CfError::from_windows_error("SetShowSiblingsAsGroup", e))?;
    info.SetHardlinkPolicy(StorageProviderHardlinkPolicy(cfg.hardlink_policy))
        .map_err(|e| CfError::from_windows_error("SetHardlinkPolicy", e))?;

    if !cfg.context.is_empty() {
        let context_buf = bytes_to_ibuffer(&cfg.context)?;
        info.SetContext(&context_buf)
            .map_err(|e| CfError::from_windows_error("SetContext", e))?;
    }

    StorageProviderSyncRootManager::Register(&info)
        .map_err(|e| CfError::from_windows_error("StorageProviderSyncRootManager::Register", e))?;

    let wrote_fallback_aumid = if let Some(ref aumid) = cfg.explicit_aumid {
        if is_aumid_package_installed(aumid) {
            write_fallback_aumid(&cfg.sync_root_id, aumid)?;
            true
        } else {
            sanitize_stale_aumid(&cfg.sync_root_id);
            false
        }
    } else if !has_msix_package_prefix(&cfg.package_family_prefix)
        && is_aumid_package_installed(&cfg.fallback_aumid)
    {
        write_fallback_aumid(&cfg.sync_root_id, &cfg.fallback_aumid)?;
        true
    } else {
        sanitize_stale_aumid(&cfg.sync_root_id);
        false
    };

    let verified_via_winrt =
        StorageProviderSyncRootManager::GetSyncRootInformationForId(&HSTRING::from(&cfg.sync_root_id))
            .is_ok();

    let registered_explorer_clsid = if let Some(ref clsid) = cfg.explorer_clsid {
        register_explorer_namespace(clsid, &cfg.display_name, &icon_path)?;
        true
    } else {
        false
    };

    Ok(RegisterResult {
        was_newly_registered,
        verified_via_winrt,
        wrote_fallback_aumid,
        registered_explorer_clsid,
    })
}

fn delete_registry_tree_if_present(root: HKEY, parent: &str, child: &str) {
    let parent_w = str_to_wide_null(parent);
    let mut hkey = HKEY::default();
    let open_err = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(parent_w.as_ptr()),
            0,
            REG_SAM_FLAGS(KEY_WRITE.0),
            &mut hkey,
        )
    };
    if open_err.is_err() {
        return;
    }
    let _guard = OwnedRegKey(hkey);
    let child_w = str_to_wide_null(child);
    let del_err = unsafe { RegDeleteTreeW(hkey, PCWSTR(child_w.as_ptr())) };
    if del_err != ERROR_FILE_NOT_FOUND && del_err != ERROR_PATH_NOT_FOUND {
        let _ = del_err;
    }
}

/// Performs multi-layer SyncRoot unregistration and registry cleanup (`04` §2.3).
pub fn unregister_sync_root(
    cldapi: Option<&CldApi>,
    sync_root_id: Option<&str>,
    sync_root_path: Option<&Path>,
    explorer_clsid: Option<&str>,
) -> CfResult<()> {
    if let (Some(api), Some(path)) = (cldapi, sync_root_path) {
        let _ = api.unregister_sync_root(path);
    }

    if let Some(id) = sync_root_id {
        if let Ok(_winrt) = WinRtApartment::enter() {
            let _ = StorageProviderSyncRootManager::Unregister(&HSTRING::from(id));
        }
        delete_registry_tree_if_present(HKEY_CURRENT_USER, SYNC_ROOT_MANAGER_KEY, id);
        delete_registry_tree_if_present(HKEY_LOCAL_MACHINE, SYNC_ROOT_MANAGER_KEY, id);
    }

    if let Some(clsid) = explorer_clsid {
        for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
            delete_registry_tree_if_present(hive, DESKTOP_NAMESPACE_KEY, clsid);
            delete_registry_tree_if_present(hive, r"Software\Classes\CLSID", clsid);
            delete_registry_tree_if_present(hive, r"Software\Classes\WOW6432Node\CLSID", clsid);
        }
        notify_assoc_changed();
    }

    Ok(())
}

/// Verifies whether `PROVIDER_ID_STR` matches `fn_sync_provider_guid()`.
pub fn provider_id_string() -> &'static str {
    PROVIDER_ID_STR
}

fn sync_root_id_conflicts(existing_id: &str, target_id: &str) -> bool {
    let existing = existing_id.trim();
    let target = target_id.trim();
    !existing.is_empty() && !existing.eq_ignore_ascii_case(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_icon_path_uses_windows_backslashes() {
        let cfg = SyncRootConfig::new("FnSync!Task-1", "FnSync", r"C:\Sync");
        let resolved = cfg.resolved_icon_path();
        let text = resolved.to_string_lossy();
        assert!(
            !text.contains('/'),
            "resolved icon path should not contain forward slashes: {text}"
        );
        assert!(
            text.ends_with(r"\assets\provider.ico"),
            "unexpected resolved icon path suffix: {text}"
        );

        let from_base = resolve_icon_path_from_base(Some(Path::new("C:/Program Files/FnSync")));
        assert_eq!(
            from_base.to_string_lossy(),
            r"C:\Program Files\FnSync\assets\provider.ico"
        );

        let without_base = resolve_icon_path_from_base(None);
        assert_eq!(without_base.to_string_lossy(), r"assets\provider.ico");

        let mut custom = cfg;
        custom.icon_path = Some(PathBuf::from("D:/Custom/assets/provider.ico"));
        assert_eq!(
            custom.resolved_icon_path().to_string_lossy(),
            r"D:\Custom\assets\provider.ico"
        );
    }

    #[test]
    fn sync_root_id_conflict_detects_different_registration() {
        assert!(!sync_root_id_conflicts("FnSync!Task-3", "fnsync!task-3"));
        assert!(!sync_root_id_conflicts("", "FnSync!Task-4"));
        assert!(sync_root_id_conflicts("FnSync!Task-3", "FnSync!Task-4"));
    }

    #[test]
    fn package_full_name_matches_family_checks_name_and_publisher() {
        assert!(package_full_name_matches_family(
            "com.fn-sync-test.re_0.1.0.0_arm64__dmzm7r879bztj",
            "com.fn-sync-test.re_dmzm7r879bztj"
        ));
        assert!(package_full_name_matches_family(
            "COM.FN-SYNC-TEST.RE_0.1.0.0_ARM64__DMZM7R879BZTJ",
            "com.fn-sync-test.re_dmzm7r879bztj"
        ));
        assert!(!package_full_name_matches_family(
            "com.fn-sync-test.re_0.1.0.0_arm64__wrongpubid00",
            "com.fn-sync-test.re_dmzm7r879bztj"
        ));
        assert!(!package_full_name_matches_family(
            "com.other.app_0.1.0.0_arm64__dmzm7r879bztj",
            "com.fn-sync-test.re_dmzm7r879bztj"
        ));
        assert!(!package_full_name_matches_family(
            "com.fn-sync-client.app_0.2.3.0_x64__63bvr9rkhv4y8",
            "com.fn-sync-test.re_dmzm7r879bztj"
        ));
    }
}
