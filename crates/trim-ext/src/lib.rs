pub mod ipc;

use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use std::sync::Mutex;

use windows::core::{
    implement, IInspectable, IUnknown, Interface, GUID, HRESULT, HSTRING, PCWSTR, PWSTR,
};
use windows::Foundation::Collections::IIterable;
use windows::Storage::Provider::{
    IStorageProviderItemPropertySource, IStorageProviderItemPropertySource_Impl,
    IStorageProviderPropertyCapabilities, IStorageProviderPropertyCapabilities_Impl,
    StorageProviderItemProperty,
};
use windows::Win32::Foundation::{
    BOOL, CLASS_E_CLASSNOTAVAILABLE, E_FAIL, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL, E_POINTER,
    FALSE, HINSTANCE, HMODULE, MAX_PATH, S_FALSE, S_OK, TRUE,
};
use windows::Win32::Graphics::Gdi::HBITMAP;
use windows::Win32::System::Com::{
    CoTaskMemAlloc, CoTaskMemFree, IBindCtx, IClassFactory, IClassFactory_Impl,
};
use windows::Win32::System::LibraryLoader::{DisableThreadLibraryCalls, GetModuleFileNameW};
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::UI::Shell::PropertiesSystem::IPropertyStore;
use windows::Win32::UI::Shell::{
    ECF_DEFAULT, ECF_HASSUBCOMMANDS, ECS_ENABLED, ECS_HIDDEN, FOLDERID_LocalAppData,
    IEnumExplorerCommand, IEnumExplorerCommand_Impl, IExplorerCommand, IExplorerCommand_Impl,
    IShellItemArray, IThumbnailProvider, IThumbnailProvider_Impl, SHGetKnownFolderPath,
    SIGDN_FILESYSPATH, WTSAT_UNKNOWN, WTS_ALPHATYPE,
};

pub const CLSID_TRIM_SYNC_MENU: GUID = GUID::from_u128(0x3f8a7b2c_9d4e_5f6a_b1c2_d3e4f5a6b7c8);
pub const CLSID_CLOUD_FILES_HANDLERS: GUID = GUID::from_u128(0x20000000_0000_0000_0000_000000000001);
pub const CLSID_TRIM_SYNC_MENU_TEST: GUID = GUID::from_u128(0xaaaaaaaa_0000_0000_0000_000000000002);
pub const CLSID_CLOUD_FILES_HANDLERS_TEST: GUID = GUID::from_u128(0xaaaaaaaa_0000_0000_0000_000000000003);

pub const CHILD_COMMANDS: [ChildCommandMeta; 4] = [
    ChildCommandMeta {
        canonical_guid: GUID::from_u128(0x3f8a7b2c_9d4e_5f6a_b1c2_d3e4f5a6b7c9),
        title: "将云端文件下载到本地",
        tooltip: "下载文件",
        verb: "download",
    },
    ChildCommandMeta {
        canonical_guid: GUID::from_u128(0x3f8a7b2c_9d4e_5f6a_b1c2_d3e4f5a6b7ca),
        title: "释放本地磁盘空间",
        tooltip: "释放空间",
        verb: "free_space",
    },
    ChildCommandMeta {
        canonical_guid: GUID::from_u128(0x3f8a7b2c_9d4e_5f6a_b1c2_d3e4f5a6b7cb),
        title: "始终存储本地",
        tooltip: "始终存储本地",
        verb: "always_stay_local",
    },
    ChildCommandMeta {
        canonical_guid: GUID::from_u128(0x3f8a7b2c_9d4e_5f6a_b1c2_d3e4f5a6b7cc),
        title: "取消始终存储本地",
        tooltip: "取消始终存储本地",
        verb: "cancel_always_stay_local",
    },
];

#[derive(Clone, Copy)]
pub struct ChildCommandMeta {
    pub canonical_guid: GUID,
    pub title: &'static str,
    pub tooltip: &'static str,
    pub verb: &'static str,
}

static DLL_REF_COUNT: AtomicU32 = AtomicU32::new(0);
static DLL_MODULE: AtomicIsize = AtomicIsize::new(0);

#[derive(Clone, Copy)]
struct MenuProfile {
    pipe_name: &'static str,
    canonical_clsid: GUID,
    root_title: &'static str,
}

const PROD_MENU_PROFILE: MenuProfile = MenuProfile {
    pipe_name: ipc::PIPE_NAME,
    canonical_clsid: CLSID_TRIM_SYNC_MENU,
    root_title: "飞牛同步",
};

const TEST_MENU_PROFILE: MenuProfile = MenuProfile {
    pipe_name: ipc::PIPE_NAME_TEST,
    canonical_clsid: CLSID_TRIM_SYNC_MENU_TEST,
    root_title: "飞牛同步 (ARM64)",
};

fn decrement_dll_ref() {
    let _ = DLL_REF_COUNT.try_update(Ordering::Release, Ordering::Relaxed, |c| {
        Some(c.saturating_sub(1))
    });
}

fn catch_com_result<T>(f: impl FnOnce() -> windows::core::Result<T>) -> windows::core::Result<T> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
        .unwrap_or_else(|_| Err(E_FAIL.into()))
}

fn catch_com_hresult(f: impl FnOnce() -> HRESULT) -> HRESULT {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(E_FAIL)
}

struct DllRef;

impl DllRef {
    fn new() -> Self {
        DLL_REF_COUNT.fetch_add(1, Ordering::Relaxed);
        Self
    }
}

impl Clone for DllRef {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl Drop for DllRef {
    fn drop(&mut self) {
        decrement_dll_ref();
    }
}

fn alloc_co_wide(s: &str) -> windows::core::Result<PWSTR> {
    let wide: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len() * std::mem::size_of::<u16>();
    let ptr = unsafe { CoTaskMemAlloc(byte_len) } as *mut u16;
    if ptr.is_null() {
        return Err(windows::Win32::Foundation::E_OUTOFMEMORY.into());
    }
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
    }
    Ok(PWSTR(ptr))
}

fn resolve_dll_dir() -> Option<PathBuf> {
    let raw = DLL_MODULE.load(Ordering::Relaxed);
    if raw == 0 {
        return None;
    }
    let hmodule = HMODULE(raw as *mut c_void);
    let mut buf = vec![0u16; MAX_PATH as usize];
    loop {
        let len = unsafe { GetModuleFileNameW(hmodule, &mut buf) } as usize;
        if len == 0 {
            return None;
        }
        if len < buf.len() - 1 {
            let dll_path = PathBuf::from(String::from_utf16_lossy(&buf[..len]));
            return dll_path.parent().map(PathBuf::from);
        }
        if buf.len() >= 32 * 1024 {
            return None;
        }
        buf.resize(buf.len() * 2, 0);
    }
}

fn resolve_provider_icon_path() -> Option<String> {
    if let Some(dll_dir) = resolve_dll_dir() {
        let candidate = dll_dir.join("assets").join("provider.ico");
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().into_owned());
        }
    }
    let raw = unsafe { SHGetKnownFolderPath(&FOLDERID_LocalAppData, Default::default(), None).ok()? };
    let base = unsafe { raw.to_string().ok() };
    unsafe {
        CoTaskMemFree(Some(raw.0 as *const c_void));
    }
    let path = PathBuf::from(base?).join("飞牛同步").join("assets").join("provider.ico");
    if path.is_file() {
        Some(path.to_string_lossy().into_owned())
    } else {
        None
    }
}

fn extract_paths(psi_item_array: Option<&IShellItemArray>) -> Vec<String> {
    let Some(arr) = psi_item_array else {
        return Vec::new();
    };
    let count = unsafe { arr.GetCount() }.unwrap_or(0);
    let mut paths = Vec::with_capacity(count as usize);
    for idx in 0..count {
        let Ok(item) = (unsafe { arr.GetItemAt(idx) }) else {
            continue;
        };
        let Ok(name_ptr) = (unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) }) else {
            continue;
        };
        if let Ok(path) = unsafe { name_ptr.to_string() } {
            if !path.is_empty() {
                paths.push(path);
            }
        }
        unsafe {
            CoTaskMemFree(Some(name_ptr.0 as *const c_void));
        }
    }
    paths
}

fn child_state_enabled(index: usize, states: &ipc::MenuStates) -> bool {
    if states.has_running_task {
        return false;
    }
    match index {
        0 => states.download,
        1 => states.free_space,
        2 => states.always_stay_local,
        3 => states.cancel_stay_local,
        _ => false,
    }
}

#[implement(IExplorerCommand)]
struct RootExplorerCommand {
    profile: MenuProfile,
    _ref: DllRef,
}

impl RootExplorerCommand {
    fn new(profile: MenuProfile) -> Self {
        Self {
            profile,
            _ref: DllRef::new(),
        }
    }
}

impl IExplorerCommand_Impl for RootExplorerCommand_Impl {
    fn GetTitle(&self, _psiitemarray: Option<&IShellItemArray>) -> windows::core::Result<PWSTR> {
        catch_com_result(|| alloc_co_wide(self.profile.root_title))
    }

    fn GetIcon(&self, _psiitemarray: Option<&IShellItemArray>) -> windows::core::Result<PWSTR> {
        catch_com_result(|| match resolve_provider_icon_path() {
            Some(path) => alloc_co_wide(&path),
            None => Err(E_NOTIMPL.into()),
        })
    }

    fn GetToolTip(&self, _psiitemarray: Option<&IShellItemArray>) -> windows::core::Result<PWSTR> {
        catch_com_result(|| alloc_co_wide("飞牛同步云文件操作"))
    }

    fn GetCanonicalName(&self) -> windows::core::Result<GUID> {
        catch_com_result(|| Ok(self.profile.canonical_clsid))
    }

    fn GetState(
        &self,
        psiitemarray: Option<&IShellItemArray>,
        _foktobeslow: BOOL,
    ) -> windows::core::Result<u32> {
        catch_com_result(|| {
            let files = extract_paths(psiitemarray);
            if files.is_empty() {
                return Ok(ECS_HIDDEN.0 as u32);
            }
            let Some(states) = ipc::query_menu_states_cached_on(self.profile.pipe_name, &files)
            else {
                return Ok(ECS_HIDDEN.0 as u32);
            };
            if states.any_enabled() {
                Ok(ECS_ENABLED.0 as u32)
            } else {
                Ok(ECS_HIDDEN.0 as u32)
            }
        })
    }

    fn Invoke(
        &self,
        _psiitemarray: Option<&IShellItemArray>,
        _pbc: Option<&IBindCtx>,
    ) -> windows::core::Result<()> {
        catch_com_result(|| Ok(()))
    }

    fn GetFlags(&self) -> windows::core::Result<u32> {
        catch_com_result(|| Ok(ECF_HASSUBCOMMANDS.0 as u32))
    }

    fn EnumSubCommands(&self) -> windows::core::Result<IEnumExplorerCommand> {
        catch_com_result(|| Ok(EnumExplorerCommand::new(0, self.profile).into()))
    }
}

#[implement(IExplorerCommand)]
struct ChildExplorerCommand {
    index: usize,
    profile: MenuProfile,
    _ref: DllRef,
}

impl ChildExplorerCommand {
    fn new(index: usize, profile: MenuProfile) -> Self {
        Self {
            index,
            profile,
            _ref: DllRef::new(),
        }
    }

    fn meta(&self) -> &'static ChildCommandMeta {
        &CHILD_COMMANDS[self.index]
    }
}

impl IExplorerCommand_Impl for ChildExplorerCommand_Impl {
    fn GetTitle(&self, _psiitemarray: Option<&IShellItemArray>) -> windows::core::Result<PWSTR> {
        catch_com_result(|| alloc_co_wide(self.meta().title))
    }

    fn GetIcon(&self, _psiitemarray: Option<&IShellItemArray>) -> windows::core::Result<PWSTR> {
        catch_com_result(|| match resolve_provider_icon_path() {
            Some(path) => alloc_co_wide(&path),
            None => Err(E_NOTIMPL.into()),
        })
    }

    fn GetToolTip(&self, _psiitemarray: Option<&IShellItemArray>) -> windows::core::Result<PWSTR> {
        catch_com_result(|| alloc_co_wide(self.meta().tooltip))
    }

    fn GetCanonicalName(&self) -> windows::core::Result<GUID> {
        catch_com_result(|| Ok(self.meta().canonical_guid))
    }

    fn GetState(
        &self,
        psiitemarray: Option<&IShellItemArray>,
        _foktobeslow: BOOL,
    ) -> windows::core::Result<u32> {
        catch_com_result(|| {
            let files = extract_paths(psiitemarray);
            if files.is_empty() {
                return Ok(ECS_HIDDEN.0 as u32);
            }
            let Some(states) = ipc::query_menu_states_cached_on(self.profile.pipe_name, &files)
            else {
                return Ok(ECS_HIDDEN.0 as u32);
            };
            if child_state_enabled(self.index, &states) {
                Ok(ECS_ENABLED.0 as u32)
            } else {
                Ok(ECS_HIDDEN.0 as u32)
            }
        })
    }

    fn Invoke(
        &self,
        psiitemarray: Option<&IShellItemArray>,
        _pbc: Option<&IBindCtx>,
    ) -> windows::core::Result<()> {
        catch_com_result(|| {
            let files = extract_paths(psiitemarray);
            if !files.is_empty() {
                let _ = ipc::invoke_command_on(self.profile.pipe_name, self.meta().verb, &files);
            }
            Ok(())
        })
    }

    fn GetFlags(&self) -> windows::core::Result<u32> {
        catch_com_result(|| Ok(ECF_DEFAULT.0 as u32))
    }

    fn EnumSubCommands(&self) -> windows::core::Result<IEnumExplorerCommand> {
        catch_com_result(|| Err(E_NOTIMPL.into()))
    }
}

#[implement(IEnumExplorerCommand)]
struct EnumExplorerCommand {
    cursor: Mutex<usize>,
    profile: MenuProfile,
    _ref: DllRef,
}

impl EnumExplorerCommand {
    fn new(start: usize, profile: MenuProfile) -> Self {
        Self {
            cursor: Mutex::new(start.min(CHILD_COMMANDS.len())),
            profile,
            _ref: DllRef::new(),
        }
    }
}

impl IEnumExplorerCommand_Impl for EnumExplorerCommand_Impl {
    fn Next(
        &self,
        celt: u32,
        pui_command: *mut Option<IExplorerCommand>,
        pcelt_fetched: *mut u32,
    ) -> HRESULT {
        catch_com_hresult(|| {
            if pui_command.is_null() {
                return E_POINTER;
            }
            if celt > 1 && pcelt_fetched.is_null() {
                return E_INVALIDARG;
            }

            let mut fetched = 0u32;
            if let Ok(mut pos) = self.cursor.lock() {
                while fetched < celt && *pos < CHILD_COMMANDS.len() {
                    let cmd: IExplorerCommand =
                        ChildExplorerCommand::new(*pos, self.profile).into();
                    unsafe {
                        std::ptr::write(pui_command.add(fetched as usize), Some(cmd));
                    }
                    *pos += 1;
                    fetched += 1;
                }
            }
            if !pcelt_fetched.is_null() {
                unsafe {
                    *pcelt_fetched = fetched;
                }
            }
            if fetched == celt {
                S_OK
            } else {
                S_FALSE
            }
        })
    }

    fn Skip(&self, celt: u32) -> windows::core::Result<()> {
        catch_com_result(|| {
            if let Ok(mut pos) = self.cursor.lock() {
                let remaining = CHILD_COMMANDS.len().saturating_sub(*pos);
                let advance = (celt as usize).min(remaining);
                *pos += advance;
                if advance == celt as usize {
                    Ok(())
                } else {
                    Err(S_FALSE.into())
                }
            } else {
                Err(S_FALSE.into())
            }
        })
    }

    fn Reset(&self) -> windows::core::Result<()> {
        catch_com_result(|| {
            if let Ok(mut pos) = self.cursor.lock() {
                *pos = 0;
            }
            Ok(())
        })
    }

    fn Clone(&self) -> windows::core::Result<IEnumExplorerCommand> {
        catch_com_result(|| {
            let pos = self.cursor.lock().map(|g| *g).unwrap_or(0);
            Ok(EnumExplorerCommand::new(pos, self.profile).into())
        })
    }
}

#[allow(non_snake_case)]
mod banners_com {
    use windows::core::{IUnknown, IUnknown_Vtbl, HRESULT, PCWSTR, PWSTR};

    #[windows_core::interface("5efb46d7-47c0-4b68-acda-ded47c90ec91")]
    pub unsafe trait IStorageProviderBanners: IUnknown {
        fn SetBanner(
            &self,
            provider_identity: PCWSTR,
            subscription_id: PCWSTR,
            content_id: PCWSTR,
        ) -> HRESULT;
        fn ClearBanner(&self, provider_identity: PCWSTR, subscription_id: PCWSTR) -> HRESULT;
        fn ClearAllBanners(&self, provider_identity: PCWSTR) -> HRESULT;
        fn GetBanner(
            &self,
            provider_identity: PCWSTR,
            subscription_id: PCWSTR,
            content_id: *mut PWSTR,
        ) -> HRESULT;
    }

    #[cfg(test)]
    pub unsafe fn verify_banners(b: &IStorageProviderBanners) -> (HRESULT, HRESULT, HRESULT, HRESULT, PWSTR) {
        let h1 = b.SetBanner(PCWSTR::null(), PCWSTR::null(), PCWSTR::null());
        let h2 = b.ClearBanner(PCWSTR::null(), PCWSTR::null());
        let h3 = b.ClearAllBanners(PCWSTR::null());
        let mut out = PWSTR::null();
        let h4 = b.GetBanner(PCWSTR::null(), PCWSTR::null(), &mut out);
        (h1, h2, h3, h4, out)
    }
}

pub use banners_com::{IStorageProviderBanners, IStorageProviderBanners_Impl};

#[implement(
    IStorageProviderItemPropertySource,
    IStorageProviderPropertyCapabilities,
    IThumbnailProvider,
    IStorageProviderBanners
)]
struct CloudFilesHandlers {
    _ref: DllRef,
}

impl CloudFilesHandlers {
    fn new() -> Self {
        Self { _ref: DllRef::new() }
    }
}

impl IStorageProviderItemPropertySource_Impl for CloudFilesHandlers_Impl {
    fn GetItemProperties(
        &self,
        _itempath: &HSTRING,
    ) -> windows::core::Result<IIterable<StorageProviderItemProperty>> {
        catch_com_result(|| {
            let _ = std::mem::size_of::<IInspectable>();
            Ok(EmptyPropertyVec::new().into())
        })
    }
}

impl IStorageProviderPropertyCapabilities_Impl for CloudFilesHandlers_Impl {
    fn IsPropertySupported(
        &self,
        _propertycanonicalname: &HSTRING,
    ) -> windows::core::Result<bool> {
        catch_com_result(|| Ok(false))
    }
}

impl IThumbnailProvider_Impl for CloudFilesHandlers_Impl {
    fn GetThumbnail(
        &self,
        _cx: u32,
        phbmp: *mut HBITMAP,
        pdwalpha: *mut WTS_ALPHATYPE,
    ) -> windows::core::Result<()> {
        catch_com_result(|| {
            if !phbmp.is_null() {
                unsafe {
                    *phbmp = HBITMAP::default();
                }
            }
            if !pdwalpha.is_null() {
                unsafe {
                    *pdwalpha = WTSAT_UNKNOWN;
                }
            }
            Err(E_NOTIMPL.into())
        })
    }
}

impl IStorageProviderBanners_Impl for CloudFilesHandlers_Impl {
    unsafe fn SetBanner(
        &self,
        _provider_identity: PCWSTR,
        _subscription_id: PCWSTR,
        _content_id: PCWSTR,
    ) -> HRESULT {
        catch_com_hresult(|| S_OK)
    }

    unsafe fn ClearBanner(&self, _provider_identity: PCWSTR, _subscription_id: PCWSTR) -> HRESULT {
        catch_com_hresult(|| S_OK)
    }

    unsafe fn ClearAllBanners(&self, _provider_identity: PCWSTR) -> HRESULT {
        catch_com_hresult(|| S_OK)
    }

    unsafe fn GetBanner(
        &self,
        _provider_identity: PCWSTR,
        _subscription_id: PCWSTR,
        content_id: *mut PWSTR,
    ) -> HRESULT {
        catch_com_hresult(|| {
            if content_id.is_null() {
                return E_POINTER;
            }
            match alloc_co_wide("") {
                Ok(pwstr) => {
                    *content_id = pwstr;
                    S_OK
                }
                Err(e) => e.code(),
            }
        })
    }
}

// Minimal empty IIterable<StorageProviderItemProperty> implementation so GetItemProperties returns count = 0 cleanly.
#[implement(IIterable<StorageProviderItemProperty>)]
struct EmptyPropertyVec {
    _ref: DllRef,
}

impl EmptyPropertyVec {
    fn new() -> Self {
        Self { _ref: DllRef::new() }
    }
}

impl windows::Foundation::Collections::IIterable_Impl<StorageProviderItemProperty>
    for EmptyPropertyVec_Impl
{
    fn First(
        &self,
    ) -> windows::core::Result<windows::Foundation::Collections::IIterator<StorageProviderItemProperty>>
    {
        catch_com_result(|| Ok(EmptyPropertyIter::new().into()))
    }
}

#[implement(windows::Foundation::Collections::IIterator<StorageProviderItemProperty>)]
struct EmptyPropertyIter {
    _ref: DllRef,
}

impl EmptyPropertyIter {
    fn new() -> Self {
        Self { _ref: DllRef::new() }
    }
}

impl windows::Foundation::Collections::IIterator_Impl<StorageProviderItemProperty>
    for EmptyPropertyIter_Impl
{
    fn Current(&self) -> windows::core::Result<StorageProviderItemProperty> {
        catch_com_result(|| Err(windows::Win32::Foundation::E_BOUNDS.into()))
    }

    fn HasCurrent(&self) -> windows::core::Result<bool> {
        catch_com_result(|| Ok(false))
    }

    fn MoveNext(&self) -> windows::core::Result<bool> {
        catch_com_result(|| Ok(false))
    }

    fn GetMany(&self, _items: &mut [Option<StorageProviderItemProperty>]) -> windows::core::Result<u32> {
        catch_com_result(|| Ok(0))
    }
}

#[derive(Clone, Copy)]
enum FactoryTarget {
    ExplorerCommand(MenuProfile),
    CloudFilesHandlers,
}

#[implement(IClassFactory)]
struct ClassFactory {
    target: FactoryTarget,
    _ref: DllRef,
}

impl ClassFactory {
    fn new(target: FactoryTarget) -> Self {
        Self {
            target,
            _ref: DllRef::new(),
        }
    }
}

impl IClassFactory_Impl for ClassFactory_Impl {
    fn CreateInstance(
        &self,
        punkouter: Option<&IUnknown>,
        riid: *const GUID,
        ppvobject: *mut *mut c_void,
    ) -> windows::core::Result<()> {
        catch_com_result(|| {
            if ppvobject.is_null() {
                return Err(E_POINTER.into());
            }
            unsafe {
                *ppvobject = std::ptr::null_mut();
            }
            if punkouter.is_some() {
                return Err(windows::Win32::Foundation::CLASS_E_NOAGGREGATION.into());
            }
            if riid.is_null() {
                return Err(E_POINTER.into());
            }
            let iid = unsafe { *riid };
            match self.target {
                FactoryTarget::ExplorerCommand(profile) => {
                    let obj: IExplorerCommand = RootExplorerCommand::new(profile).into();
                    unsafe { obj.query(&iid, ppvobject).ok() }
                }
                FactoryTarget::CloudFilesHandlers => {
                    let obj: IThumbnailProvider = CloudFilesHandlers::new().into();
                    unsafe { obj.query(&iid, ppvobject).ok() }
                }
            }
        })
    }

    fn LockServer(&self, flock: BOOL) -> windows::core::Result<()> {
        catch_com_result(|| {
            if flock.as_bool() {
                DLL_REF_COUNT.fetch_add(1, Ordering::Relaxed);
            } else {
                decrement_dll_ref();
            }
            Ok(())
        })
    }
}

/// COM DLL entry point.
///
/// # Safety
/// Called by the Windows loader according to `DllMain` ABI guarantees.
#[no_mangle]
pub unsafe extern "system" fn DllMain(
    hinst_dll: HINSTANCE,
    fdw_reason: u32,
    _lpv_reserved: *mut c_void,
) -> BOOL {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if fdw_reason == DLL_PROCESS_ATTACH {
            DLL_MODULE.store(hinst_dll.0 as isize, Ordering::Relaxed);
            let _ = DisableThreadLibraryCalls(HMODULE(hinst_dll.0));
        }
        let _ = MAX_PATH;
        let _ = std::mem::size_of::<IPropertyStore>();
        TRUE
    }))
    .unwrap_or(FALSE)
}

/// Reports whether the COM server can be unloaded (`S_OK` when refcount is zero).
///
/// # Safety
/// Safe to call from COM runtime threads.
#[no_mangle]
pub unsafe extern "system" fn DllCanUnloadNow() -> HRESULT {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if DLL_REF_COUNT.load(Ordering::Acquire) == 0 {
            S_OK
        } else {
            S_FALSE
        }
    }))
    .unwrap_or(S_FALSE)
}

/// Returns an `IClassFactory` for the requested CLSID.
///
/// # Safety
/// `rclsid`, `riid`, and `ppv` must be valid pointers or null (checked before dereference).
#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    catch_com_hresult(|| {
        if ppv.is_null() {
            return E_POINTER;
        }
        *ppv = std::ptr::null_mut();
        if rclsid.is_null() || riid.is_null() {
            return E_INVALIDARG;
        }

        let clsid = *rclsid;
        let target = if clsid == CLSID_TRIM_SYNC_MENU {
            FactoryTarget::ExplorerCommand(PROD_MENU_PROFILE)
        } else if clsid == CLSID_TRIM_SYNC_MENU_TEST {
            FactoryTarget::ExplorerCommand(TEST_MENU_PROFILE)
        } else if clsid == CLSID_CLOUD_FILES_HANDLERS || clsid == CLSID_CLOUD_FILES_HANDLERS_TEST {
            FactoryTarget::CloudFilesHandlers
        } else {
            return CLASS_E_CLASSNOTAVAILABLE;
        };

        let factory: IClassFactory = ClassFactory::new(target).into();
        let hr = factory.query(riid, ppv);
        if hr.is_err() && (*ppv).is_null() && hr == E_NOINTERFACE {
            return E_NOINTERFACE;
        }
        hr
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_command_metadata_matches_spec() {
        assert_eq!(CHILD_COMMANDS[0].verb, "download");
        assert_eq!(CHILD_COMMANDS[0].title, "将云端文件下载到本地");
        assert_eq!(
            CHILD_COMMANDS[0].canonical_guid,
            GUID::from_u128(0x3f8a7b2c_9d4e_5f6a_b1c2_d3e4f5a6b7c9)
        );
        assert_eq!(CHILD_COMMANDS[1].verb, "free_space");
        assert_eq!(CHILD_COMMANDS[2].verb, "always_stay_local");
        assert_eq!(CHILD_COMMANDS[3].verb, "cancel_always_stay_local");
        assert_eq!(
            CHILD_COMMANDS[3].canonical_guid,
            GUID::from_u128(0x3f8a7b2c_9d4e_5f6a_b1c2_d3e4f5a6b7cc)
        );
    }

    #[test]
    fn child_state_maps_cancel_stay_local_correctly() {
        let states = ipc::MenuStates {
            has_running_task: false,
            download: false,
            free_space: false,
            always_stay_local: false,
            cancel_stay_local: true,
        };
        assert!(!child_state_enabled(0, &states));
        assert!(!child_state_enabled(1, &states));
        assert!(!child_state_enabled(2, &states));
        assert!(child_state_enabled(3, &states));
    }

    #[test]
    fn class_factory_creates_both_clsids_and_tracks_refcount() {
        let base_refs = DLL_REF_COUNT.load(Ordering::Relaxed);
        unsafe {
            let mut factory_ptr: *mut c_void = std::ptr::null_mut();
            let hr = DllGetClassObject(
                &CLSID_TRIM_SYNC_MENU,
                &IClassFactory::IID,
                &mut factory_ptr,
            );
            assert_eq!(hr, S_OK);
            assert!(!factory_ptr.is_null());
            let factory = IClassFactory::from_raw(factory_ptr);
            let cmd: IExplorerCommand = factory.CreateInstance(None).unwrap();
            assert_eq!(cmd.GetCanonicalName().unwrap(), CLSID_TRIM_SYNC_MENU);
            let title_ptr = cmd.GetTitle(None).unwrap();
            assert_eq!(title_ptr.to_string().unwrap(), "飞牛同步");
            CoTaskMemFree(Some(title_ptr.0 as *const c_void));
            assert_eq!(cmd.GetFlags().unwrap(), ECF_HASSUBCOMMANDS.0 as u32);

            let enum_cmd = cmd.EnumSubCommands().unwrap();
            let mut items: [Option<IExplorerCommand>; 4] = Default::default();
            let mut fetched = 0u32;
            assert_eq!(enum_cmd.Next(&mut items, Some(&mut fetched)), S_OK);
            assert_eq!(fetched, 4);
            assert_eq!(
                items[3].as_ref().unwrap().GetCanonicalName().unwrap(),
                CHILD_COMMANDS[3].canonical_guid
            );

            let mut cf_ptr: *mut c_void = std::ptr::null_mut();
            let hr2 = DllGetClassObject(
                &CLSID_CLOUD_FILES_HANDLERS,
                &IClassFactory::IID,
                &mut cf_ptr,
            );
            assert_eq!(hr2, S_OK);
            let cf_factory = IClassFactory::from_raw(cf_ptr);
            let caps: IStorageProviderPropertyCapabilities =
                cf_factory.CreateInstance(None).unwrap();
            assert!(!caps.IsPropertySupported(&HSTRING::from("System.Test")).unwrap());
            let thumb: IThumbnailProvider = caps.cast().unwrap();
            let mut hbmp = HBITMAP::default();
            let mut alpha = WTSAT_UNKNOWN;
            let thumb_res = thumb.GetThumbnail(128, &mut hbmp, &mut alpha);
            assert_eq!(thumb_res.unwrap_err().code(), E_NOTIMPL);

            // Verify all 4 Cloud Files handler interfaces + IStorageProviderBanners::GetBanner & GetItemProperties.
            let prop_src: IStorageProviderItemPropertySource = cf_factory.CreateInstance(None).unwrap();
            let iter = prop_src.GetItemProperties(&HSTRING::from("C:\\Test\\a.txt")).unwrap();
            assert!(!iter.First().unwrap().HasCurrent().unwrap());

            let banners: IStorageProviderBanners = cf_factory.CreateInstance(None).unwrap();
            let (h1, h2, h3, h4, banner_out) = banners_com::verify_banners(&banners);
            assert_eq!(h1, S_OK);
            assert_eq!(h2, S_OK);
            assert_eq!(h3, S_OK);
            assert_eq!(h4, S_OK);
            assert!(!banner_out.is_null());
            assert_eq!(banner_out.to_string().unwrap(), "");
            CoTaskMemFree(Some(banner_out.0 as *const c_void));

            // Verify isolated test CLSIDs also resolve via DllGetClassObject.
            let mut test_menu_ptr: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                DllGetClassObject(&CLSID_TRIM_SYNC_MENU_TEST, &IClassFactory::IID, &mut test_menu_ptr),
                S_OK
            );
            let test_menu_factory = IClassFactory::from_raw(test_menu_ptr);
            let test_cmd: IExplorerCommand = test_menu_factory.CreateInstance(None).unwrap();
            assert_eq!(test_cmd.GetCanonicalName().unwrap(), CLSID_TRIM_SYNC_MENU_TEST);
            let test_title_ptr = test_cmd.GetTitle(None).unwrap();
            assert_eq!(test_title_ptr.to_string().unwrap(), "飞牛同步 (ARM64)");
            CoTaskMemFree(Some(test_title_ptr.0 as *const c_void));

            let mut test_cf_ptr: *mut c_void = std::ptr::null_mut();
            assert_eq!(
                DllGetClassObject(&CLSID_CLOUD_FILES_HANDLERS_TEST, &IClassFactory::IID, &mut test_cf_ptr),
                S_OK
            );
            let _test_cf_factory = IClassFactory::from_raw(test_cf_ptr);
        }
        assert_eq!(DLL_REF_COUNT.load(Ordering::Relaxed), base_refs);
    }
}
