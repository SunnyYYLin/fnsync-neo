pub mod ipc;
pub mod reg;

use std::ffi::{c_void, CStr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

use windows::core::{implement, IUnknown, Interface, GUID, HRESULT, PCSTR, PCWSTR, PSTR, PWSTR};
use windows::Win32::Foundation::{
    BOOL, CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_FAIL, E_INVALIDARG, E_NOINTERFACE,
    E_POINTER, FALSE, HINSTANCE, HMODULE, S_FALSE, S_OK, TRUE,
};
use windows::Win32::Graphics::Gdi::{DeleteObject, HBITMAP};
use windows::Win32::System::Com::{
    CoTaskMemFree, IClassFactory, IClassFactory_Impl, IDataObject, DVASPECT_CONTENT, FORMATETC,
    TYMED_HGLOBAL,
};
use windows::Win32::System::LibraryLoader::DisableThreadLibraryCalls;
use windows::Win32::System::Ole::{ReleaseStgMedium, CF_HDROP};
use windows::Win32::System::Registry::HKEY;
use windows::Win32::System::SystemServices::{DLL_PROCESS_ATTACH, DLL_PROCESS_DETACH};
use windows::Win32::UI::Shell::Common::ITEMIDLIST;
use windows::Win32::UI::Shell::{
    DragQueryFileW, FOLDERID_LocalAppData, IContextMenu, IContextMenu_Impl, IShellExtInit,
    IShellExtInit_Impl, SHCreateShellItemArrayFromDataObject, SHGetKnownFolderPath,
    SHGetPathFromIDListW, SIGDN_FILESYSPATH, CMF_DEFAULTONLY, CMINVOKECOMMANDINFO,
    CMINVOKECOMMANDINFOEX, GCS_HELPTEXTA, GCS_HELPTEXTW, GCS_VALIDATEA, GCS_VALIDATEW,
    GCS_VERBA, GCS_VERBW, HDROP, SEE_MASK_UNICODE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyIcon, GetIconInfo, InsertMenuW, LoadImageW,
    SetMenuItemBitmaps, HICON, HMENU, ICONINFO, IMAGE_ICON, LR_DEFAULTSIZE, LR_LOADFROMFILE,
    MF_BYCOMMAND, MF_BYPOSITION, MF_POPUP, MF_STRING,
};

pub const CLSID_TRIM_MENU_EXT: GUID = GUID::from_u128(0x3f8a7b2c_9d4e_5f6a_b1c2_d3e4f5a6b7d0);

#[derive(Clone, Copy, Debug)]
pub struct MenuCommandMeta {
    pub label: &'static str,
    pub verb: &'static str,
    pub help: &'static str,
}

pub const MENU_COMMANDS: [MenuCommandMeta; 4] = [
    MenuCommandMeta {
        label: "下载文件",
        verb: "download",
        help: "Download selected files",
    },
    MenuCommandMeta {
        label: "释放空间",
        verb: "free_space",
        help: "Free local disk space",
    },
    MenuCommandMeta {
        label: "始终存储本地",
        verb: "always_stay_local",
        help: "Always keep selected files on this device",
    },
    MenuCommandMeta {
        label: "取消始终存储本地",
        verb: "cancel_always_stay_local",
        help: "Allow selected files to be online-only again",
    },
];

static DLL_REF_COUNT: AtomicU32 = AtomicU32::new(0);
static DLL_HMODULE: AtomicIsize = AtomicIsize::new(0);
static MENU_ICON_HBITMAP: OnceLock<AtomicIsize> = OnceLock::new();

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

impl Drop for DllRef {
    fn drop(&mut self) {
        decrement_dll_ref();
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn current_hmodule() -> HMODULE {
    HMODULE(DLL_HMODULE.load(Ordering::Relaxed) as *mut c_void)
}

fn find_icon_candidates(dll_dir: Option<&std::path::Path>, local_appdata: Option<&std::path::Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(local) = local_appdata {
        out.push(local.join("飞牛同步").join("assets").join("provider.ico"));
    }
    if let Some(dir) = dll_dir {
        out.push(dir.join("assets").join("provider.ico"));
        out.push(dir.join("provider.ico"));
    }
    out
}

fn resolve_icon_path() -> Option<PathBuf> {
    let local_appdata = unsafe {
        SHGetKnownFolderPath(&FOLDERID_LocalAppData, Default::default(), None)
            .ok()
            .and_then(|raw| {
                let s = raw.to_string().ok();
                CoTaskMemFree(Some(raw.0 as *const c_void));
                s.map(PathBuf::from)
            })
    };
    let hmod = current_hmodule();
    let dll_dir = if !hmod.is_invalid() {
        reg::module_file_path(hmod).and_then(|p| PathBuf::from(p).parent().map(|d| d.to_path_buf()))
    } else {
        None
    };

    find_icon_candidates(dll_dir.as_deref(), local_appdata.as_deref())
        .into_iter()
        .find(|p| p.is_file())
}

fn init_16x16_menu_bitmap() -> isize {
    let Some(path) = resolve_icon_path() else {
        return 0;
    };
    let wide = to_wide(&path.to_string_lossy());
    let Ok(handle) = (unsafe {
        LoadImageW(
            None,
            PCWSTR(wide.as_ptr()),
            IMAGE_ICON,
            16,
            16,
            LR_LOADFROMFILE | LR_DEFAULTSIZE,
        )
    }) else {
        return 0;
    };
    let hicon = HICON(handle.0);
    let mut icon_info = ICONINFO::default();
    let got_info = unsafe { GetIconInfo(hicon, &mut icon_info) }.is_ok();
    unsafe {
        let _ = DestroyIcon(hicon);
    }
    if !got_info {
        return 0;
    }
    if !icon_info.hbmMask.is_invalid() {
        unsafe {
            let _ = DeleteObject(icon_info.hbmMask);
        }
    }
    if icon_info.hbmColor.is_invalid() {
        0
    } else {
        icon_info.hbmColor.0 as isize
    }
}

fn load_16x16_menu_bitmap() -> Option<HBITMAP> {
    let slot = MENU_ICON_HBITMAP.get_or_init(|| AtomicIsize::new(init_16x16_menu_bitmap()));
    let handle_val = slot.load(Ordering::Acquire);

    if handle_val == 0 {
        None
    } else {
        Some(HBITMAP(handle_val as *mut c_void))
    }
}

pub fn enabled_command_indices(states: &ipc::MenuStates) -> Vec<usize> {
    if states.has_running_task {
        return Vec::new();
    }
    let mut indices = Vec::new();
    if states.download {
        indices.push(0);
    }
    if states.free_space {
        indices.push(1);
    }
    if states.always_stay_local {
        indices.push(2);
    }
    if states.cancel_stay_local {
        indices.push(3);
    }
    indices
}

pub fn is_valid_verb(verb: &str) -> bool {
    MENU_COMMANDS.iter().any(|c| c.verb == verb)
}

fn extract_files_from_data_object(pdtobj: &IDataObject) -> Vec<String> {
    if let Ok(arr) = unsafe {
        SHCreateShellItemArrayFromDataObject::<_, windows::Win32::UI::Shell::IShellItemArray>(
            pdtobj,
        )
    } {
        let count = unsafe { arr.GetCount() }.unwrap_or(0);
        let mut paths = Vec::with_capacity(count as usize);
        for idx in 0..count {
            if let Ok(item) = unsafe { arr.GetItemAt(idx) } {
                if let Ok(name_ptr) = unsafe { item.GetDisplayName(SIGDN_FILESYSPATH) } {
                    if let Ok(p) = unsafe { name_ptr.to_string() } {
                        if !p.is_empty() {
                            paths.push(p);
                        }
                    }
                    unsafe {
                        CoTaskMemFree(Some(name_ptr.0 as *const c_void));
                    }
                }
            }
        }
        if !paths.is_empty() {
            return paths;
        }
    }

    // Fallback: CF_HDROP via IDataObject::GetData + DragQueryFileW.
    let fmt = FORMATETC {
        cfFormat: CF_HDROP.0,
        ptd: std::ptr::null_mut(),
        dwAspect: DVASPECT_CONTENT.0,
        lindex: -1,
        tymed: TYMED_HGLOBAL.0 as u32,
    };
    let Ok(mut medium) = (unsafe { pdtobj.GetData(&fmt) }) else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    if medium.tymed == TYMED_HGLOBAL.0 as u32 {
        let hglobal = unsafe { medium.u.hGlobal };
        if !hglobal.is_invalid() && !hglobal.0.is_null() {
            let hdrop = HDROP(hglobal.0);
            let count = unsafe { DragQueryFileW(hdrop, u32::MAX, None) };
            for idx in 0..count {
                let len = unsafe { DragQueryFileW(hdrop, idx, None) };
                if len == 0 {
                    continue;
                }
                let mut buf = vec![0u16; len as usize + 1];
                let copied = unsafe { DragQueryFileW(hdrop, idx, Some(&mut buf)) };
                if copied > 0 {
                    let s = String::from_utf16_lossy(&buf[..copied as usize]);
                    if !s.is_empty() {
                        paths.push(s);
                    }
                }
            }
        }
    }
    unsafe {
        ReleaseStgMedium(&mut medium);
    }
    paths
}

fn copy_ansi_truncated(dst: PSTR, cch_max: u32, text: &str) -> windows::core::Result<()> {
    if dst.is_null() || cch_max == 0 {
        return Err(E_INVALIDARG.into());
    }
    let bytes = text.as_bytes();
    let max_copy = (cch_max as usize).saturating_sub(1).min(bytes.len());
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.0, max_copy);
        *dst.0.add(max_copy) = 0;
    }
    Ok(())
}

fn copy_wide_truncated(dst: PWSTR, cch_max: u32, text: &str) -> windows::core::Result<()> {
    if dst.is_null() || cch_max == 0 {
        return Err(E_INVALIDARG.into());
    }
    let wide: Vec<u16> = text.encode_utf16().collect();
    let max_copy = (cch_max as usize).saturating_sub(1).min(wide.len());
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr(), dst.0, max_copy);
        *dst.0.add(max_copy) = 0;
    }
    Ok(())
}

#[derive(Default)]
struct MenuState {
    files: Vec<String>,
    enabled_indices: Vec<usize>,
}

#[implement(IShellExtInit, IContextMenu)]
struct TraditionalContextMenu {
    state: Mutex<MenuState>,
    _ref: DllRef,
}

impl TraditionalContextMenu {
    fn new() -> Self {
        Self {
            state: Mutex::new(MenuState::default()),
            _ref: DllRef::new(),
        }
    }
}

impl IShellExtInit_Impl for TraditionalContextMenu_Impl {
    fn Initialize(
        &self,
        pidlfolder: *const ITEMIDLIST,
        pdtobj: Option<&IDataObject>,
        _hkeyprogid: HKEY,
    ) -> windows::core::Result<()> {
        catch_com_result(|| {
            let mut files = match pdtobj {
                Some(obj) => extract_files_from_data_object(obj),
                None => Vec::new(),
            };
            if files.is_empty() && !pidlfolder.is_null() {
                let mut buf = [0u16; 260];
                if unsafe { SHGetPathFromIDListW(pidlfolder, &mut buf) }.as_bool() {
                    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                    let path = String::from_utf16_lossy(&buf[..end]);
                    if !path.is_empty() {
                        files.push(path);
                    }
                }
            }

            if let Ok(mut guard) = self.state.lock() {
                guard.files = files;
                guard.enabled_indices.clear();
            }
            Ok(())
        })
    }
}

impl IContextMenu_Impl for TraditionalContextMenu_Impl {
    fn QueryContextMenu(
        &self,
        hmenu: HMENU,
        indexmenu: u32,
        idcmdfirst: u32,
        idcmdlast: u32,
        uflags: u32,
    ) -> windows::core::Result<()> {
        catch_com_result(|| {
            if (uflags & CMF_DEFAULTONLY) != 0 {
                return Ok(());
            }

            let files = match self.state.lock() {
                Ok(mut guard) => {
                    guard.enabled_indices.clear();
                    guard.files.clone()
                }
                Err(_) => return Ok(()),
            };

            if files.is_empty() {
                return Ok(());
            }

            let Some(states) = ipc::query_menu_states_cached(&files) else {
                return Ok(());
            };

            let indices = enabled_command_indices(&states);
            if indices.is_empty() {
                return Ok(());
            }

            let Ok(h_sub_menu) = (unsafe { CreatePopupMenu() }) else {
                return Err(E_FAIL.into());
            };
            let icon_bmp = load_16x16_menu_bitmap();

            let mut added = 0u32;
            let mut inserted_indices = Vec::new();
            for &cmd_idx in &indices {
                let cmd_id = idcmdfirst.saturating_add(added);
                if cmd_id > idcmdlast {
                    break;
                }
                let wide_label = to_wide(MENU_COMMANDS[cmd_idx].label);
                let ok = unsafe {
                    AppendMenuW(
                        h_sub_menu,
                        MF_STRING,
                        cmd_id as usize,
                        PCWSTR(wide_label.as_ptr()),
                    )
                };
                if ok.is_ok() {
                    if let Some(bmp) = icon_bmp {
                        unsafe {
                            let _ = SetMenuItemBitmaps(h_sub_menu, cmd_id, MF_BYCOMMAND, bmp, bmp);
                        }
                    }
                    inserted_indices.push(cmd_idx);
                    added += 1;
                }
            }

            if added == 0 {
                let _ =
                    unsafe { windows::Win32::UI::WindowsAndMessaging::DestroyMenu(h_sub_menu) };
                return Ok(());
            }

            let wide_root = to_wide("飞牛同步");
            let insert_res = unsafe {
                InsertMenuW(
                    hmenu,
                    indexmenu,
                    MF_BYPOSITION | MF_POPUP,
                    h_sub_menu.0 as usize,
                    PCWSTR(wide_root.as_ptr()),
                )
            };
            if insert_res.is_err() {
                let _ =
                    unsafe { windows::Win32::UI::WindowsAndMessaging::DestroyMenu(h_sub_menu) };
                return Err(E_FAIL.into());
            }

            if let Some(bmp) = icon_bmp {
                unsafe {
                    let _ = SetMenuItemBitmaps(hmenu, indexmenu, MF_BYPOSITION, bmp, bmp);
                }
            }

            if let Ok(mut guard) = self.state.lock() {
                guard.enabled_indices = inserted_indices;
            }

            // MAKE_HRESULT(SEVERITY_SUCCESS, 0, added): windows-implement converts Err(e) -> e.code()
            Err(windows::core::Error::from_hresult(HRESULT(added as i32)))
        })
    }

    fn InvokeCommand(&self, pici: *const CMINVOKECOMMANDINFO) -> windows::core::Result<()> {
        catch_com_result(|| {
            if pici.is_null() {
                return Err(E_INVALIDARG.into());
            }
            let info = unsafe { &*pici };
            if (info.cbSize as usize) < std::mem::size_of::<CMINVOKECOMMANDINFO>() {
                return Err(E_INVALIDARG.into());
            }
            let (files, enabled) = match self.state.lock() {
                Ok(guard) => (guard.files.clone(), guard.enabled_indices.clone()),
                Err(_) => return Err(E_FAIL.into()),
            };

            let verb_raw = info.lpVerb.0 as usize;
            let command_verb: Option<String> = if (verb_raw >> 16) == 0 {
                let offset = verb_raw & 0xffff;
                enabled
                    .get(offset)
                    .map(|&idx| MENU_COMMANDS[idx].verb.to_string())
            } else {
                let is_unicode_ex = info.cbSize as usize
                    >= std::mem::size_of::<CMINVOKECOMMANDINFOEX>()
                    && (info.fMask & SEE_MASK_UNICODE) != 0;
                let parsed = if is_unicode_ex {
                    let ex = unsafe { &*(pici as *const CMINVOKECOMMANDINFOEX) };
                    let verb_w_raw = ex.lpVerbW.0 as usize;
                    if ex.lpVerbW.is_null() {
                        None
                    } else if (verb_w_raw >> 16) == 0 {
                        let offset = verb_w_raw & 0xffff;
                        enabled
                            .get(offset)
                            .map(|&idx| MENU_COMMANDS[idx].verb.to_string())
                    } else {
                        unsafe { ex.lpVerbW.to_string().ok() }
                    }
                } else {
                    unsafe { CStr::from_ptr(info.lpVerb.0 as *const i8) }
                        .to_str()
                        .ok()
                        .map(str::to_string)
                };
                parsed.filter(|v| is_valid_verb(v))
            };

            let Some(verb) = command_verb else {
                return Err(E_INVALIDARG.into());
            };
            if !files.is_empty() {
                let _ = ipc::invoke_command(&verb, &files);
            }
            Ok(())
        })
    }

    fn GetCommandString(
        &self,
        idcmd: usize,
        utype: u32,
        _preserved: *const u32,
        pszname: PSTR,
        cchmax: u32,
    ) -> windows::core::Result<()> {
        catch_com_result(|| {
            let cmd_idx = {
                let guard = self
                    .state
                    .lock()
                    .map_err(|_| windows::core::Error::from(E_FAIL))?;
                guard.enabled_indices.get(idcmd).copied()
            };
            let Some(idx) = cmd_idx else {
                return Err(E_INVALIDARG.into());
            };
            let meta = &MENU_COMMANDS[idx];
            match utype {
                GCS_VERBA => copy_ansi_truncated(pszname, cchmax, meta.verb),
                GCS_HELPTEXTA => copy_ansi_truncated(pszname, cchmax, meta.help),
                GCS_VERBW => copy_wide_truncated(PWSTR(pszname.0 as *mut u16), cchmax, meta.verb),
                GCS_HELPTEXTW => {
                    copy_wide_truncated(PWSTR(pszname.0 as *mut u16), cchmax, meta.help)
                }
                GCS_VALIDATEA | GCS_VALIDATEW => Ok(()),
                _ => Err(E_INVALIDARG.into()),
            }
        })
    }
}

#[implement(IClassFactory)]
struct ClassFactory {
    _ref: DllRef,
}

impl ClassFactory {
    fn new() -> Self {
        Self { _ref: DllRef::new() }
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
                return Err(CLASS_E_NOAGGREGATION.into());
            }
            if riid.is_null() {
                return Err(E_POINTER.into());
            }
            let iid = unsafe { *riid };
            let menu: IShellExtInit = TraditionalContextMenu::new().into();
            unsafe { menu.query(&iid, ppvobject).ok() }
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

/// COM DLL entry point capturing the module handle.
///
/// # Safety
/// Called by the Windows loader according to `DllMain` ABI guarantees.
#[no_mangle]
pub unsafe extern "system" fn DllMain(
    hinst_dll: HINSTANCE,
    fdw_reason: u32,
    lpv_reserved: *mut c_void,
) -> BOOL {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if fdw_reason == DLL_PROCESS_ATTACH {
            DLL_HMODULE.store(hinst_dll.0 as isize, Ordering::Relaxed);
            let _ = DisableThreadLibraryCalls(HMODULE(hinst_dll.0));
        } else if fdw_reason == DLL_PROCESS_DETACH && lpv_reserved.is_null() {
            if let Some(slot) = MENU_ICON_HBITMAP.get() {
                let handle_val = slot.swap(0, Ordering::AcqRel);
                if handle_val != 0 {
                    let _ = DeleteObject(HBITMAP(handle_val as *mut c_void));
                }
            }
        }
        let _ = PCSTR::null();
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

/// Returns an `IClassFactory` for `{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7d0}`.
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
        if *rclsid != CLSID_TRIM_MENU_EXT {
            return CLASS_E_CLASSNOTAVAILABLE;
        }

        let factory: IClassFactory = ClassFactory::new().into();
        let hr = factory.query(riid, ppv);
        if hr.is_err() && (*ppv).is_null() && hr == E_NOINTERFACE {
            return E_NOINTERFACE;
        }
        hr
    })
}

/// Registers the classic context menu COM server and shell handlers under HKLM (if elevated) or HKCU.
///
/// # Safety
/// Standard `regsvr32` COM self-registration entry point.
#[no_mangle]
pub unsafe extern "system" fn DllRegisterServer() -> HRESULT {
    catch_com_hresult(|| reg::register_server(current_hmodule()))
}

/// Unregisters the classic context menu COM server from HKCU (and HKLM if elevated).
///
/// # Safety
/// Standard `regsvr32 /u` COM self-unregistration entry point.
#[no_mangle]
pub unsafe extern "system" fn DllUnregisterServer() -> HRESULT {
    catch_com_hresult(reg::unregister_server)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_commands_match_classic_spec() {
        assert_eq!(MENU_COMMANDS[0].label, "下载文件");
        assert_eq!(MENU_COMMANDS[0].verb, "download");
        assert_eq!(MENU_COMMANDS[0].help, "Download selected files");

        assert_eq!(MENU_COMMANDS[1].label, "释放空间");
        assert_eq!(MENU_COMMANDS[1].verb, "free_space");
        assert_eq!(MENU_COMMANDS[1].help, "Free local disk space");

        assert_eq!(MENU_COMMANDS[2].label, "始终存储本地");
        assert_eq!(MENU_COMMANDS[2].verb, "always_stay_local");
        assert_eq!(
            MENU_COMMANDS[2].help,
            "Always keep selected files on this device"
        );

        assert_eq!(MENU_COMMANDS[3].label, "取消始终存储本地");
        assert_eq!(MENU_COMMANDS[3].verb, "cancel_always_stay_local");
        assert_eq!(
            MENU_COMMANDS[3].help,
            "Allow selected files to be online-only again"
        );
    }

    #[test]
    fn enabled_indices_filter_and_stop_when_running() {
        let running = ipc::MenuStates {
            has_running_task: true,
            download: true,
            free_space: true,
            always_stay_local: true,
            cancel_stay_local: true,
        };
        assert!(enabled_command_indices(&running).is_empty());

        let selective = ipc::MenuStates {
            has_running_task: false,
            download: true,
            free_space: false,
            always_stay_local: true,
            cancel_stay_local: true,
        };
        assert_eq!(enabled_command_indices(&selective), vec![0, 2, 3]);
    }

    #[test]
    fn icon_search_order_matches_spec() {
        let cands = find_icon_candidates(
            Some(std::path::Path::new(r"C:\App\ext")),
            Some(std::path::Path::new(r"C:\Users\Test\AppData\Local")),
        );
        assert_eq!(
            cands,
            vec![
                PathBuf::from(r"C:\Users\Test\AppData\Local\飞牛同步\assets\provider.ico"),
                PathBuf::from(r"C:\App\ext\assets\provider.ico"),
                PathBuf::from(r"C:\App\ext\provider.ico"),
            ]
        );
    }

    #[test]
    fn class_factory_exposes_shellextinit_and_icontextmenu() {
        let base_refs = DLL_REF_COUNT.load(Ordering::Relaxed);
        unsafe {
            let mut factory_ptr: *mut c_void = std::ptr::null_mut();
            let hr = DllGetClassObject(
                &CLSID_TRIM_MENU_EXT,
                &IClassFactory::IID,
                &mut factory_ptr,
            );
            assert_eq!(hr, S_OK);
            let factory = IClassFactory::from_raw(factory_ptr);
            let ext_init: IShellExtInit = factory.CreateInstance(None).unwrap();
            let ctx: IContextMenu = ext_init.cast().unwrap();
            // CMF_DEFAULTONLY should return Ok(()) (S_OK, 0 added items).
            assert!(ctx
                .QueryContextMenu(HMENU::default(), 0, 1, 100, CMF_DEFAULTONLY)
                .is_ok());
            // Truncated cbSize must fail cleanly with E_INVALIDARG.
            let bad_ci = CMINVOKECOMMANDINFO {
                cbSize: 4,
                ..Default::default()
            };
            assert_eq!(ctx.InvokeCommand(&bad_ci).unwrap_err().code(), E_INVALIDARG);
            // IS_INTRESOURCE lpVerbW with SEE_MASK_UNICODE must not dereference as a pointer.
            let ex_ci = CMINVOKECOMMANDINFOEX {
                cbSize: std::mem::size_of::<CMINVOKECOMMANDINFOEX>() as u32,
                fMask: SEE_MASK_UNICODE,
                lpVerb: PCSTR(std::ptr::without_provenance::<u8>(0x0001_0000)),
                lpVerbW: PCWSTR(std::ptr::dangling::<u16>()),
                ..Default::default()
            };
            assert_eq!(
                ctx.InvokeCommand((&ex_ci as *const CMINVOKECOMMANDINFOEX).cast())
                    .unwrap_err()
                    .code(),
                E_INVALIDARG
            );
            assert_eq!(DllCanUnloadNow(), S_FALSE);
        }
        assert_eq!(DLL_REF_COUNT.load(Ordering::Relaxed), base_refs);
    }

    #[test]
    fn reg_constants_cover_all_six_shell_targets() {
        assert_eq!(reg::CONTEXT_MENU_TARGETS.len(), 6);
        assert_eq!(
            reg::clsid_key_path(),
            r"Software\Classes\CLSID\{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7d0}"
        );
        assert_eq!(
            reg::clsid_inproc_path(),
            r"Software\Classes\CLSID\{3f8a7b2c-9d4e-5f6a-b1c2-d3e4f5a6b7d0}\InprocServer32"
        );
    }
}
