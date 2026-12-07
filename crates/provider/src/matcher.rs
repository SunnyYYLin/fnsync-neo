use std::collections::HashSet;

pub const PROVIDER_GUID_STR: &str = "9f8c2d6e-7b4a-4c5f-9e3b-7a449112582f";

pub const BRAND_SYNC_ROOT_PREFIXES: &[&str] = &[
    "FnSync!",
    "com.fn-sync-client.app_",
    "com.fn-sync-client-dev.app_",
];

pub const BRAND_AUMID_IDENTIFIERS: &[&str] = &[
    "com.fn-sync-client.app",
    "com.fn-sync-client-dev.app",
    "FnSync",
];

pub const BRAND_ICON_SEGMENTS: &[&str] = &[
    "\\飞牛同步\\",
    "\\fnsync\\",
    "\\fn-sync-client\\",
    "\\fn_sync_client\\",
];

pub const APPDATA_FOLDERS: &[&str] = &[
    "com.fn-sync-client.app",
    "com.fn-sync-client-dev.app",
];

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SyncRootMetadata {
    pub display_name: Option<String>,
    pub aumid: Option<String>,
    pub icon_resource: Option<String>,
    pub namespace_clsid: Option<String>,
    pub provider_id: Option<String>,
    pub paths: Vec<String>,
}

/// Checks whether a `SyncRootId` belongs to FnSync.
pub fn matches_sync_root_id(sync_root_id: &str) -> bool {
    let trimmed = sync_root_id.trim();
    let lower = trimmed.to_ascii_lowercase();
    BRAND_SYNC_ROOT_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(&prefix.to_ascii_lowercase()))
}

/// Checks whether a display name starts with `飞牛同步` or `FnSync` followed by a dash separator (`-`, `–`, `－`).
pub fn matches_brand_display_name(value: &str) -> bool {
    let trimmed = value.trim_start();
    let rest = if let Some(after) = trimmed.strip_prefix("飞牛同步") {
        after
    } else if trimmed
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("FnSync"))
    {
        &trimmed[6..]
    } else {
        return false;
    };

    let after_spaces = rest.trim_start();
    matches!(
        after_spaces.chars().next(),
        Some('-' | '\u{2013}' | '\u{FF0D}')
    )
}

/// Checks whether an icon path references `provider.ico` inside one of FnSync's brand directories.
pub fn matches_brand_icon_resource(icon_resource: &str) -> bool {
    let normalized = icon_resource.replace('/', "\\").to_ascii_lowercase();
    if !normalized.contains("provider.ico") {
        return false;
    }
    BRAND_ICON_SEGMENTS
        .iter()
        .any(|seg| normalized.contains(seg))
}

/// Checks whether an AUMID belongs to FnSync.
pub fn matches_aumid(aumid: &str) -> bool {
    let lower = aumid.trim().to_ascii_lowercase();
    BRAND_AUMID_IDENTIFIERS
        .iter()
        .any(|id| lower.contains(&id.to_ascii_lowercase()))
}

/// Checks whether a SyncRootManager subkey + its metadata matches FnSync.
pub fn matches_sync_root(sync_root_id: &str, meta: &SyncRootMetadata) -> bool {
    if matches_sync_root_id(sync_root_id) {
        return true;
    }
    if meta
        .provider_id
        .as_deref()
        .is_some_and(|pid| normalize_guid(pid).eq_ignore_ascii_case(PROVIDER_GUID_STR))
    {
        return true;
    }
    if meta
        .display_name
        .as_deref()
        .is_some_and(matches_brand_display_name)
    {
        return true;
    }
    if meta
        .icon_resource
        .as_deref()
        .is_some_and(matches_brand_icon_resource)
    {
        return true;
    }
    if meta.aumid.as_deref().is_some_and(matches_aumid) {
        return true;
    }
    false
}

/// Normalizes a GUID/CLSID string into lowercase `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` without outer braces for comparison.
pub fn normalize_guid(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .to_ascii_lowercase()
}

/// Formats a CLSID string consistently with braces in lowercase.
pub fn canonical_clsid(raw: &str) -> String {
    let inner = normalize_guid(raw);
    if inner.is_empty() {
        String::new()
    } else {
        format!("{{{inner}}}")
    }
}

/// Extracts task IDs matching `Task-<id>` or `task-<id>` from a SyncRootId.
pub fn extract_task_ids(sync_root_id: &str, out: &mut HashSet<String>) {
    let bytes = sync_root_id.as_bytes();
    let needle = b"task-";
    let mut i = 0;
    while i + needle.len() < bytes.len() {
        if bytes[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            let start = i + needle.len();
            let mut end = start;
            while end < bytes.len() {
                let b = bytes[end];
                if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                    end += 1;
                } else {
                    break;
                }
            }
            if end > start {
                if let Ok(id) = std::str::from_utf8(&bytes[start..end]) {
                    out.insert(id.to_string());
                }
            }
            i = end;
        } else {
            i += 1;
        }
    }
}

/// Parses a `REG_MULTI_SZ` UTF-16 buffer (null-separated, double-null-terminated) into non-empty strings.
pub fn parse_multi_sz(words: &[u16]) -> Vec<String> {
    let mut out = Vec::new();
    for slice in words.split(|&w| w == 0) {
        if slice.is_empty() {
            break;
        }
        let s = String::from_utf16_lossy(slice).trim().to_string();
        if !s.is_empty() {
            out.push(s);
        }
    }
    out
}

/// Parses a single `REG_SZ` / `REG_EXPAND_SZ` UTF-16 buffer, trimming trailing NULs.
pub fn parse_utf16_sz(words: &[u16]) -> String {
    let end = words.iter().position(|&w| w == 0).unwrap_or(words.len());
    String::from_utf16_lossy(&words[..end])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliMode {
    Uninstall,
    Status,
    MissingGuard,
}

pub fn parse_cli_args<I, S>(args: I) -> CliMode
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut has_uninstall = false;
    let mut has_status = false;
    for arg in args.into_iter().skip(1) {
        match arg.as_ref() {
            "--from-uninstall" => has_uninstall = true,
            "--status" => has_status = true,
            _ => {}
        }
    }
    if has_uninstall {
        CliMode::Uninstall
    } else if has_status {
        CliMode::Status
    } else {
        CliMode::MissingGuard
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_requires_from_uninstall_or_status() {
        assert_eq!(parse_cli_args(["provider.exe"]), CliMode::MissingGuard);
        assert_eq!(
            parse_cli_args(["provider.exe", "--help"]),
            CliMode::MissingGuard
        );
        assert_eq!(
            parse_cli_args(["provider.exe", "--from-uninstall"]),
            CliMode::Uninstall
        );
        assert_eq!(
            parse_cli_args(["provider.exe", "--status"]),
            CliMode::Status
        );
    }

    #[test]
    fn sync_root_id_matching() {
        assert!(matches_sync_root_id("FnSync!S-1-5-21-1001!Task-12"));
        assert!(matches_sync_root_id("com.fn-sync-client.app_63bvr9rkhv4y8!S-1-5!Task-9"));
        assert!(matches_sync_root_id("com.fn-sync-client-dev.app_abc!Task-1"));
        assert!(!matches_sync_root_id("OneDrive!S-1-5-21-1001!Personal"));
    }

    #[test]
    fn display_name_dash_variants() {
        assert!(matches_brand_display_name("飞牛同步 - 我的NAS"));
        assert!(matches_brand_display_name("飞牛同步-工作"));
        assert!(matches_brand_display_name("飞牛同步–文档"));
        assert!(matches_brand_display_name("飞牛同步－备份"));
        assert!(matches_brand_display_name("FnSync - Office"));
        assert!(matches_brand_display_name("fnsync-dev"));
        assert!(!matches_brand_display_name("飞牛同步"));
        assert!(!matches_brand_display_name("OneDrive - FnSync"));
    }

    #[test]
    fn icon_resource_matching() {
        assert!(matches_brand_icon_resource(
            r"C:\Users\Sunny\AppData\Local\飞牛同步\assets\provider.ico,0"
        ));
        assert!(matches_brand_icon_resource(
            r"D:\Apps\FnSync\provider.ico"
        ));
        assert!(matches_brand_icon_resource(
            r"C:\Program Files\fn-sync-client\assets\provider.ico"
        ));
        assert!(matches_brand_icon_resource(
            r"C:/opt/fn_sync_client/provider.ico"
        ));
        assert!(!matches_brand_icon_resource(r"C:\OtherApp\provider.ico"));
        assert!(!matches_brand_icon_resource(r"C:\飞牛同步\other.ico"));
    }

    #[test]
    fn extract_task_ids_from_sync_root() {
        let mut ids = HashSet::new();
        extract_task_ids("FnSync!S-1-5-21-123!Task-42", &mut ids);
        extract_task_ids("com.fn-sync-client.app_xyz!S-1-5!task-99!extra", &mut ids);
        assert!(ids.contains("42"));
        assert!(ids.contains("99"));
        assert_eq!(ids.len(), 2);
    }

    #[test]
    fn multi_sz_parsing() {
        let mut buf: Vec<u16> = "C:\\Sync\\A".encode_utf16().collect();
        buf.push(0);
        buf.extend("D:\\Sync\\B".encode_utf16());
        buf.push(0);
        buf.push(0);
        assert_eq!(parse_multi_sz(&buf), vec!["C:\\Sync\\A", "D:\\Sync\\B"]);
    }
}
