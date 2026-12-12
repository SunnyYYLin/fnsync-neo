//! File, extension, size, regex, symlink, and selective-sync folder filtering (`filter.rs`).
//!
//! Matches `docs/01-frontend-and-db.md` §5 and `docs/04-cfapi-sync-engine.md` §6.3.

use std::collections::HashSet;

use fnsync_proto::models::{
    FilterRule, BUILTIN_SAFARI_DOWNLOAD_REGEX, BUILTIN_TEMP_FILE_REGEX, FILTER_EXT_EMPTY_SENTINEL,
};
use regex::{Regex, RegexSet};

use crate::error::CoreResult;

/// Reason an entry was excluded by [`FilterEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilterReason {
    /// Entry is a symbolic link / reparse symlink.
    Symlink,
    /// Matched built-in temporary/conflict file regex or `.fnsync_tmp` staging file.
    TempOrConflictFile,
    /// Matched Safari `.download` package regex.
    SafariDownloadPackage,
    /// Any path segment begins with `.` while `ignore_dotfiles` is enabled.
    Dotfile,
    /// File extension matched `ignore_extensions` (or system `tmp`/`temp`).
    Extension(String),
    /// File size is strictly smaller than `size_lower_bound`.
    BelowSizeLowerBound {
        /// Actual file size in bytes.
        size: u64,
        /// Configured minimum bound in bytes.
        min: u64,
    },
    /// File size is strictly larger than `size_upper_bound`.
    AboveSizeUpperBound {
        /// Actual file size in bytes.
        size: u64,
        /// Configured maximum bound in bytes.
        max: u64,
    },
    /// Path matched a selective-sync excluded folder in `folder_filters`.
    SelectiveFolder(String),
    /// Matched a user-supplied custom exclusion regex.
    CustomRegex(String),
}

/// Evaluation result returned by [`FilterEngine::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilterDecision {
    /// Entry should be synchronized.
    Allow,
    /// Entry should be skipped for the given [`FilterReason`].
    Ignore(FilterReason),
}

impl FilterDecision {
    /// Returns `true` when the entry is allowed.
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow)
    }

    /// Returns `true` when the entry is ignored.
    pub fn is_ignored(&self) -> bool {
        matches!(self, Self::Ignore(_))
    }
}

/// Compiled filter evaluator combining [`FilterRule`], built-in regexes, and `folder_filters`.
#[derive(Clone, Debug)]
pub struct FilterEngine {
    rule: FilterRule,
    ignored_exts: HashSet<String>,
    temp_regex: Regex,
    safari_regex: Regex,
    folder_regex: Option<Regex>,
    excluded_folders: Vec<String>,
    custom_regexes: Option<RegexSet>,
    custom_patterns: Vec<String>,
}

impl FilterEngine {
    /// Compiles a [`FilterEngine`] from a [`FilterRule`] and selective-sync excluded relative paths.
    pub fn new(mut rule: FilterRule, excluded_folders: Vec<String>) -> CoreResult<Self> {
        // Validate & normalize; fall back to defaults if invalid bounds (`04` §6.3).
        if let Err(e) = rule.validate_and_normalize() {
            tracing::warn!("invalid filter rule ({e}), falling back to default bounds");
            rule = FilterRule::default();
        }

        let mut ignored_exts = HashSet::new();
        if rule.enable_ignore_ext {
            for ext in &rule.ignore_extensions {
                let norm = ext.trim().trim_start_matches('.').to_ascii_lowercase();
                if !norm.is_empty() && norm != FILTER_EXT_EMPTY_SENTINEL {
                    ignored_exts.insert(norm);
                }
            }
        }

        let temp_regex = Regex::new(BUILTIN_TEMP_FILE_REGEX)?;
        let safari_regex = Regex::new(BUILTIN_SAFARI_DOWNLOAD_REGEX)?;

        let normalized_folders: Vec<String> = excluded_folders
            .into_iter()
            .map(|p| normalize_rel_path(&p))
            .filter(|p| !p.is_empty())
            .collect();
        let folder_regex = build_folder_filter_regex(&normalized_folders)?;

        Ok(Self {
            rule,
            ignored_exts,
            temp_regex,
            safari_regex,
            folder_regex,
            excluded_folders: normalized_folders,
            custom_regexes: None,
            custom_patterns: Vec::new(),
        })
    }

    /// Attaches optional custom regex exclusion patterns.
    pub fn with_custom_regexes(mut self, patterns: Vec<String>) -> CoreResult<Self> {
        if patterns.is_empty() {
            self.custom_regexes = None;
            self.custom_patterns.clear();
        } else {
            self.custom_regexes = Some(RegexSet::new(&patterns)?);
            self.custom_patterns = patterns;
        }
        Ok(self)
    }

    /// Returns the active [`FilterRule`].
    pub fn rule(&self) -> &FilterRule {
        &self.rule
    }

    /// Returns the normalized selective-sync excluded folders.
    pub fn excluded_folders(&self) -> &[String] {
        &self.excluded_folders
    }

    /// Evaluates whether a relative path should be synchronized or ignored.
    pub fn evaluate(
        &self,
        rel_path: &str,
        is_dir: bool,
        file_size: Option<u64>,
        is_symlink: bool,
    ) -> FilterDecision {
        if is_symlink {
            return FilterDecision::Ignore(FilterReason::Symlink);
        }

        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return FilterDecision::Allow;
        }

        // Selective folder filter (`04` §6.3 `^(?:<dir>(?:/.*|$))`).
        if let Some(re) = &self.folder_regex {
            if re.is_match(&norm) {
                let matched = self
                    .excluded_folders
                    .iter()
                    .find(|dir| norm == **dir || norm.starts_with(&format!("{dir}/")))
                    .cloned()
                    .unwrap_or_else(|| norm.clone());
                return FilterDecision::Ignore(FilterReason::SelectiveFolder(matched));
            }
        }

        let file_name = norm.rsplit('/').next().unwrap_or(&norm);

        // Built-in staging / temporary / conflict file checks.
        if file_name.ends_with(".fnsync_tmp") || self.temp_regex.is_match(file_name) {
            return FilterDecision::Ignore(FilterReason::TempOrConflictFile);
        }
        if self.safari_regex.is_match(&format!("/{norm}")) {
            return FilterDecision::Ignore(FilterReason::SafariDownloadPackage);
        }

        // Dotfile check across every path segment.
        if self.rule.ignore_dotfiles
            && norm
                .split('/')
                .any(|seg| seg.starts_with('.') && seg != "." && seg != "..")
        {
            return FilterDecision::Ignore(FilterReason::Dotfile);
        }

        if !is_dir {
            // Extension check (`tmp` and `temp` are always filtered per UI hint `01` §5.1).
            if let Some(ext) = file_name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()) {
                if ext == "tmp" || ext == "temp" || self.ignored_exts.contains(&ext) {
                    return FilterDecision::Ignore(FilterReason::Extension(ext));
                }
            }

            if let Some(sz) = file_size {
                if self.rule.enable_size_lower && sz < self.rule.size_lower_bound {
                    return FilterDecision::Ignore(FilterReason::BelowSizeLowerBound {
                        size: sz,
                        min: self.rule.size_lower_bound,
                    });
                }
                if self.rule.enable_size_upper && sz > self.rule.size_upper_bound {
                    return FilterDecision::Ignore(FilterReason::AboveSizeUpperBound {
                        size: sz,
                        max: self.rule.size_upper_bound,
                    });
                }
            }
        }

        if let Some(set) = &self.custom_regexes {
            let matches = set.matches(&norm);
            if let Some(idx) = matches.iter().next() {
                let pat = self
                    .custom_patterns
                    .get(idx)
                    .cloned()
                    .unwrap_or_default();
                return FilterDecision::Ignore(FilterReason::CustomRegex(pat));
            }
        }

        FilterDecision::Allow
    }
}

/// Normalizes a relative path (`\` -> `/`, trims leading/trailing `/` and `./`).
pub fn normalize_rel_path(path: &str) -> String {
    let mut s = path.replace('\\', "/");
    while s.starts_with("./") {
        s = s[2..].to_string();
    }
    s.trim_matches('/').to_string()
}

/// Builds the combined selective-sync folder filter regex (`04` §6.3: `^(?:dir1(?:/.*|$)|dir2(?:/.*|$))`).
pub fn build_folder_filter_regex(excluded_folders: &[String]) -> CoreResult<Option<Regex>> {
    let parts: Vec<String> = excluded_folders
        .iter()
        .map(|d| normalize_rel_path(d))
        .filter(|d| !d.is_empty())
        .map(|d| format!("(?:{}(?:/.*|$))", regex::escape(&d)))
        .collect();
    if parts.is_empty() {
        return Ok(None);
    }
    let pattern = format!("^(?:{})$", parts.join("|"));
    Ok(Some(Regex::new(&pattern)?))
}

/// Generates a conflict-copy filename containing `"Conflicted Copy"` so [`FilterEngine`] keeps it
/// locally without re-uploading (`04` §6.3).
pub fn build_conflict_path(rel_path: &str, device_label: &str, unix_secs: u64) -> String {
    let norm = normalize_rel_path(rel_path);
    let (dir, name) = match norm.rsplit_once('/') {
        Some((d, n)) => (Some(d), n),
        None => (None, norm.as_str()),
    };
    let clean_label: String = device_label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let tag = if clean_label.is_empty() {
        format!("Conflicted Copy {unix_secs}")
    } else {
        format!("Conflicted Copy {clean_label} {unix_secs}")
    };

    let conflict_name = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({tag}).{ext}"),
        _ => format!("{name} ({tag})"),
    };

    match dir {
        Some(d) if !d.is_empty() => format!("{d}/{conflict_name}"),
        _ => conflict_name,
    }
}

/// Returns `true` when `path` selects an empty path, a Windows drive root (`C:`, `C:\`, `\\?\C:\`),
/// or a bare UNC server/share root (`\\server` or `\\server\share`) that must not be bound as a sync root (`0.2.6`).
pub fn is_forbidden_drive_root(path: &str, _open_cloud: bool) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return true;
    }

    let mut norm = trimmed.replace('/', "\\");
    if let Some(rest) = norm.strip_prefix(r"\\?\UNC\") {
        norm = format!(r"\\{rest}");
    } else if let Some(rest) = norm.strip_prefix(r"\\?\") {
        norm = rest.to_string();
    }

    let bytes = norm.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = norm[2..].trim_matches('\\');
        return rest.is_empty();
    }

    if let Some(unc_rest) = norm.strip_prefix(r"\\") {
        let segments: Vec<&str> = unc_rest
            .split('\\')
            .filter(|s| !s.is_empty())
            .collect();
        return segments.len() <= 2;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_forbidden_drive_root_blocks_drive_and_unc_roots_only() {
        assert!(is_forbidden_drive_root("", false));
        assert!(is_forbidden_drive_root("C:", false));
        assert!(is_forbidden_drive_root(r"C:\", true));
        assert!(is_forbidden_drive_root("D:/", false));
        assert!(is_forbidden_drive_root(r"\\?\E:\", true));
        assert!(is_forbidden_drive_root(r"\\nas\share", false));
        assert!(!is_forbidden_drive_root(r"C:\Users\Sunny\Test", true));
        assert!(!is_forbidden_drive_root(r"D:\Sync", false));
        assert!(!is_forbidden_drive_root(r"\\nas\share\Docs", false));
    }
}
