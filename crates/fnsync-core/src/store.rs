//! Unified single-database WAL SQLite persistence store (`fnsync_state.sqlite`).
//!
//! Replaces the legacy 5-store split (`database.sqlite`, `log.sqlite`, `base_versions.sqlite`,
//! RocksDB `file_index_task_<id>`, and `<task_id>_folder_settings.dat`) with one WAL-mode
//! `rusqlite` database (`docs/01-frontend-and-db.md` §8, `docs/04-cfapi-sync-engine.md` §7-§8).

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fnsync_proto::models::{
    FileStatus, FilterRule, GetLogsParams, LogEntry, LogRow, NasAccount, NodeData, NodeType,
    QueryLogsResponse, SyncPrefer, SystemTableEntry, Task, TaskEntryCreate, TaskEntryUpdate,
    TaskFilterRuleDb, TaskStatus, ROOT_NODE_ID,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Row, Transaction};

use crate::error::{CoreError, CoreResult};

/// Current schema version stored in `store_meta`.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Nullable column names supported by [`Store::get_nodes_with_null_field`] (`01` §2.7 & §2.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NullableNodeField {
    /// `version`
    Version,
    /// `file_index`
    FileIndex,
    /// `file_size`
    FileSize,
    /// `file_hash`
    Hash,
    /// `updated_at`
    UpdateAt,
}

impl NullableNodeField {
    /// Parses the frontend string (`"version"`, `"file_index"`, `"file_size"`, `"hash"`, `"update_at"`).
    pub fn parse(s: &str) -> CoreResult<Self> {
        match s {
            "version" => Ok(Self::Version),
            "file_index" => Ok(Self::FileIndex),
            "file_size" => Ok(Self::FileSize),
            "hash" => Ok(Self::Hash),
            "update_at" => Ok(Self::UpdateAt),
            other => Err(CoreError::InvalidState(format!(
                "unknown nullable node field: {other}"
            ))),
        }
    }

    const fn column_name(self) -> &'static str {
        match self {
            Self::Version => "version",
            Self::FileIndex => "file_index",
            Self::FileSize => "file_size",
            Self::Hash => "file_hash",
            Self::UpdateAt => "updated_at",
        }
    }
}

/// Persisted `file_nodes` row including `NodeData` and Cloud Files / sync state columns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileNodeRecord {
    /// Core 15-field [`NodeData`].
    pub node: NodeData,
    /// Content version counter (`04` §8.2).
    pub content_version: i64,
    /// Windows `CF_PIN_STATE` (`0=Unspecified, 1=Pinned, 2=Unpinned, 3=Excluded, 4=Inherit`).
    pub cf_pin_state: i32,
    /// Windows `CF_IN_SYNC_STATE` (`0=NotInSync, 1=InSync`).
    pub cf_in_sync: i32,
    /// Whether the placeholder payload is locally hydrated (`0/1`).
    pub hydrated: bool,
    /// Sync item status (`0=Synced/Idle, 1=Pending, 2=Syncing, 3=Error`).
    pub sync_status: i32,
}

impl FileNodeRecord {
    /// Constructs a [`FileNodeRecord`] from [`NodeData`] with default Cloud Files flags.
    pub fn from_node(node: NodeData) -> Self {
        let cf_pin_state = if node.pinned { 1 } else { 0 };
        Self {
            node,
            content_version: 0,
            cf_pin_state,
            cf_in_sync: 0,
            hydrated: false,
            sync_status: 0,
        }
    }
}

/// Persisted 3-way diff baseline entry (`file_base_versions`, `04` §7.1 & §8.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseVersionRecord {
    /// Local task sync root.
    pub local_root: String,
    /// Remote task sync root.
    pub remote_root: String,
    /// Local path (normalized).
    pub local_path: String,
    /// Remote relative or full path (normalized).
    pub remote_path: String,
    /// Last synced NAS server version.
    pub server_version: i64,
    /// Last synced content version.
    pub content_version: i64,
    /// Local file size at sync time.
    pub local_size: Option<i64>,
    /// Local file mtime (Unix seconds) at sync time.
    pub local_mtime: Option<i64>,
    /// Last update timestamp (Unix seconds).
    pub updated_at: i64,
}

/// NAS account insertion input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NasAccountCreate {
    /// NAS hardware machine ID.
    pub nas_id: String,
    /// User ID.
    pub uid: u64,
    /// NAS hostname / display name.
    pub nas_name: String,
    /// Normalized `<host>:<port>`.
    pub address: String,
    /// Connection mode (`"ip"` / `"host"`).
    pub conn_type: String,
    /// Username.
    pub username: String,
    /// Legacy encrypted password payload.
    pub secret_data: String,
    /// Long-lived renewal token.
    pub long_token: String,
    /// Short-lived session token.
    pub token: String,
    /// Status code (`0` = OK).
    pub failed_code: i64,
    /// RSA public key PEM.
    pub pub_key: String,
    /// Base64 HMAC secret.
    pub secret: String,
    /// Session `si` string.
    pub si: String,
    /// Local PC hostname.
    pub computer_name: String,
    /// NAS trimOS / fnOS version.
    pub fnos_version: String,
    /// Optional OAuth cookie.
    pub cookie: String,
}

/// Summary of migrated rows when importing from legacy SQLite / `.dat` files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MigrationReport {
    /// Migrated `system_table` rows.
    pub system_entries: usize,
    /// Migrated `nas_accounts` rows.
    pub nas_accounts: usize,
    /// Migrated `tasks` rows.
    pub tasks: usize,
    /// Migrated `task_filter_rules` rows.
    pub filter_rules: usize,
    /// Migrated `logs` rows.
    pub logs: usize,
    /// Migrated `file_base_versions` rows.
    pub base_versions: usize,
    /// Migrated `folder_filters` rows from `<task_id>_folder_settings.dat`.
    pub folder_filters: usize,
}

/// Thread-safe handle to the unified WAL SQLite store (`fnsync_state.sqlite`).
#[derive(Clone, Debug)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    is_memory: bool,
}

impl Store {
    /// Opens (or creates) a WAL-mode SQLite database at `path` and applies schema migrations.
    pub fn open(path: impl AsRef<Path>) -> CoreResult<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            is_memory: false,
        };
        store.configure_pragmas(false)?;
        store.init_and_migrate()?;
        Ok(store)
    }

    /// Opens an isolated in-memory SQLite store (for unit/integration tests).
    pub fn open_in_memory() -> CoreResult<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            is_memory: true,
        };
        store.configure_pragmas(true)?;
        store.init_and_migrate()?;
        Ok(store)
    }

    fn lock_conn(&self) -> CoreResult<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| CoreError::InvalidState("sqlite connection mutex poisoned".into()))
    }

    fn configure_pragmas(&self, in_memory: bool) -> CoreResult<()> {
        let conn = self.lock_conn()?;
        conn.busy_timeout(Duration::from_millis(5000))?;
        let journal = if in_memory { "MEMORY" } else { "WAL" };
        conn.execute_batch(&format!(
            "PRAGMA journal_mode = {journal};
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;
             PRAGMA wal_autocheckpoint = 1000;"
        ))?;
        Ok(())
    }

    fn init_and_migrate(&self) -> CoreResult<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;

        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS store_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS system_table (
                key VARCHAR PRIMARY KEY ON CONFLICT IGNORE,
                value VARCHAR NOT NULL
            );

            CREATE TABLE IF NOT EXISTS nas_accounts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nas_id TEXT NOT NULL,
                uid INTEGER NOT NULL,
                nas_name TEXT NOT NULL,
                address TEXT NOT NULL,
                username TEXT NOT NULL,
                conn_type TEXT NOT NULL,
                secret_data TEXT NOT NULL DEFAULT '',
                long_token TEXT NOT NULL DEFAULT '',
                token TEXT NOT NULL DEFAULT '',
                failed_code INTEGER NOT NULL DEFAULT 0,
                pub_key TEXT NOT NULL,
                secret TEXT NOT NULL,
                si TEXT NOT NULL,
                computer_name TEXT DEFAULT '',
                fnos_version TEXT DEFAULT '',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                cookie TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                nas_acc_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                address TEXT NOT NULL,
                conn_type TEXT NOT NULL,
                uuid TEXT NOT NULL,
                identifier TEXT NOT NULL,
                mode TEXT NOT NULL,
                nas_path TEXT NOT NULL,
                pc_path TEXT NOT NULL,
                status INTEGER NOT NULL,
                is_init_sync INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                open_cloud INTEGER NOT NULL DEFAULT 0,
                open_mirror INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS task_filter_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id INTEGER NOT NULL,
                ignore_dotfiles INTEGER NOT NULL,
                enable_ignore_ext INTEGER NOT NULL,
                ignore_extensions TEXT,
                enable_size_lower INTEGER NOT NULL,
                size_lower_bound INTEGER,
                enable_size_upper INTEGER NOT NULL,
                size_upper_bound INTEGER,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_task_filter_rules_task_id
                ON task_filter_rules(task_id);

            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id INTEGER NOT NULL,
                is_dir INTEGER NOT NULL,
                name TEXT NOT NULL,
                path TEXT NOT NULL,
                sync_folder TEXT NOT NULL,
                action_code INTEGER NOT NULL,
                status INTEGER NOT NULL,
                failed_code INTEGER NOT NULL DEFAULT 0,
                failed_text TEXT,
                payload TEXT,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_logs_created_at ON logs(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_logs_action_code ON logs(action_code);
            CREATE INDEX IF NOT EXISTS idx_logs_name ON logs(name);
            CREATE INDEX IF NOT EXISTS idx_logs_status ON logs(status);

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

            CREATE TABLE IF NOT EXISTS file_nodes (
                task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
                node_id TEXT NOT NULL,
                parent_id TEXT,
                name TEXT NOT NULL,
                node_type TEXT NOT NULL CHECK (node_type IN ('file', 'dir')),
                status INTEGER NOT NULL DEFAULT 3,
                version INTEGER,
                content_version INTEGER NOT NULL DEFAULT 0,
                local_modified_at INTEGER,
                nas_modified_at INTEGER,
                file_index INTEGER,
                file_size INTEGER,
                file_hash TEXT,
                pinned INTEGER NOT NULL DEFAULT 0,
                cf_pin_state INTEGER NOT NULL DEFAULT 0,
                cf_in_sync INTEGER NOT NULL DEFAULT 0,
                hydrated INTEGER NOT NULL DEFAULT 0,
                sync_status INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (task_id, node_id),
                UNIQUE (task_id, parent_id, name)
            );
            CREATE INDEX IF NOT EXISTS idx_file_nodes_file_index
                ON file_nodes(task_id, file_index) WHERE file_index IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_file_nodes_hash
                ON file_nodes(task_id, file_hash) WHERE file_hash IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_file_nodes_status
                ON file_nodes(task_id, status);
            CREATE INDEX IF NOT EXISTS idx_file_nodes_parent
                ON file_nodes(task_id, parent_id);

            CREATE TABLE IF NOT EXISTS folder_filters (
                task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
                remote_path TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (task_id, remote_path)
            );",
        )?;

        // Idempotent upgrades for databases that originated from older schemas without new columns.
        ensure_column_exists(&tx, "nas_accounts", "cookie", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column_exists(&tx, "tasks", "open_cloud", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column_exists(&tx, "tasks", "open_mirror", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column_exists(&tx, "file_nodes", "content_version", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column_exists(&tx, "file_nodes", "cf_pin_state", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column_exists(&tx, "file_nodes", "cf_in_sync", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column_exists(&tx, "file_nodes", "hydrated", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column_exists(&tx, "file_nodes", "sync_status", "INTEGER NOT NULL DEFAULT 0")?;

        tx.execute(
            "INSERT INTO store_meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![CURRENT_SCHEMA_VERSION.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Runs a caller-supplied closure inside a single SQLite write transaction.
    pub fn with_transaction<F, R>(&self, f: F) -> CoreResult<R>
    where
        F: FnOnce(&Transaction<'_>) -> CoreResult<R>,
    {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        let res = f(&tx)?;
        tx.commit()?;
        Ok(res)
    }

    /// Queries the current `PRAGMA journal_mode` value (lowercase).
    pub fn journal_mode(&self) -> CoreResult<String> {
        let conn = self.lock_conn()?;
        let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        Ok(mode.to_ascii_lowercase())
    }

    /// Reads the stored schema version from `store_meta`.
    pub fn schema_version(&self) -> CoreResult<u32> {
        let conn = self.lock_conn()?;
        let v: Option<String> = conn
            .query_row(
                "SELECT value FROM store_meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v.and_then(|s| s.parse::<u32>().ok()).unwrap_or(0))
    }

    // -----------------------------------------------------------------------
    // system_table CRUD
    // -----------------------------------------------------------------------

    /// Returns all entries in `system_table`.
    pub fn get_all_settings(&self) -> CoreResult<Vec<SystemTableEntry>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare("SELECT key, value FROM system_table ORDER BY key ASC")?;
        let rows = stmt
            .query_map([], |r| {
                Ok(SystemTableEntry {
                    key: r.get(0)?,
                    value: r.get(1)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Gets a single setting value from `system_table`.
    pub fn get_setting(&self, key: &str) -> CoreResult<Option<String>> {
        let conn = self.lock_conn()?;
        let val = conn
            .query_row(
                "SELECT value FROM system_table WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val)
    }

    /// Upserts a setting into `system_table`.
    pub fn set_setting(&self, key: &str, value: &str) -> CoreResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO system_table (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Reads the conflict winner preference (`system_table.sync_prefer`), defaulting to [`SyncPrefer::Remote`].
    pub fn get_sync_prefer(&self) -> CoreResult<SyncPrefer> {
        let raw = self.get_setting("sync_prefer")?;
        Ok(raw
            .as_deref()
            .and_then(|v| v.parse::<SyncPrefer>().ok())
            .unwrap_or(SyncPrefer::Remote))
    }

    // -----------------------------------------------------------------------
    // nas_accounts CRUD
    // -----------------------------------------------------------------------

    /// Inserts a new NAS account and returns its assigned `id`.
    pub fn insert_nas_account(&self, acc: &NasAccountCreate) -> CoreResult<i64> {
        let now = now_millis();
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO nas_accounts (
                nas_id, uid, nas_name, address, username, conn_type,
                secret_data, long_token, token, failed_code, pub_key, secret,
                si, computer_name, fnos_version, created_at, updated_at, cookie
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                acc.nas_id,
                acc.uid as i64,
                acc.nas_name,
                acc.address,
                acc.username,
                acc.conn_type,
                acc.secret_data,
                acc.long_token,
                acc.token,
                acc.failed_code,
                acc.pub_key,
                acc.secret,
                acc.si,
                acc.computer_name,
                acc.fnos_version,
                now,
                now,
                acc.cookie
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Lists all NAS accounts.
    pub fn get_all_nas_accounts(&self) -> CoreResult<Vec<NasAccount>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, nas_id, uid, nas_name, address, username, conn_type,
                    secret_data, long_token, token, failed_code, pub_key, secret,
                    si, COALESCE(computer_name, ''), COALESCE(fnos_version, ''),
                    created_at, updated_at, COALESCE(cookie, '')
             FROM nas_accounts ORDER BY id ASC",
        )?;
        let rows = stmt
            .query_map([], map_nas_account_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Fetches a NAS account by primary key `id`.
    pub fn get_nas_account_by_id(&self, id: i64) -> CoreResult<Option<NasAccount>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT id, nas_id, uid, nas_name, address, username, conn_type,
                        secret_data, long_token, token, failed_code, pub_key, secret,
                        si, COALESCE(computer_name, ''), COALESCE(fnos_version, ''),
                        created_at, updated_at, COALESCE(cookie, '')
                 FROM nas_accounts WHERE id = ?1",
                params![id],
                map_nas_account_row,
            )
            .optional()?;
        Ok(row)
    }

    /// Fetches a NAS account by `nas_id` (`machineId`).
    pub fn get_nas_account_by_nas_id(&self, nas_id: &str) -> CoreResult<Option<NasAccount>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT id, nas_id, uid, nas_name, address, username, conn_type,
                        secret_data, long_token, token, failed_code, pub_key, secret,
                        si, COALESCE(computer_name, ''), COALESCE(fnos_version, ''),
                        created_at, updated_at, COALESCE(cookie, '')
                 FROM nas_accounts WHERE nas_id = ?1 LIMIT 1",
                params![nas_id],
                map_nas_account_row,
            )
            .optional()?;
        Ok(row)
    }

    /// Fetches a NAS account by `(address, username)`.
    pub fn get_nas_account_by_address_and_username(
        &self,
        address: &str,
        username: &str,
    ) -> CoreResult<Option<NasAccount>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT id, nas_id, uid, nas_name, address, username, conn_type,
                        secret_data, long_token, token, failed_code, pub_key, secret,
                        si, COALESCE(computer_name, ''), COALESCE(fnos_version, ''),
                        created_at, updated_at, COALESCE(cookie, '')
                 FROM nas_accounts WHERE address = ?1 AND username = ?2 LIMIT 1",
                params![address, username],
                map_nas_account_row,
            )
            .optional()?;
        Ok(row)
    }

    /// Updates connection type and address on both `nas_accounts` and its dependent `tasks`.
    pub fn update_nas_conn_type(&self, id: i64, conn_type: &str, address: &str) -> CoreResult<()> {
        let now = now_millis();
        self.with_transaction(|tx| {
            let changed = tx.execute(
                "UPDATE nas_accounts SET conn_type = ?1, address = ?2, updated_at = ?3 WHERE id = ?4",
                params![conn_type, address, now, id],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("nas_account {id}")));
            }
            tx.execute(
                "UPDATE tasks SET conn_type = ?1, address = ?2, updated_at = ?3 WHERE nas_acc_id = ?4",
                params![conn_type, address, now, id],
            )?;
            Ok(())
        })
    }

    /// Updates OAuth / session credentials on an existing NAS account.
    pub fn update_nas_account_by_auth(
        &self,
        id: i64,
        username: &str,
        token: &str,
        long_token: &str,
        secret: &str,
        cookie: &str,
    ) -> CoreResult<()> {
        let now = now_millis();
        let conn = self.lock_conn()?;
        let changed = conn.execute(
            "UPDATE nas_accounts
             SET username = ?1, token = ?2, long_token = ?3, secret = ?4, cookie = ?5,
                 failed_code = 0, updated_at = ?6
             WHERE id = ?7",
            params![username, token, long_token, secret, cookie, now, id],
        )?;
        if changed == 0 {
            return Err(CoreError::NotFound(format!("nas_account {id}")));
        }
        Ok(())
    }

    /// Updates token/long_token after `user.tokenLogin` renewal.
    pub fn update_nas_tokens(
        &self,
        id: i64,
        token: &str,
        long_token: Option<&str>,
    ) -> CoreResult<()> {
        let now = now_millis();
        let conn = self.lock_conn()?;
        let changed = if let Some(lt) = long_token {
            conn.execute(
                "UPDATE nas_accounts SET token = ?1, long_token = ?2, failed_code = 0, updated_at = ?3 WHERE id = ?4",
                params![token, lt, now, id],
            )?
        } else {
            conn.execute(
                "UPDATE nas_accounts SET token = ?1, failed_code = 0, updated_at = ?2 WHERE id = ?3",
                params![token, now, id],
            )?
        };
        if changed == 0 {
            return Err(CoreError::NotFound(format!("nas_account {id}")));
        }
        Ok(())
    }

    /// Updates `failed_code` on a NAS account.
    pub fn update_nas_failed_code(&self, id: i64, failed_code: i64) -> CoreResult<()> {
        let now = now_millis();
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE nas_accounts SET failed_code = ?1, updated_at = ?2 WHERE id = ?3",
            params![failed_code, now, id],
        )?;
        Ok(())
    }

    /// Deletes a NAS account, failing with `exists_task_failed` if any task references it (`01` §2.5).
    pub fn delete_nas_account(&self, id: i64) -> CoreResult<()> {
        self.with_transaction(|tx| {
            let task_count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM tasks WHERE nas_acc_id = ?1",
                params![id],
                |r| r.get(0),
            )?;
            if task_count > 0 {
                return Err(CoreError::Constraint("exists_task_failed".into()));
            }
            let changed = tx.execute("DELETE FROM nas_accounts WHERE id = ?1", params![id])?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("nas_account {id}")));
            }
            Ok(())
        })
    }

    // -----------------------------------------------------------------------
    // tasks + task_filter_rules CRUD
    // -----------------------------------------------------------------------

    /// Creates a task, its `task_filter_rules` row, and its root `file_nodes` entry atomically.
    pub fn create_task(&self, input: &TaskEntryCreate) -> CoreResult<i64> {
        let now_ms = now_millis();
        let now_s = now_secs();
        let mut rule = FilterRule::from_db(&input.filter_rule);
        rule.validate_and_normalize()?;
        let db_rule = rule.to_db();

        self.with_transaction(|tx| {
            let target_nas = normalize_nas_path_for_dup_check(&input.nas_path);
            let mut stmt = tx.prepare(
                "SELECT nas_acc_id, name, nas_path, pc_path FROM tasks ORDER BY id ASC",
            )?;
            let existing = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);

            for (nas_acc_id, name, nas_path, pc_path) in existing {
                if paths_overlap_windows(&input.pc_path, &pc_path) {
                    return Err(CoreError::Constraint(format!(
                        "path_overlap: local path '{}' overlaps existing task '{}' ('{}')",
                        input.pc_path, name, pc_path
                    )));
                }
                if nas_acc_id == input.nas_acc_id
                    && !target_nas.is_empty()
                    && normalize_nas_path_for_dup_check(&nas_path) == target_nas
                {
                    return Err(CoreError::Constraint(format!(
                        "nas_path_duplicate: NAS path '{}' is already bound to task '{}'",
                        input.nas_path, name
                    )));
                }
            }

            let open_cloud = input.mode.supports_open_cloud() && input.open_cloud;
            let open_mirror = !input.mode.supports_open_cloud() && input.open_mirror;
            tx.execute(
                "INSERT INTO tasks (
                    nas_acc_id, name, address, conn_type, uuid, identifier, mode,
                    nas_path, pc_path, status, is_init_sync, created_at, updated_at, open_cloud, open_mirror
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    input.nas_acc_id,
                    input.name,
                    input.address,
                    input.conn_type,
                    input.uuid,
                    input.identifier,
                    input.mode.as_str(),
                    input.nas_path,
                    input.pc_path,
                    input.status,
                    input.is_init_sync,
                    now_ms,
                    now_ms,
                    i32::from(open_cloud),
                    i32::from(open_mirror),
                ],
            )?;
            let task_id = tx.last_insert_rowid();

            tx.execute(
                "INSERT INTO task_filter_rules (
                    task_id, ignore_dotfiles, enable_ignore_ext, ignore_extensions,
                    enable_size_lower, size_lower_bound, enable_size_upper, size_upper_bound,
                    created_at, updated_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    task_id,
                    db_rule.ignore_dotfiles,
                    db_rule.enable_ignore_ext,
                    db_rule.ignore_extensions,
                    db_rule.enable_size_lower,
                    db_rule.size_lower_bound.parse::<i64>().ok(),
                    db_rule.enable_size_upper,
                    db_rule.size_upper_bound.parse::<i64>().ok(),
                    now_ms,
                    now_ms,
                ],
            )?;

            tx.execute(
                "INSERT INTO file_nodes (
                    task_id, node_id, parent_id, name, node_type, status,
                    created_at, updated_at
                ) VALUES (?1, ?2, NULL, '', 'dir', ?3, ?4, ?4)",
                params![task_id, ROOT_NODE_ID, FileStatus::Completed as i32, now_s],
            )?;

            Ok(task_id)
        })
    }

    /// Returns the predicted next `tasks.id` (`01` §2.7 `get_next_task_id`).
    pub fn get_next_task_id(&self) -> CoreResult<i64> {
        let conn = self.lock_conn()?;
        let seq: Option<i64> = conn
            .query_row(
                "SELECT seq FROM sqlite_sequence WHERE name = 'tasks'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(s) = seq {
            return Ok(s + 1);
        }
        let max_id: Option<i64> =
            conn.query_row("SELECT MAX(id) FROM tasks", [], |r| r.get(0))?;
        Ok(max_id.unwrap_or(0) + 1)
    }

    /// Fetches a task by ID.
    pub fn get_task(&self, id: i64) -> CoreResult<Option<Task>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT id, nas_acc_id, name, address, conn_type, uuid, identifier, mode,
                        nas_path, pc_path, status, is_init_sync, created_at, updated_at, open_cloud, open_mirror
                 FROM tasks WHERE id = ?1",
                params![id],
                map_task_row,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all tasks ordered by `id ASC`.
    pub fn get_all_tasks(&self) -> CoreResult<Vec<Task>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, nas_acc_id, name, address, conn_type, uuid, identifier, mode,
                    nas_path, pc_path, status, is_init_sync, created_at, updated_at, open_cloud, open_mirror
             FROM tasks ORDER BY id ASC",
        )?;
        let rows = stmt
            .query_map([], map_task_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Returns `(task_id, status)` pairs for a given `nas_acc_id` (`01` §2.7).
    pub fn get_tasks_id_and_status_by_nas_acc_id(
        &self,
        nas_acc_id: i64,
    ) -> CoreResult<Vec<(i64, i32)>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare("SELECT id, status FROM tasks WHERE nas_acc_id = ?1 ORDER BY id ASC")?;
        let rows = stmt
            .query_map(params![nas_acc_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Updates task name, mode, filter rule, and optional `open_cloud` / `open_mirror` flags.
    pub fn update_task(&self, id: i64, update: &TaskEntryUpdate) -> CoreResult<()> {
        let now_ms = now_millis();
        let mut rule = FilterRule::from_db(&update.filter_rule);
        rule.validate_and_normalize()?;
        let db_rule = rule.to_db();

        self.with_transaction(|tx| {
            let existing: Option<(i32, i32)> = tx
                .query_row(
                    "SELECT open_cloud, open_mirror FROM tasks WHERE id = ?1",
                    params![id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((cur_cloud, cur_mirror)) = existing else {
                return Err(CoreError::NotFound(format!("task {id}")));
            };
            let new_cloud = if update.mode.supports_open_cloud() {
                update.open_cloud.map(i32::from).unwrap_or(cur_cloud)
            } else {
                0
            };
            let new_mirror = if !update.mode.supports_open_cloud() {
                update.open_mirror.map(i32::from).unwrap_or(cur_mirror)
            } else {
                0
            };
            let changed = tx.execute(
                "UPDATE tasks SET name = ?1, mode = ?2, open_cloud = ?3, open_mirror = ?4, updated_at = ?5 WHERE id = ?6",
                params![
                    update.name,
                    update.mode.as_str(),
                    new_cloud,
                    new_mirror,
                    now_ms,
                    id
                ],
            )?;
            if changed == 0 {
                return Err(CoreError::NotFound(format!("task {id}")));
            }

            let rule_changed = tx.execute(
                "UPDATE task_filter_rules
                 SET ignore_dotfiles = ?1, enable_ignore_ext = ?2, ignore_extensions = ?3,
                     enable_size_lower = ?4, size_lower_bound = ?5,
                     enable_size_upper = ?6, size_upper_bound = ?7, updated_at = ?8
                 WHERE task_id = ?9",
                params![
                    db_rule.ignore_dotfiles,
                    db_rule.enable_ignore_ext,
                    db_rule.ignore_extensions,
                    db_rule.enable_size_lower,
                    db_rule.size_lower_bound.parse::<i64>().ok(),
                    db_rule.enable_size_upper,
                    db_rule.size_upper_bound.parse::<i64>().ok(),
                    now_ms,
                    id,
                ],
            )?;
            if rule_changed == 0 {
                tx.execute(
                    "INSERT INTO task_filter_rules (
                        task_id, ignore_dotfiles, enable_ignore_ext, ignore_extensions,
                        enable_size_lower, size_lower_bound, enable_size_upper, size_upper_bound,
                        created_at, updated_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    params![
                        id,
                        db_rule.ignore_dotfiles,
                        db_rule.enable_ignore_ext,
                        db_rule.ignore_extensions,
                        db_rule.enable_size_lower,
                        db_rule.size_lower_bound.parse::<i64>().ok(),
                        db_rule.enable_size_upper,
                        db_rule.size_upper_bound.parse::<i64>().ok(),
                        now_ms,
                        now_ms,
                    ],
                )?;
            }
            Ok(())
        })
    }

    /// Updates `tasks.status`.
    pub fn update_task_status(&self, id: i64, status: TaskStatus) -> CoreResult<()> {
        let now_ms = now_millis();
        let conn = self.lock_conn()?;
        let changed = conn.execute(
            "UPDATE tasks SET status = ?1, updated_at = ?2 WHERE id = ?3",
            params![status.as_i32(), now_ms, id],
        )?;
        if changed == 0 {
            return Err(CoreError::NotFound(format!("task {id}")));
        }
        Ok(())
    }

    /// Updates `tasks.open_cloud`.
    pub fn update_task_open_cloud(&self, id: i64, open_cloud: bool) -> CoreResult<()> {
        let now_ms = now_millis();
        let conn = self.lock_conn()?;
        let changed = conn.execute(
            "UPDATE tasks SET open_cloud = ?1, updated_at = ?2 WHERE id = ?3",
            params![i32::from(open_cloud), now_ms, id],
        )?;
        if changed == 0 {
            return Err(CoreError::NotFound(format!("task {id}")));
        }
        Ok(())
    }

    /// Updates `tasks.is_init_sync`.
    pub fn update_task_init_sync(&self, id: i64, is_init_sync: i32) -> CoreResult<()> {
        let now_ms = now_millis();
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE tasks SET is_init_sync = ?1, updated_at = ?2 WHERE id = ?3",
            params![is_init_sync, now_ms, id],
        )?;
        Ok(())
    }

    /// Deletes a task, its filter rules, base versions, `file_nodes`, and `folder_filters`.
    pub fn delete_task(&self, id: i64) -> CoreResult<()> {
        self.with_transaction(|tx| {
            let task = tx
                .query_row(
                    "SELECT pc_path, nas_path FROM tasks WHERE id = ?1",
                    params![id],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()?;
            let Some((pc_path, nas_path)) = task else {
                return Err(CoreError::NotFound(format!("task {id}")));
            };
            tx.execute(
                "DELETE FROM task_filter_rules WHERE task_id = ?1",
                params![id],
            )?;
            tx.execute(
                "DELETE FROM file_base_versions WHERE local_root = ?1 AND remote_root = ?2",
                params![normalize_db_path(&pc_path), normalize_db_path(&nas_path)],
            )?;
            tx.execute("DELETE FROM tasks WHERE id = ?1", params![id])?;
            Ok(())
        })
    }

    /// Fetches the `TaskFilterRuleDb` row for `task_id`.
    pub fn get_filter_rule_by_task_id(&self, task_id: i64) -> CoreResult<Option<TaskFilterRuleDb>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT ignore_dotfiles, enable_ignore_ext, COALESCE(ignore_extensions, '~#0'),
                        enable_size_lower, COALESCE(CAST(size_lower_bound AS TEXT), '10240'),
                        enable_size_upper, COALESCE(CAST(size_upper_bound AS TEXT), '10737418240')
                 FROM task_filter_rules WHERE task_id = ?1 ORDER BY id DESC LIMIT 1",
                params![task_id],
                |r| {
                    Ok(TaskFilterRuleDb {
                        ignore_dotfiles: r.get(0)?,
                        enable_ignore_ext: r.get(1)?,
                        ignore_extensions: r.get(2)?,
                        enable_size_lower: r.get(3)?,
                        size_lower_bound: r.get(4)?,
                        enable_size_upper: r.get(5)?,
                        size_upper_bound: r.get(6)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    // -----------------------------------------------------------------------
    // logs CRUD + retention
    // -----------------------------------------------------------------------

    /// Inserts a sync log entry and returns its new `id`.
    pub fn insert_log(&self, entry: &LogEntry) -> CoreResult<i64> {
        self.insert_log_at(entry, now_millis())
    }

    /// Inserts a sync log entry with an explicit millisecond timestamp.
    pub fn insert_log_at(&self, entry: &LogEntry, created_at_ms: i64) -> CoreResult<i64> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO logs (
                task_id, is_dir, name, path, sync_folder, action_code,
                status, failed_code, failed_text, payload, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                entry.task_id,
                entry.is_dir,
                entry.name,
                entry.path,
                entry.sync_folder,
                entry.action_code,
                entry.status,
                entry.failed_code,
                entry.failed_text,
                entry.payload,
                created_at_ms,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Batch-inserts log entries inside a single transaction.
    pub fn insert_logs_batch(&self, entries: &[(LogEntry, i64)]) -> CoreResult<()> {
        self.with_transaction(|tx| {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO logs (
                    task_id, is_dir, name, path, sync_folder, action_code,
                    status, failed_code, failed_text, payload, created_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?;
            for (entry, ts) in entries {
                stmt.execute(params![
                    entry.task_id,
                    entry.is_dir,
                    entry.name,
                    entry.path,
                    entry.sync_folder,
                    entry.action_code,
                    entry.status,
                    entry.failed_code,
                    entry.failed_text,
                    entry.payload,
                    ts,
                ])?;
            }
            Ok(())
        })
    }

    /// Queries paginated logs matching [`GetLogsParams`] (`01` §2.4 & §2.10).
    pub fn query_logs(&self, params_in: &GetLogsParams) -> CoreResult<QueryLogsResponse> {
        let mut conditions = Vec::new();
        let mut bind_values: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(task_id) = params_in.task_id {
            if task_id > 0 {
                conditions.push("task_id = ?".to_string());
                bind_values.push(task_id.into());
            }
        }
        if let Some(action_code) = params_in.action_code {
            conditions.push("action_code = ?".to_string());
            bind_values.push(i64::from(action_code).into());
        }
        if let Some(is_dir) = params_in.is_dir {
            conditions.push("is_dir = ?".to_string());
            bind_values.push(i64::from(is_dir).into());
        }
        if let Some(status) = params_in.status {
            conditions.push("status = ?".to_string());
            bind_values.push(i64::from(status).into());
        }
        if !params_in.start_time.trim().is_empty() {
            if let Ok(ts) = params_in.start_time.trim().parse::<i64>() {
                conditions.push("created_at >= ?".to_string());
                bind_values.push(ts.into());
            }
        }
        if !params_in.end_time.trim().is_empty() {
            if let Ok(ts) = params_in.end_time.trim().parse::<i64>() {
                conditions.push("created_at <= ?".to_string());
                bind_values.push(ts.into());
            }
        }
        if !params_in.keyword.trim().is_empty() {
            let pat = format!("%{}%", escape_like_pattern(params_in.keyword.trim()));
            conditions.push("(name LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\')".to_string());
            bind_values.push(pat.clone().into());
            bind_values.push(pat.into());
        }

        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conditions.join(" AND "))
        };

        let conn = self.lock_conn()?;
        let count_sql = format!("SELECT COUNT(*) FROM logs {where_clause}");
        let total: i64 = conn.query_row(
            &count_sql,
            rusqlite::params_from_iter(bind_values.iter()),
            |r| r.get(0),
        )?;

        let page_size = i64::try_from(params_in.page_size.unwrap_or(50).clamp(1, 1000)).unwrap_or(1000);
        let page = i64::try_from(params_in.page.max(1)).unwrap_or(i64::MAX);
        let offset = page.saturating_sub(1).saturating_mul(page_size);

        let list_sql = format!(
            "SELECT id, task_id, action_code, is_dir, name, path, status, failed_code,
                    failed_text, sync_folder, payload, created_at
             FROM logs {where_clause}
             ORDER BY created_at DESC, id DESC
             LIMIT ? OFFSET ?"
        );
        let mut list_params = bind_values;
        list_params.push(page_size.into());
        list_params.push(offset.into());

        let mut stmt = conn.prepare(&list_sql)?;
        let list = stmt
            .query_map(rusqlite::params_from_iter(list_params.iter()), map_log_row)?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(QueryLogsResponse {
            total: total.max(0) as u64,
            list,
        })
    }

    /// Returns the most recent `limit` log rows (`get_logs_by_size`).
    pub fn get_logs_by_size(&self, limit: usize) -> CoreResult<Vec<LogRow>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, task_id, action_code, is_dir, name, path, status, failed_code,
                    failed_text, sync_folder, payload, created_at
             FROM logs ORDER BY created_at DESC, id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], map_log_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Deletes all rows from `logs`.
    pub fn clear_all_logs(&self) -> CoreResult<usize> {
        let conn = self.lock_conn()?;
        let deleted = conn.execute("DELETE FROM logs", [])?;
        Ok(deleted)
    }

    /// Prunes `logs` according to `log_save_day` (`0` = unlimited) and `log_save_size` (`0` = unlimited).
    pub fn prune_logs_by_retention(&self, max_days: u64, max_rows: u64) -> CoreResult<usize> {
        let now_ms = now_millis();
        self.with_transaction(|tx| {
            let mut removed = 0usize;
            if max_days > 0 {
                let retention_ms = i64::try_from(max_days)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(86_400_000);
                let cutoff_ms = now_ms.saturating_sub(retention_ms);
                removed += tx.execute("DELETE FROM logs WHERE created_at < ?1", params![cutoff_ms])?;
            }
            if max_rows > 0 {
                let max_rows_i64 = i64::try_from(max_rows).unwrap_or(i64::MAX);
                let total: i64 = tx.query_row("SELECT COUNT(*) FROM logs", [], |r| r.get(0))?;
                if total > max_rows_i64 {
                    let excess = total.saturating_sub(max_rows_i64);
                    removed += tx.execute(
                        "DELETE FROM logs WHERE id IN (
                            SELECT id FROM logs ORDER BY created_at ASC, id ASC LIMIT ?1
                         )",
                        params![excess],
                    )?;
                }
            }
            Ok(removed)
        })
    }

    // -----------------------------------------------------------------------
    // file_nodes CRUD (replaces RocksDB file_index_task_<id>)
    // -----------------------------------------------------------------------

    /// Upserts a single [`FileNodeRecord`] into `file_nodes`.
    pub fn upsert_file_node(&self, rec: &FileNodeRecord) -> CoreResult<()> {
        let conn = self.lock_conn()?;
        upsert_file_node_exec(&conn, rec)
    }

    /// Batch-upserts [`FileNodeRecord`] entries inside a single transaction.
    pub fn upsert_file_nodes_batch(&self, records: &[FileNodeRecord]) -> CoreResult<()> {
        if records.is_empty() {
            return Ok(());
        }
        self.with_transaction(|tx| {
            for rec in records {
                upsert_file_node_exec(tx, rec)?;
            }
            Ok(())
        })
    }

    /// Fetches a node by `(task_id, node_id)`.
    pub fn get_file_node(&self, task_id: i64, node_id: &str) -> CoreResult<Option<FileNodeRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT task_id, node_id, parent_id, name, node_type, status, version,
                        content_version, local_modified_at, nas_modified_at, file_index,
                        file_size, file_hash, pinned, cf_pin_state, cf_in_sync, hydrated,
                        sync_status, created_at, updated_at
                 FROM file_nodes WHERE task_id = ?1 AND node_id = ?2",
                params![task_id, node_id],
                map_file_node_row,
            )
            .optional()?;
        Ok(row)
    }

    /// Fetches a direct child of `parent_id` by exact `name`.
    pub fn get_child_by_name(
        &self,
        task_id: i64,
        parent_id: &str,
        name: &str,
    ) -> CoreResult<Option<FileNodeRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT task_id, node_id, parent_id, name, node_type, status, version,
                        content_version, local_modified_at, nas_modified_at, file_index,
                        file_size, file_hash, pinned, cf_pin_state, cf_in_sync, hydrated,
                        sync_status, created_at, updated_at
                 FROM file_nodes WHERE task_id = ?1 AND parent_id = ?2 AND name = ?3",
                params![task_id, parent_id, name],
                map_file_node_row,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all direct children of `parent_id` for `task_id` (optionally excluding `Deleted`).
    pub fn list_children(
        &self,
        task_id: i64,
        parent_id: &str,
        include_deleted: bool,
    ) -> CoreResult<Vec<FileNodeRecord>> {
        let conn = self.lock_conn()?;
        let sql = if include_deleted {
            "SELECT task_id, node_id, parent_id, name, node_type, status, version,
                    content_version, local_modified_at, nas_modified_at, file_index,
                    file_size, file_hash, pinned, cf_pin_state, cf_in_sync, hydrated,
                    sync_status, created_at, updated_at
             FROM file_nodes WHERE task_id = ?1 AND parent_id = ?2 ORDER BY name ASC"
        } else {
            "SELECT task_id, node_id, parent_id, name, node_type, status, version,
                    content_version, local_modified_at, nas_modified_at, file_index,
                    file_size, file_hash, pinned, cf_pin_state, cf_in_sync, hydrated,
                    sync_status, created_at, updated_at
             FROM file_nodes WHERE task_id = ?1 AND parent_id = ?2 AND status != 2 ORDER BY name ASC"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt
            .query_map(params![task_id, parent_id], map_file_node_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Finds a node by Windows `file_index` / inode (`file_index:<inode>`).
    pub fn find_node_by_file_index(
        &self,
        task_id: i64,
        file_index: u64,
    ) -> CoreResult<Option<FileNodeRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT task_id, node_id, parent_id, name, node_type, status, version,
                        content_version, local_modified_at, nas_modified_at, file_index,
                        file_size, file_hash, pinned, cf_pin_state, cf_in_sync, hydrated,
                        sync_status, created_at, updated_at
                 FROM file_nodes
                 WHERE task_id = ?1 AND file_index = ?2 AND status != 2
                 LIMIT 1",
                params![task_id, file_index as i64],
                map_file_node_row,
            )
            .optional()?;
        Ok(row)
    }

    /// Finds all active nodes sharing a given `file_hash` (`hash:<hex>`).
    pub fn find_nodes_by_hash(
        &self,
        task_id: i64,
        file_hash: &str,
    ) -> CoreResult<Vec<FileNodeRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT task_id, node_id, parent_id, name, node_type, status, version,
                    content_version, local_modified_at, nas_modified_at, file_index,
                    file_size, file_hash, pinned, cf_pin_state, cf_in_sync, hydrated,
                    sync_status, created_at, updated_at
             FROM file_nodes
             WHERE task_id = ?1 AND file_hash = ?2 AND status != 2",
        )?;
        let rows = stmt
            .query_map(params![task_id, file_hash], map_file_node_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Reconstructs the `/` relative path for `node_id` by walking `parent_id` up to [`ROOT_NODE_ID`].
    pub fn resolve_node_path(&self, task_id: i64, node_id: &str) -> CoreResult<Option<String>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare_cached(
            "SELECT parent_id, name FROM file_nodes WHERE task_id = ?1 AND node_id = ?2",
        )?;
        let mut parts: Vec<String> = Vec::new();
        let mut cur = node_id.to_string();
        for _ in 0..512 {
            if cur == ROOT_NODE_ID {
                parts.reverse();
                return Ok(Some(parts.join("/")));
            }
            let row: Option<(Option<String>, String)> = stmt
                .query_row(params![task_id, cur], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?;
            let Some((parent_id, name)) = row else {
                return Ok(None);
            };
            if !name.is_empty() {
                parts.push(name);
            }
            match parent_id {
                Some(p) => cur = p,
                None => {
                    parts.reverse();
                    return Ok(Some(parts.join("/")));
                }
            }
        }
        Err(CoreError::InvalidState(format!(
            "cycle detected resolving path for node {node_id}"
        )))
    }

    /// Finds a node by relative path (e.g. `"docs/readme.md"`), walking from [`ROOT_NODE_ID`].
    pub fn get_node_by_rel_path(
        &self,
        task_id: i64,
        rel_path: &str,
    ) -> CoreResult<Option<FileNodeRecord>> {
        let normalized = rel_path.replace('\\', "/");
        let segments: Vec<&str> = normalized
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if segments.is_empty() {
            return self.get_file_node(task_id, ROOT_NODE_ID);
        }
        let conn = self.lock_conn()?;
        let mut parent = ROOT_NODE_ID.to_string();
        let mut last: Option<FileNodeRecord> = None;
        for seg in segments {
            let row = conn
                .query_row(
                    "SELECT task_id, node_id, parent_id, name, node_type, status, version,
                            content_version, local_modified_at, nas_modified_at, file_index,
                            file_size, file_hash, pinned, cf_pin_state, cf_in_sync, hydrated,
                            sync_status, created_at, updated_at
                     FROM file_nodes WHERE task_id = ?1 AND parent_id = ?2 AND name = ?3",
                    params![task_id, parent, seg],
                    map_file_node_row,
                )
                .optional()?;
            match row {
                Some(r) => {
                    parent = r.node.id.clone();
                    last = Some(r);
                }
                None => return Ok(None),
            }
        }
        Ok(last)
    }

    /// Updates Cloud Files flags (`cf_pin_state`, `cf_in_sync`, `hydrated`, `sync_status`) on a node.
    pub fn update_node_cf_state(
        &self,
        task_id: i64,
        node_id: &str,
        cf_pin_state: i32,
        cf_in_sync: i32,
        hydrated: bool,
        sync_status: i32,
    ) -> CoreResult<()> {
        let now_s = now_secs();
        let pinned = i32::from(cf_pin_state == 1);
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE file_nodes
             SET cf_pin_state = ?1, cf_in_sync = ?2, hydrated = ?3, sync_status = ?4,
                 pinned = ?5, updated_at = ?6
             WHERE task_id = ?7 AND node_id = ?8",
            params![
                cf_pin_state,
                cf_in_sync,
                i32::from(hydrated),
                sync_status,
                pinned,
                now_s,
                task_id,
                node_id
            ],
        )?;
        Ok(())
    }

    /// Queries nodes where a specified nullable field is `NULL` (`get_nodes_with_null_field`, `01` §2.7).
    pub fn get_nodes_with_null_field(
        &self,
        task_id: i64,
        field: NullableNodeField,
        include_deleted: bool,
    ) -> CoreResult<Vec<FileNodeRecord>> {
        let conn = self.lock_conn()?;
        let col = field.column_name();
        let sql = if include_deleted {
            format!(
                "SELECT task_id, node_id, parent_id, name, node_type, status, version,
                        content_version, local_modified_at, nas_modified_at, file_index,
                        file_size, file_hash, pinned, cf_pin_state, cf_in_sync, hydrated,
                        sync_status, created_at, updated_at
                 FROM file_nodes
                 WHERE task_id = ?1 AND node_id != ?2 AND {col} IS NULL"
            )
        } else {
            format!(
                "SELECT task_id, node_id, parent_id, name, node_type, status, version,
                        content_version, local_modified_at, nas_modified_at, file_index,
                        file_size, file_hash, pinned, cf_pin_state, cf_in_sync, hydrated,
                        sync_status, created_at, updated_at
                 FROM file_nodes
                 WHERE task_id = ?1 AND node_id != ?2 AND status != 2 AND {col} IS NULL"
            )
        };
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params![task_id, ROOT_NODE_ID], map_file_node_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Clears all non-root nodes and base versions for `task_id` (`clear_all_data_by_task_id`).
    pub fn clear_task_sync_data(&self, task_id: i64) -> CoreResult<()> {
        self.with_transaction(|tx| {
            let task = tx
                .query_row(
                    "SELECT pc_path, nas_path FROM tasks WHERE id = ?1",
                    params![task_id],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()?;
            if let Some((pc_path, nas_path)) = task {
                tx.execute(
                    "DELETE FROM file_base_versions WHERE local_root = ?1 AND remote_root = ?2",
                    params![normalize_db_path(&pc_path), normalize_db_path(&nas_path)],
                )?;
            }
            tx.execute(
                "DELETE FROM file_nodes WHERE task_id = ?1 AND node_id != ?2",
                params![task_id, ROOT_NODE_ID],
            )?;
            Ok(())
        })
    }

    // -----------------------------------------------------------------------
    // file_base_versions CRUD (replaces base_versions.sqlite)
    // -----------------------------------------------------------------------

    /// Upserts a base version record (`04` §7.1).
    pub fn upsert_base_version(&self, rec: &BaseVersionRecord) -> CoreResult<()> {
        let conn = self.lock_conn()?;
        upsert_base_version_exec(&conn, rec)
    }

    /// Fetches a base version record by `(local_root, remote_root, remote_path)`.
    pub fn get_base_version(
        &self,
        local_root: &str,
        remote_root: &str,
        remote_path: &str,
    ) -> CoreResult<Option<BaseVersionRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT local_root, remote_root, local_path, remote_path,
                        server_version, content_version, local_size, local_mtime, updated_at
                 FROM file_base_versions
                 WHERE local_root = ?1 AND remote_root = ?2 AND remote_path = ?3",
                params![
                    normalize_db_path(local_root),
                    normalize_db_path(remote_root),
                    normalize_db_path(remote_path),
                ],
                map_base_version_row,
            )
            .optional()?;
        Ok(row)
    }

    /// Lists all base version records for `(local_root, remote_root)`.
    pub fn list_base_versions_for_root(
        &self,
        local_root: &str,
        remote_root: &str,
    ) -> CoreResult<Vec<BaseVersionRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT local_root, remote_root, local_path, remote_path,
                    server_version, content_version, local_size, local_mtime, updated_at
             FROM file_base_versions
             WHERE local_root = ?1 AND remote_root = ?2",
        )?;
        let rows = stmt
            .query_map(
                params![normalize_db_path(local_root), normalize_db_path(remote_root)],
                map_base_version_row,
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Deletes a single base version record.
    pub fn delete_base_version(
        &self,
        local_root: &str,
        remote_root: &str,
        remote_path: &str,
    ) -> CoreResult<usize> {
        let conn = self.lock_conn()?;
        let deleted = conn.execute(
            "DELETE FROM file_base_versions
             WHERE local_root = ?1 AND remote_root = ?2 AND remote_path = ?3",
            params![
                normalize_db_path(local_root),
                normalize_db_path(remote_root),
                normalize_db_path(remote_path),
            ],
        )?;
        Ok(deleted)
    }

    /// Deletes all base version records for `(local_root, remote_root)`.
    pub fn delete_base_versions_for_root(
        &self,
        local_root: &str,
        remote_root: &str,
    ) -> CoreResult<usize> {
        let conn = self.lock_conn()?;
        let deleted = conn.execute(
            "DELETE FROM file_base_versions
             WHERE local_root = ?1 AND remote_root = ?2",
            params![normalize_db_path(local_root), normalize_db_path(remote_root)],
        )?;
        Ok(deleted)
    }

    /// Rewrites `local_path` and `remote_path` prefixes atomically on directory move/rename (`04` §7.1).
    pub fn rename_base_version_prefix(
        &self,
        local_root: &str,
        remote_root: &str,
        old_remote_prefix: &str,
        new_remote_prefix: &str,
        old_local_prefix: &str,
        new_local_prefix: &str,
    ) -> CoreResult<usize> {
        let lr = normalize_db_path(local_root);
        let rr = normalize_db_path(remote_root);
        let old_rp = normalize_db_path(old_remote_prefix);
        let new_rp = normalize_db_path(new_remote_prefix);
        let old_lp = normalize_db_path(old_local_prefix);
        let new_lp = normalize_db_path(new_local_prefix);
        let now_s = now_secs();

        self.with_transaction(|tx| {
            let mut stmt = tx.prepare(
                "SELECT local_path, remote_path, server_version, content_version, local_size, local_mtime
                 FROM file_base_versions
                 WHERE local_root = ?1 AND remote_root = ?2
                   AND (remote_path = ?3 OR remote_path LIKE ?4 ESCAPE '\\')",
            )?;
            let like_pat = format!("{}/%", escape_like_pattern(&old_rp));
            let existing: Vec<BaseVersionRecord> = stmt
                .query_map(params![lr, rr, old_rp, like_pat], |r| {
                    Ok(BaseVersionRecord {
                        local_root: lr.clone(),
                        remote_root: rr.clone(),
                        local_path: r.get(0)?,
                        remote_path: r.get(1)?,
                        server_version: r.get(2)?,
                        content_version: r.get(3)?,
                        local_size: r.get(4)?,
                        local_mtime: r.get(5)?,
                        updated_at: now_s,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);

            let count = existing.len();
            tx.execute(
                "DELETE FROM file_base_versions
                 WHERE local_root = ?1 AND remote_root = ?2
                   AND (remote_path = ?3 OR remote_path LIKE ?4 ESCAPE '\\')",
                params![lr, rr, old_rp, like_pat],
            )?;

            for mut rec in existing {
                rec.remote_path = replace_prefix(&rec.remote_path, &old_rp, &new_rp);
                rec.local_path = replace_prefix(&rec.local_path, &old_lp, &new_lp);
                upsert_base_version_exec(tx, &rec)?;
            }
            Ok(count)
        })
    }

    /// Atomically commits a completed file sync across `file_nodes`, `file_base_versions`, and `logs`.
    pub fn atomic_commit_file_sync(
        &self,
        node: Option<&FileNodeRecord>,
        base_version: Option<&BaseVersionRecord>,
        delete_base: Option<(&str, &str, &str)>,
        log: Option<&LogEntry>,
    ) -> CoreResult<()> {
        let now_ms = now_millis();
        self.with_transaction(|tx| {
            if let Some(n) = node {
                upsert_file_node_exec(tx, n)?;
            }
            if let Some(bv) = base_version {
                upsert_base_version_exec(tx, bv)?;
            }
            if let Some((lr, rr, rp)) = delete_base {
                tx.execute(
                    "DELETE FROM file_base_versions
                     WHERE local_root = ?1 AND remote_root = ?2 AND remote_path = ?3",
                    params![
                        normalize_db_path(lr),
                        normalize_db_path(rr),
                        normalize_db_path(rp)
                    ],
                )?;
            }
            if let Some(entry) = log {
                tx.execute(
                    "INSERT INTO logs (
                        task_id, is_dir, name, path, sync_folder, action_code,
                        status, failed_code, failed_text, payload, created_at
                    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        entry.task_id,
                        entry.is_dir,
                        entry.name,
                        entry.path,
                        entry.sync_folder,
                        entry.action_code,
                        entry.status,
                        entry.failed_code,
                        entry.failed_text,
                        entry.payload,
                        now_ms,
                    ],
                )?;
            }
            Ok(())
        })
    }

    // -----------------------------------------------------------------------
    // folder_filters CRUD (replaces <task_id>_folder_settings.dat)
    // -----------------------------------------------------------------------

    /// Replaces the excluded selective-sync paths for `task_id`.
    pub fn set_folder_filters(&self, task_id: i64, paths: &[String]) -> CoreResult<()> {
        let now_s = now_secs();
        self.with_transaction(|tx| {
            tx.execute(
                "DELETE FROM folder_filters WHERE task_id = ?1",
                params![task_id],
            )?;
            let mut stmt = tx.prepare_cached(
                "INSERT INTO folder_filters (task_id, remote_path, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(task_id, remote_path) DO UPDATE SET updated_at = excluded.updated_at",
            )?;
            for raw in paths {
                let norm = raw.replace('\\', "/").trim_matches('/').to_string();
                if !norm.is_empty() {
                    stmt.execute(params![task_id, norm, now_s])?;
                }
            }
            Ok(())
        })
    }

    /// Reads excluded selective-sync paths for `task_id`.
    pub fn get_folder_filters(&self, task_id: i64) -> CoreResult<Vec<String>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT remote_path FROM folder_filters WHERE task_id = ?1 ORDER BY remote_path ASC",
        )?;
        let rows = stmt
            .query_map(params![task_id], |r| r.get(0))?
            .collect::<Result<Vec<String>, _>>()?;
        Ok(rows)
    }

    /// Removes all selective-sync paths for `task_id`.
    pub fn clear_folder_filters(&self, task_id: i64) -> CoreResult<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM folder_filters WHERE task_id = ?1",
            params![task_id],
        )?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Maintenance: vacuum, WAL checkpoint & legacy migration
    // -----------------------------------------------------------------------

    /// Runs `PRAGMA wal_checkpoint(TRUNCATE)` on file-backed WAL databases (`04` §8.3).
    pub fn checkpoint_wal(&self) -> CoreResult<()> {
        if self.is_memory {
            return Ok(());
        }
        let conn = self.lock_conn()?;
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    /// Checks `freelist_count` / `page_count` (`freelist > 127 && page_count <= freelist * 4`)
    /// and runs `VACUUM` if fragmentation exceeds threshold, updating `store_meta.last_vacuum_secs` (`04` §7.1).
    pub fn maybe_vacuum(&self) -> CoreResult<bool> {
        let conn = self.lock_conn()?;
        let freelist: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        let page_count: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        if freelist > 127 && page_count <= freelist * 4 {
            conn.execute_batch("VACUUM;")?;
            conn.execute(
                "INSERT INTO store_meta (key, value) VALUES ('last_vacuum_secs', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![now_secs().to_string()],
            )?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Forces an unconditional `VACUUM` and records `last_vacuum_secs`.
    pub fn force_vacuum(&self) -> CoreResult<()> {
        let conn = self.lock_conn()?;
        conn.execute_batch("VACUUM;")?;
        conn.execute(
            "INSERT INTO store_meta (key, value) VALUES ('last_vacuum_secs', ?1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![now_secs().to_string()],
        )?;
        Ok(())
    }

    /// Imports data from legacy FnSync stores (`database.sqlite`, `log.sqlite`, `base_versions.sqlite`,
    /// and `<task_id>_folder_settings.dat` files in `legacy_dir`) into this unified WAL store.
    pub fn migrate_legacy_databases(
        &self,
        legacy_database_sqlite: Option<&Path>,
        legacy_log_sqlite: Option<&Path>,
        legacy_base_versions_sqlite: Option<&Path>,
        legacy_folder_settings_dir: Option<&Path>,
    ) -> CoreResult<MigrationReport> {
        let mut report = MigrationReport::default();
        let mut task_ids: Vec<i64> = Vec::new();
        let now_s = now_secs();

        if let Some(db_path) = legacy_database_sqlite.filter(|p| p.exists()) {
            let src = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            self.with_transaction(|tx| {
                if table_exists(&src, "system_table")? {
                    let mut st = src.prepare("SELECT key, value FROM system_table")?;
                    for row in st.query_map([], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                    })? {
                        let (k, v) = row?;
                        tx.execute(
                            "INSERT INTO system_table (key, value) VALUES (?1, ?2)
                             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                            params![k, v],
                        )?;
                        report.system_entries += 1;
                    }
                }

                if table_exists(&src, "nas_accounts")? {
                    let has_cookie = column_exists(&src, "nas_accounts", "cookie")?;
                    let sql = if has_cookie {
                        "SELECT id, nas_id, uid, nas_name, address, username, conn_type,
                                secret_data, long_token, token, failed_code, pub_key, secret,
                                si, COALESCE(computer_name, ''), COALESCE(fnos_version, ''),
                                created_at, updated_at, COALESCE(cookie, '')
                         FROM nas_accounts"
                    } else {
                        "SELECT id, nas_id, uid, nas_name, address, username, conn_type,
                                secret_data, long_token, token, failed_code, pub_key, secret,
                                si, COALESCE(computer_name, ''), COALESCE(fnos_version, ''),
                                created_at, updated_at, ''
                         FROM nas_accounts"
                    };
                    let mut st = src.prepare(sql)?;
                    for row in st.query_map([], map_nas_account_row)? {
                        let a = row?;
                        tx.execute(
                            "INSERT OR REPLACE INTO nas_accounts (
                                id, nas_id, uid, nas_name, address, username, conn_type,
                                secret_data, long_token, token, failed_code, pub_key, secret,
                                si, computer_name, fnos_version, created_at, updated_at, cookie
                            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
                            params![
                                a.id,
                                a.nas_id,
                                a.uid as i64,
                                a.nas_name,
                                a.address,
                                a.username,
                                a.conn_type,
                                a.secret_data,
                                a.long_token,
                                a.token,
                                a.failed_code,
                                a.pub_key,
                                a.secret,
                                a.si,
                                a.computer_name,
                                a.fnos_version,
                                a.created_at,
                                a.updated_at,
                                a.cookie,
                            ],
                        )?;
                        report.nas_accounts += 1;
                    }
                }

                if table_exists(&src, "tasks")? {
                    let has_open_cloud = column_exists(&src, "tasks", "open_cloud")?;
                    let has_open_mirror = column_exists(&src, "tasks", "open_mirror")?;
                    let cloud_expr = if has_open_cloud { "open_cloud" } else { "0" };
                    let mirror_expr = if has_open_mirror { "open_mirror" } else { "0" };
                    let sql = format!(
                        "SELECT id, nas_acc_id, name, address, conn_type, uuid, identifier, mode,
                                nas_path, pc_path, status, is_init_sync, created_at, updated_at, {cloud_expr}, {mirror_expr}
                         FROM tasks"
                    );
                    let mut st = src.prepare(&sql)?;
                    for row in st.query_map([], map_task_row)? {
                        let t = row?;
                        task_ids.push(t.id);
                        tx.execute(
                            "INSERT OR REPLACE INTO tasks (
                                id, nas_acc_id, name, address, conn_type, uuid, identifier, mode,
                                nas_path, pc_path, status, is_init_sync, created_at, updated_at, open_cloud, open_mirror
                            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                            params![
                                t.id,
                                t.nas_acc_id,
                                t.name,
                                t.address,
                                t.conn_type,
                                t.uuid,
                                t.identifier,
                                t.mode.as_str(),
                                t.nas_path,
                                t.pc_path,
                                t.status,
                                t.is_init_sync,
                                t.created_at,
                                t.updated_at,
                                t.open_cloud,
                                t.open_mirror,
                            ],
                        )?;
                        tx.execute(
                            "INSERT OR IGNORE INTO file_nodes (
                                task_id, node_id, parent_id, name, node_type, status, created_at, updated_at
                            ) VALUES (?1, ?2, NULL, '', 'dir', 1, ?3, ?3)",
                            params![t.id, ROOT_NODE_ID, now_s],
                        )?;
                        report.tasks += 1;
                    }
                }

                if table_exists(&src, "task_filter_rules")? {
                    let mut st = src.prepare(
                        "SELECT id, task_id, ignore_dotfiles, enable_ignore_ext, ignore_extensions,
                                enable_size_lower, size_lower_bound, enable_size_upper, size_upper_bound,
                                created_at, updated_at
                         FROM task_filter_rules",
                    )?;
                    for row in st.query_map([], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i32>(2)?,
                            r.get::<_, i32>(3)?,
                            r.get::<_, Option<String>>(4)?,
                            r.get::<_, i32>(5)?,
                            r.get::<_, Option<i64>>(6)?,
                            r.get::<_, i32>(7)?,
                            r.get::<_, Option<i64>>(8)?,
                            r.get::<_, i64>(9)?,
                            r.get::<_, i64>(10)?,
                        ))
                    })? {
                        let (id, tid, idot, eext, exts, elow, low, eupp, upp, cat, uat) = row?;
                        tx.execute(
                            "INSERT OR REPLACE INTO task_filter_rules (
                                id, task_id, ignore_dotfiles, enable_ignore_ext, ignore_extensions,
                                enable_size_lower, size_lower_bound, enable_size_upper, size_upper_bound,
                                created_at, updated_at
                            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                            params![id, tid, idot, eext, exts, elow, low, eupp, upp, cat, uat],
                        )?;
                        report.filter_rules += 1;
                    }
                }
                Ok(())
            })?;
        }

        // Migrate logs (prefer log.sqlite if provided, else fallback to database.sqlite's logs table).
        let log_source = legacy_log_sqlite
            .filter(|p| p.exists())
            .or_else(|| legacy_database_sqlite.filter(|p| p.exists()));
        if let Some(lp) = log_source {
            let src = Connection::open_with_flags(lp, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            if table_exists(&src, "logs")? {
                self.with_transaction(|tx| {
                    let mut st = src.prepare(
                        "SELECT task_id, is_dir, name, path, sync_folder, action_code,
                                status, failed_code, failed_text, payload, created_at
                         FROM logs",
                    )?;
                    for row in st.query_map([], |r| {
                        Ok((
                            LogEntry {
                                task_id: r.get(0)?,
                                is_dir: r.get(1)?,
                                name: r.get(2)?,
                                path: r.get(3)?,
                                sync_folder: r.get(4)?,
                                action_code: r.get(5)?,
                                status: r.get(6)?,
                                failed_code: r.get(7)?,
                                failed_text: r.get(8)?,
                                payload: r.get(9)?,
                            },
                            r.get::<_, i64>(10)?,
                        ))
                    })? {
                        let (entry, created_at) = row?;
                        tx.execute(
                            "INSERT INTO logs (
                                task_id, is_dir, name, path, sync_folder, action_code,
                                status, failed_code, failed_text, payload, created_at
                            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                            params![
                                entry.task_id,
                                entry.is_dir,
                                entry.name,
                                entry.path,
                                entry.sync_folder,
                                entry.action_code,
                                entry.status,
                                entry.failed_code,
                                entry.failed_text,
                                entry.payload,
                                created_at,
                            ],
                        )?;
                        report.logs += 1;
                    }
                    Ok(())
                })?;
            }
        }

        if let Some(bv_path) = legacy_base_versions_sqlite.filter(|p| p.exists()) {
            let src = Connection::open_with_flags(bv_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            if table_exists(&src, "file_base_versions")? {
                self.with_transaction(|tx| {
                    let mut st = src.prepare(
                        "SELECT local_root, remote_root, local_path, remote_path,
                                server_version, content_version, local_size, local_mtime, updated_at
                         FROM file_base_versions",
                    )?;
                    for row in st.query_map([], map_base_version_row)? {
                        let bv = row?;
                        upsert_base_version_exec(tx, &bv)?;
                        report.base_versions += 1;
                    }
                    Ok(())
                })?;
            }
        }

        if let Some(dir) = legacy_folder_settings_dir.filter(|p| p.is_dir()) {
            for tid in task_ids {
                let dat_path = dir.join(format!("{tid}_folder_settings.dat"));
                if dat_path.exists() {
                    let raw = std::fs::read(&dat_path)?;
                    let paths = decode_folder_settings_dat(&raw)?;
                    report.folder_filters += paths.len();
                    self.set_folder_filters(tid, &paths)?;
                }
            }
        }

        Ok(report)
    }
}

// ---------------------------------------------------------------------------
// Internal helpers & bincode2 varint decoder for legacy `_folder_settings.dat`
// ---------------------------------------------------------------------------

/// Decodes a legacy `<task_id>_folder_settings.dat` file encoded with `bincode` 2 standard
/// little-endian varint encoding (`04` §6.3: `< 0xFB` = 1B, `0xFB` = u16LE, `0xFC` = u32LE, `0xFD` = u64LE).
pub fn decode_folder_settings_dat(bytes: &[u8]) -> CoreResult<Vec<String>> {
    fn read_varint(slice: &[u8], pos: &mut usize) -> CoreResult<u64> {
        let first = *slice
            .get(*pos)
            .ok_or_else(|| CoreError::InvalidState("unexpected EOF reading bincode2 varint".into()))?;
        *pos += 1;
        match first {
            0..=0xFA => Ok(u64::from(first)),
            0xFB => {
                let end = pos
                    .checked_add(2)
                    .ok_or_else(|| CoreError::InvalidState("u16 varint offset overflow".into()))?;
                let buf = slice
                    .get(*pos..end)
                    .ok_or_else(|| CoreError::InvalidState("truncated u16 varint".into()))?;
                *pos = end;
                Ok(u64::from(u16::from_le_bytes(buf.try_into().expect("2B"))))
            }
            0xFC => {
                let end = pos
                    .checked_add(4)
                    .ok_or_else(|| CoreError::InvalidState("u32 varint offset overflow".into()))?;
                let buf = slice
                    .get(*pos..end)
                    .ok_or_else(|| CoreError::InvalidState("truncated u32 varint".into()))?;
                *pos = end;
                Ok(u64::from(u32::from_le_bytes(buf.try_into().expect("4B"))))
            }
            0xFD => {
                let end = pos
                    .checked_add(8)
                    .ok_or_else(|| CoreError::InvalidState("u64 varint offset overflow".into()))?;
                let buf = slice
                    .get(*pos..end)
                    .ok_or_else(|| CoreError::InvalidState("truncated u64 varint".into()))?;
                *pos = end;
                Ok(u64::from_le_bytes(buf.try_into().expect("8B")))
            }
            other => Err(CoreError::InvalidState(format!(
                "invalid bincode2 varint tag 0x{other:02x}"
            ))),
        }
    }

    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut pos = 0usize;
    let count_u64 = read_varint(bytes, &mut pos)?;
    let count = usize::try_from(count_u64)
        .map_err(|_| CoreError::InvalidState("folder_settings.dat count overflow".into()))?;
    let mut out = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let len_u64 = read_varint(bytes, &mut pos)?;
        let len = usize::try_from(len_u64).map_err(|_| {
            CoreError::InvalidState("folder_settings.dat string length overflow".into())
        })?;
        let end = pos.checked_add(len).ok_or_else(|| {
            CoreError::InvalidState("folder_settings.dat string offset overflow".into())
        })?;
        let str_bytes = bytes
            .get(pos..end)
            .ok_or_else(|| CoreError::InvalidState("truncated string in folder_settings.dat".into()))?;
        pos = end;
        let s = String::from_utf8(str_bytes.to_vec())
            .map_err(|e| CoreError::InvalidState(format!("invalid UTF-8 in folder_settings.dat: {e}")))?;
        out.push(s);
    }
    Ok(out)
}

/// Encodes `Vec<String>` in the exact `bincode` 2 varint layout (for migration tests & compat).
pub fn encode_folder_settings_dat(paths: &[String]) -> Vec<u8> {
    fn write_varint(out: &mut Vec<u8>, v: u64) {
        if v < 0xFB {
            out.push(v as u8);
        } else if v <= u16::MAX as u64 {
            out.push(0xFB);
            out.extend_from_slice(&(v as u16).to_le_bytes());
        } else if v <= u32::MAX as u64 {
            out.push(0xFC);
            out.extend_from_slice(&(v as u32).to_le_bytes());
        } else {
            out.push(0xFD);
            out.extend_from_slice(&v.to_le_bytes());
        }
    }

    let mut out = Vec::new();
    write_varint(&mut out, paths.len() as u64);
    for p in paths {
        write_varint(&mut out, p.len() as u64);
        out.extend_from_slice(p.as_bytes());
    }
    out
}

fn upsert_file_node_exec(conn: &Connection, rec: &FileNodeRecord) -> CoreResult<()> {
    let n = &rec.node;
    conn.execute(
        "INSERT INTO file_nodes (
            task_id, node_id, parent_id, name, node_type, status, version,
            content_version, local_modified_at, nas_modified_at, file_index,
            file_size, file_hash, pinned, cf_pin_state, cf_in_sync, hydrated,
            sync_status, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
        ON CONFLICT(task_id, node_id) DO UPDATE SET
            parent_id = excluded.parent_id,
            name = excluded.name,
            node_type = excluded.node_type,
            status = excluded.status,
            version = excluded.version,
            content_version = excluded.content_version,
            local_modified_at = excluded.local_modified_at,
            nas_modified_at = excluded.nas_modified_at,
            file_index = excluded.file_index,
            file_size = excluded.file_size,
            file_hash = excluded.file_hash,
            pinned = excluded.pinned,
            cf_pin_state = excluded.cf_pin_state,
            cf_in_sync = excluded.cf_in_sync,
            hydrated = excluded.hydrated,
            sync_status = excluded.sync_status,
            updated_at = excluded.updated_at",
        params![
            n.task_id,
            n.id,
            n.parent_id,
            n.name,
            n.node_type.as_str(),
            n.status as i32,
            n.version,
            rec.content_version,
            n.local_modified_time,
            n.nas_modified_time,
            n.file_index.map(|v| v as i64),
            n.file_size.map(|v| v as i64),
            n.hash,
            i32::from(n.pinned),
            rec.cf_pin_state,
            rec.cf_in_sync,
            i32::from(rec.hydrated),
            rec.sync_status,
            n.created_at,
            n.update_at,
        ],
    )?;
    Ok(())
}

fn upsert_base_version_exec(conn: &Connection, rec: &BaseVersionRecord) -> CoreResult<()> {
    conn.execute(
        "INSERT INTO file_base_versions (
            local_root, remote_root, local_path, remote_path,
            server_version, content_version, local_size, local_mtime, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
        ON CONFLICT(local_root, remote_root, remote_path) DO UPDATE SET
            local_path = excluded.local_path,
            server_version = excluded.server_version,
            content_version = excluded.content_version,
            local_size = excluded.local_size,
            local_mtime = excluded.local_mtime,
            updated_at = excluded.updated_at",
        params![
            normalize_db_path(&rec.local_root),
            normalize_db_path(&rec.remote_root),
            normalize_db_path(&rec.local_path),
            normalize_db_path(&rec.remote_path),
            rec.server_version,
            rec.content_version,
            rec.local_size,
            rec.local_mtime,
            rec.updated_at,
        ],
    )?;
    Ok(())
}

fn map_nas_account_row(r: &Row<'_>) -> rusqlite::Result<NasAccount> {
    let uid_i64: i64 = r.get(2)?;
    Ok(NasAccount {
        id: r.get(0)?,
        nas_id: r.get(1)?,
        uid: uid_i64.max(0) as u64,
        nas_name: r.get(3)?,
        address: r.get(4)?,
        username: r.get(5)?,
        conn_type: r.get(6)?,
        secret_data: r.get(7)?,
        long_token: r.get(8)?,
        token: r.get(9)?,
        failed_code: r.get(10)?,
        pub_key: r.get(11)?,
        secret: r.get(12)?,
        si: r.get(13)?,
        computer_name: r.get(14)?,
        fnos_version: r.get(15)?,
        created_at: r.get(16)?,
        updated_at: r.get(17)?,
        cookie: r.get(18)?,
    })
}

fn map_task_row(r: &Row<'_>) -> rusqlite::Result<Task> {
    let mode_str: String = r.get(7)?;
    let mode = mode_str.parse().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, Box::new(e))
    })?;
    Ok(Task {
        id: r.get(0)?,
        nas_acc_id: r.get(1)?,
        name: r.get(2)?,
        address: r.get(3)?,
        conn_type: r.get(4)?,
        uuid: r.get(5)?,
        identifier: r.get(6)?,
        mode,
        nas_path: r.get(8)?,
        pc_path: r.get(9)?,
        status: r.get(10)?,
        is_init_sync: r.get(11)?,
        created_at: r.get(12)?,
        updated_at: r.get(13)?,
        open_cloud: r.get(14)?,
        open_mirror: r.get(15)?,
    })
}

fn map_log_row(r: &Row<'_>) -> rusqlite::Result<LogRow> {
    Ok(LogRow {
        id: r.get(0)?,
        task_id: r.get(1)?,
        action_code: r.get(2)?,
        is_dir: r.get(3)?,
        name: r.get(4)?,
        path: r.get(5)?,
        status: r.get(6)?,
        failed_code: r.get(7)?,
        failed_text: r.get(8)?,
        sync_folder: r.get(9)?,
        payload: r.get(10)?,
        created_at: r.get(11)?,
        file_size: None,
        progress: None,
    })
}

fn map_file_node_row(r: &Row<'_>) -> rusqlite::Result<FileNodeRecord> {
    let node_type_str: String = r.get(4)?;
    let node_type = match node_type_str.as_str() {
        "dir" => NodeType::Dir,
        _ => NodeType::File,
    };
    let status_i32: i32 = r.get(5)?;
    let status = FileStatus::try_from(status_i32).unwrap_or(FileStatus::Initialized);
    let file_index_opt: Option<i64> = r.get(10)?;
    let file_size_opt: Option<i64> = r.get(11)?;
    let pinned_i32: i32 = r.get(13)?;
    let hydrated_i32: i32 = r.get(16)?;

    Ok(FileNodeRecord {
        node: NodeData {
            task_id: r.get(0)?,
            id: r.get(1)?,
            parent_id: r.get(2)?,
            name: r.get(3)?,
            node_type,
            status,
            version: r.get(6)?,
            local_modified_time: r.get(8)?,
            nas_modified_time: r.get(9)?,
            file_index: file_index_opt.map(|v| v.max(0) as u64),
            file_size: file_size_opt.map(|v| v.max(0) as u64),
            hash: r.get(12)?,
            pinned: pinned_i32 != 0,
            created_at: r.get(18)?,
            update_at: r.get(19)?,
        },
        content_version: r.get(7)?,
        cf_pin_state: r.get(14)?,
        cf_in_sync: r.get(15)?,
        hydrated: hydrated_i32 != 0,
        sync_status: r.get(17)?,
    })
}

fn map_base_version_row(r: &Row<'_>) -> rusqlite::Result<BaseVersionRecord> {
    Ok(BaseVersionRecord {
        local_root: r.get(0)?,
        remote_root: r.get(1)?,
        local_path: r.get(2)?,
        remote_path: r.get(3)?,
        server_version: r.get(4)?,
        content_version: r.get(5)?,
        local_size: r.get(6)?,
        local_mtime: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

fn table_exists(conn: &Connection, table: &str) -> CoreResult<bool> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
            params![table],
            |r| r.get(0),
        )
        .optional()?;
    Ok(exists.is_some())
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> CoreResult<bool> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(cols.iter().any(|c| c == column))
}

fn ensure_column_exists(
    conn: &Connection,
    table: &str,
    column: &str,
    column_def: &str,
) -> CoreResult<()> {
    if !column_exists(conn, table, column)? {
        conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {column_def}"),
            [],
        )?;
    }
    Ok(())
}

fn normalize_db_path(p: &str) -> String {
    p.replace('\\', "/").trim_end_matches('/').to_string()
}

fn escape_like_pattern(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn normalize_windows_cmp_path(path: &str) -> String {
    let replaced = path.trim().replace('/', "\\");
    let trimmed = replaced.trim_end_matches('\\');
    trimmed.to_ascii_lowercase()
}

/// Returns `true` if two local Windows paths are equal or one is a nested subfolder of the other.
pub fn paths_overlap_windows(a: &str, b: &str) -> bool {
    let na = normalize_windows_cmp_path(a);
    let nb = normalize_windows_cmp_path(b);
    if na.is_empty() || nb.is_empty() {
        return false;
    }
    if na == nb {
        return true;
    }
    let a_child_of_b = na
        .strip_prefix(&nb)
        .is_some_and(|rest| rest.starts_with('\\'));
    let b_child_of_a = nb
        .strip_prefix(&na)
        .is_some_and(|rest| rest.starts_with('\\'));
    a_child_of_b || b_child_of_a
}

fn normalize_nas_path_for_dup_check(path: &str) -> String {
    let norm = path.trim().replace('\\', "/");
    let trimmed = norm.trim_end_matches('/');
    if trimmed.is_empty() && norm.starts_with('/') {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn replace_prefix(value: &str, old_prefix: &str, new_prefix: &str) -> String {
    if value == old_prefix {
        new_prefix.to_string()
    } else if let Some(rest) = value.strip_prefix(&format!("{old_prefix}/")) {
        format!("{new_prefix}/{rest}")
    } else {
        value.to_string()
    }
}

/// Converts a list of [`SystemTableEntry`] into a lookup map.
pub fn settings_to_map(entries: Vec<SystemTableEntry>) -> HashMap<String, String> {
    entries.into_iter().map(|e| (e.key, e.value)).collect()
}

pub(crate) fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub(crate) fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use fnsync_proto::models::SyncMode;

    fn sample_acc() -> NasAccountCreate {
        NasAccountCreate {
            nas_id: "m1".into(),
            uid: 1000,
            nas_name: "nas".into(),
            address: "192.168.1.10:5667".into(),
            conn_type: "ip".into(),
            username: "u".into(),
            secret_data: String::new(),
            long_token: "lt".into(),
            token: "t".into(),
            failed_code: 0,
            pub_key: "pk".into(),
            secret: "sec".into(),
            si: "si".into(),
            computer_name: "pc".into(),
            fnos_version: "1.2.0".into(),
            cookie: String::new(),
        }
    }

    fn sample_task(acc_id: i64, name: &str, pc: &str, nas: &str) -> TaskEntryCreate {
        TaskEntryCreate {
            nas_acc_id: acc_id,
            name: name.into(),
            address: "192.168.1.10:5667".into(),
            conn_type: "ip".into(),
            uuid: format!("u-{name}"),
            identifier: format!("id-{name}"),
            mode: SyncMode::Bisynchronous,
            nas_path: nas.into(),
            pc_path: pc.into(),
            status: 1,
            is_init_sync: 0,
            filter_rule: FilterRule::default().to_db(),
            open_cloud: false,
            open_mirror: false,
        }
    }

    #[test]
    fn rename_base_version_prefix_escapes_sql_like_wildcards() {
        let store = Store::open_in_memory().unwrap();
        let lr = r"C:\Sync\Root";
        let rr = "/vol1/1000/Sync";
        for (lp, rp) in [
            (r"C:\Sync\Root\2024_01\a.txt", "2024_01/a.txt"),
            (r"C:\Sync\Root\2024-01\b.txt", "2024-01/b.txt"),
        ] {
            store
                .upsert_base_version(&BaseVersionRecord {
                    local_root: lr.into(),
                    remote_root: rr.into(),
                    local_path: lp.into(),
                    remote_path: rp.into(),
                    server_version: 1,
                    content_version: 1,
                    local_size: Some(10),
                    local_mtime: Some(10),
                    updated_at: 10,
                })
                .unwrap();
        }

        let moved = store
            .rename_base_version_prefix(
                lr,
                rr,
                "2024_01",
                "2024_02",
                r"C:\Sync\Root\2024_01",
                r"C:\Sync\Root\2024_02",
            )
            .unwrap();
        assert_eq!(moved, 1);
        assert!(store.get_base_version(lr, rr, "2024_02/a.txt").unwrap().is_some());
        assert!(store.get_base_version(lr, rr, "2024_01/a.txt").unwrap().is_none());
        assert!(store.get_base_version(lr, rr, "2024-01/b.txt").unwrap().is_some());
    }

    #[test]
    fn create_task_rejects_overlapping_pc_path_and_duplicate_nas_path_atomically() {
        let store = Store::open_in_memory().unwrap();
        let acc_id = store.insert_nas_account(&sample_acc()).unwrap();
        store
            .create_task(&sample_task(acc_id, "Docs", r"C:\Users\demo\Docs", "/vol1/1000/Docs"))
            .unwrap();

        let err_overlap = store
            .create_task(&sample_task(
                acc_id,
                "DocsSub",
                r"c:/users/demo/docs/sub",
                "/vol1/1000/Other",
            ))
            .unwrap_err();
        assert!(matches!(err_overlap, CoreError::Constraint(ref msg) if msg.starts_with("path_overlap:")));

        let err_nas = store
            .create_task(&sample_task(
                acc_id,
                "DocsDupNas",
                r"C:\Users\demo\Other",
                "/vol1/1000/Docs/",
            ))
            .unwrap_err();
        assert!(matches!(err_nas, CoreError::Constraint(ref msg) if msg.starts_with("nas_path_duplicate:")));
    }

    #[test]
    fn decode_folder_settings_dat_and_log_queries_handle_huge_bounds() {
        // Bincode2: count=1, string length=u64::MAX (0xFD + 8x 0xFF) -> checked_add error, no panic.
        let mut crafted = vec![0x01, 0xFD];
        crafted.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(decode_folder_settings_dat(&crafted).is_err());

        let store = Store::open_in_memory().unwrap();
        let resp = store
            .query_logs(&GetLogsParams {
                page: u64::MAX,
                page_size: Some(u64::MAX),
                start_time: String::new(),
                end_time: String::new(),
                keyword: "100%_test".into(),
                action_code: None,
                is_dir: None,
                task_id: None,
                status: None,
            })
            .unwrap();
        assert_eq!(resp.total, 0);
        assert_eq!(store.prune_logs_by_retention(u64::MAX, u64::MAX).unwrap(), 0);
    }

    #[test]
    fn delete_base_versions_for_root_isolates_by_root() {
        let store = Store::open_in_memory().unwrap();
        let lr1 = r"C:\Sync\Pictures";
        let rr1 = "/vol2/1000/sync/Pictures";
        let lr2 = r"C:\Sync\Music";
        let rr2 = "/vol2/1000/sync/Music";
        for (lr, rr, lp, rp) in [
            (lr1, rr1, r"C:\Sync\Pictures\a.jpg", "a.jpg"),
            (lr1, rr1, r"C:\Sync\Pictures\sub\b.jpg", "sub/b.jpg"),
            (lr2, rr2, r"C:\Sync\Music\c.mp3", "c.mp3"),
        ] {
            store
                .upsert_base_version(&BaseVersionRecord {
                    local_root: lr.into(),
                    remote_root: rr.into(),
                    local_path: lp.into(),
                    remote_path: rp.into(),
                    server_version: 1,
                    content_version: 1,
                    local_size: Some(10),
                    local_mtime: Some(10),
                    updated_at: 10,
                })
                .unwrap();
        }

        let deleted = store.delete_base_versions_for_root(lr1, rr1).unwrap();
        assert_eq!(deleted, 2);
        assert!(store.list_base_versions_for_root(lr1, rr1).unwrap().is_empty());
        assert_eq!(store.list_base_versions_for_root(lr2, rr2).unwrap().len(), 1);
    }

    #[test]
    fn open_migrates_legacy_tasks_without_open_mirror_and_roundtrips_sync_prefer() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy.sqlite");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE store_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 CREATE TABLE system_table (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 CREATE TABLE nas_accounts (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     nas_id TEXT NOT NULL, uid INTEGER NOT NULL, nas_name TEXT NOT NULL,
                     address TEXT NOT NULL, username TEXT NOT NULL, conn_type TEXT NOT NULL,
                     secret_data TEXT NOT NULL, long_token TEXT NOT NULL, token TEXT NOT NULL,
                     failed_code INTEGER NOT NULL DEFAULT 0, pub_key TEXT NOT NULL,
                     secret TEXT NOT NULL, si TEXT NOT NULL, computer_name TEXT NOT NULL,
                     fnos_version TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL,
                     updated_at INTEGER NOT NULL
                 );
                 CREATE TABLE tasks (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     nas_acc_id INTEGER NOT NULL, name TEXT NOT NULL, address TEXT NOT NULL,
                     conn_type TEXT NOT NULL, uuid TEXT NOT NULL, identifier TEXT NOT NULL,
                     mode TEXT NOT NULL, nas_path TEXT NOT NULL, pc_path TEXT NOT NULL,
                     status INTEGER NOT NULL, is_init_sync INTEGER NOT NULL DEFAULT 0,
                     created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL,
                     open_cloud INTEGER NOT NULL DEFAULT 0
                 );
                 INSERT INTO tasks (nas_acc_id, name, address, conn_type, uuid, identifier, mode, nas_path, pc_path, status, is_init_sync, created_at, updated_at, open_cloud)
                 VALUES (1, 'Legacy', '127.0.0.1:5667', 'ip', 'u', 'id', 'uploadonly', '/v/a', 'C:\\\\A', 4, 1, 1, 1, 0);",
            )
            .unwrap();
        }

        let store = Store::open(&db_path).unwrap();
        let all = store.get_all_tasks().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].open_mirror, 0);

        let acc_id = store.insert_nas_account(&sample_acc()).unwrap();
        let mut create = sample_task(acc_id, "MirrorUp", r"C:\Sync\Up", "/vol1/1000/Up");
        create.mode = SyncMode::UploadOnly;
        create.open_cloud = true;
        create.open_mirror = true;
        let tid = store.create_task(&create).unwrap();
        let created = store.get_task(tid).unwrap().unwrap();
        assert_eq!(created.open_cloud, 0);
        assert_eq!(created.open_mirror, 1);

        store
            .update_task(
                tid,
                &TaskEntryUpdate {
                    name: "MirrorBisync".into(),
                    mode: SyncMode::Bisynchronous,
                    filter_rule: FilterRule::default().to_db(),
                    open_cloud: Some(true),
                    open_mirror: Some(true),
                },
            )
            .unwrap();
        let updated = store.get_task(tid).unwrap().unwrap();
        assert_eq!(updated.open_cloud, 1);
        assert_eq!(updated.open_mirror, 0);

        assert_eq!(store.get_sync_prefer().unwrap(), SyncPrefer::Remote);
        store.set_setting("sync_prefer", "local").unwrap();
        assert_eq!(store.get_sync_prefer().unwrap(), SyncPrefer::Local);
    }
}
