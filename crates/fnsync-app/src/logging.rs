//! Zero-thread, ultra-lightweight `tracing::Subscriber` writing to an in-memory ring buffer,
//! stderr, and an optional bounded log file (`<data_dir>/fnsync.log`).

use std::collections::VecDeque;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

const MAX_RING_LINES: usize = 200;
const MAX_LOG_FILE_BYTES: u64 = 2 * 1024 * 1024;

static LOGGER_STATE: OnceLock<Arc<LoggerState>> = OnceLock::new();

struct LoggerState {
    min_level: Level,
    ring: Mutex<VecDeque<String>>,
    file: Mutex<Option<File>>,
    next_span: AtomicU64,
}

/// Initializes the global lightweight `tracing` subscriber once (idempotent).
pub fn init_logging(log_file: Option<&Path>) {
    let state = LOGGER_STATE.get_or_init(|| {
        let min_level = parse_env_level().unwrap_or(Level::INFO);
        let file = log_file.and_then(|path| {
            if let Some(parent) = path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            // Truncate if the existing log exceeds 2 MiB to keep disk footprint tiny.
            if let Ok(meta) = std::fs::metadata(path) {
                if meta.len() > MAX_LOG_FILE_BYTES {
                    let _ = File::create(path);
                }
            }
            OpenOptions::new().create(true).append(true).open(path).ok()
        });
        Arc::new(LoggerState {
            min_level,
            ring: Mutex::new(VecDeque::with_capacity(MAX_RING_LINES)),
            file: Mutex::new(file),
            next_span: AtomicU64::new(1),
        })
    });

    let _ = tracing::subscriber::set_global_default(LightweightSubscriber(Arc::clone(state)));
}

/// Returns the most recent runtime log lines for diagnostics in the Web UI.
pub fn recent_runtime_logs() -> Vec<String> {
    let Some(state) = LOGGER_STATE.get() else {
        return Vec::new();
    };
    state
        .ring
        .lock()
        .map(|g| g.iter().cloned().collect())
        .unwrap_or_default()
}

fn parse_env_level() -> Option<Level> {
    let val = std::env::var("RUST_LOG").ok()?;
    let lower = val.trim().to_ascii_lowercase();
    if lower.contains("trace") {
        Some(Level::TRACE)
    } else if lower.contains("debug") {
        Some(Level::DEBUG)
    } else if lower.contains("warn") {
        Some(Level::WARN)
    } else if lower.contains("error") {
        Some(Level::ERROR)
    } else {
        Some(Level::INFO)
    }
}

struct LightweightSubscriber(Arc<LoggerState>);

impl Subscriber for LightweightSubscriber {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= self.0.min_level
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(self.0.next_span.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if !self.enabled(event.metadata()) {
            return;
        }
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);

        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let line = format!(
            "[{secs}] {:5} {}: {}",
            event.metadata().level(),
            event.metadata().target(),
            visitor.formatted()
        );

        if let Ok(mut ring) = self.0.ring.lock() {
            if ring.len() >= MAX_RING_LINES {
                ring.pop_front();
            }
            ring.push_back(line.clone());
        }

        if let Ok(mut file_guard) = self.0.file.lock() {
            if let Some(ref mut f) = *file_guard {
                let _ = writeln!(f, "{line}");
            }
        }

        if *event.metadata().level() <= Level::WARN {
            let _ = writeln!(std::io::stderr().lock(), "{line}");
        }
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[derive(Default)]
struct MessageVisitor {
    message: Option<String>,
    fields: Vec<String>,
}

impl MessageVisitor {
    fn formatted(&self) -> String {
        match (&self.message, self.fields.is_empty()) {
            (Some(msg), true) => msg.clone(),
            (Some(msg), false) => format!("{msg} ({})", self.fields.join(", ")),
            (None, true) => String::new(),
            (None, false) => self.fields.join(", "),
        }
    }
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            self.fields.push(format!("{}={value:?}", field.name()));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            self.fields.push(format!("{}={value}", field.name()));
        }
    }
}
