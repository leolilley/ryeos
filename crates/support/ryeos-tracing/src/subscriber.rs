//! Unified subscriber initialization for all Rye OS binaries.
//!
//! # Usage
//!
//! ```no_run
//! ryeos_tracing::init_subscriber(ryeos_tracing::SubscriberConfig::default());
//! ```
//!
//! # Environment Variables
//!
//! - `RUST_LOG` — standard tracing filter (e.g. `"ryeosd=debug,ryeos_engine=info"`)
//! - `RYEOS_TRACE_JSON` — if set, output structured JSON instead of pretty human format

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;
use std::sync::{Arc, Mutex};

use tracing_subscriber::filter::{FilterExt as _, filter_fn};
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, Layer};

// Every crate keeps its warnings and errors: the leading `warn` is the floor,
// so a crate missing from the info list (the node crate's lifecycle warnings
// were lost this way, including crash detection after SIGKILL) still reaches
// the operator. The info entries name the first-party crates whose routine
// lines belong in the daemon log.
const DAEMON_DEFAULT_FILTER: &str = "warn,ryeosd=info,ryeos_engine=info,ryeos_engine::authority::trust=warn,ryeos_state=info,ryeos_executor=info,ryeos_app=info,ryeos_node=info,ryeos_node_runtime=info,ryeos_scheduler=info,ryeos_scheduler_service=info,ryeos_api=info,lillux=info,ryeos.metrics=info";

/// Configuration for the tracing subscriber.
#[derive(Debug)]
pub struct SubscriberConfig {
    /// Tracing filter string. Falls back to `RUST_LOG` env var, then this default.
    pub default_filter: String,
    /// If true, output structured JSON (for log aggregation).
    pub json_output: bool,
    /// Include module path in output.
    pub with_target: bool,
    /// Include file:line in output.
    pub with_file: bool,
    /// Include thread IDs in output.
    pub with_thread_ids: bool,
}

impl Default for SubscriberConfig {
    fn default() -> Self {
        Self {
            default_filter: "info".into(),
            json_output: std::env::var("RYEOS_TRACE_JSON").is_ok(),
            with_target: true,
            with_file: false,
            with_thread_ids: false,
        }
    }
}

impl SubscriberConfig {
    /// Config suitable for the ryeosd daemon.
    pub fn for_daemon() -> Self {
        Self {
            default_filter: DAEMON_DEFAULT_FILTER.into(),
            ..Self::default()
        }
    }

    /// Config suitable for the ryeosd daemon with an ndjson file sink.
    ///
    /// Installs the stderr layer (human-readable) PLUS a second
    /// `fmt::layer().json()` that appends structured ndjson lines to
    /// `<app_root>/.ryeos/state/trace-events.ndjson`. The file survives daemon
    /// restart so test harnesses can tail across runs, and is size-capped:
    /// past the size the node's signed `trace` policy names it rotates to
    /// `trace-events.ndjson.1` (replacing the previous generation), bounding
    /// disk usage at ~2× the cap regardless of daemon lifetime.
    ///
    /// The policy loads after the subscriber is installed, so the file is not
    /// opened here: the returned [`TraceSinkOpener`] opens it once the size is
    /// known, and lines written before then wait in a bounded buffer (the
    /// stderr layer carries them at once).
    ///
    /// The file sink deliberately ignores `RUST_LOG` for trust-verification
    /// spans: [`keeps_in_file_sink`] drops everything below `warn` from
    /// [`TRUST_TARGET`] however the filter is set. A signature check runs
    /// about 1,900 times per tool call, so recording each one filled a small
    /// disk in hours. An operator who wants them reads stderr, which still
    /// follows `RUST_LOG`.
    pub fn for_daemon_with_file_sink(state_dir: &Path) -> (Self, TraceSinkOpener) {
        // Ensure the .ryeos/state/ directory exists before opening the file.
        let state_dir_path = state_dir.join(".ryeos").join("state");
        if let Err(e) = std::fs::create_dir_all(&state_dir_path) {
            // Log but continue — the file open below will produce a clearer
            // error if the directory truly can't be created.
            eprintln!(
                "warn: failed to create trace dir {}: {e}",
                state_dir_path.display()
            );
        }

        let trace_path = state_dir
            .join(".ryeos")
            .join("state")
            .join("trace-events.ndjson");
        let writer = SharedFileWriter::waiting(&trace_path);
        let opener = TraceSinkOpener(writer.clone());

        // Build the registry: stderr (human) + file (ndjson).
        let filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new(DAEMON_DEFAULT_FILTER));

        // File layer: structured JSON, span NEW/CLOSE events.
        let file_layer = tracing_subscriber::fmt::layer()
            .json()
            .with_writer(writer)
            .with_ansi(false)
            .with_span_events(
                tracing_subscriber::fmt::format::FmtSpan::NEW
                    | tracing_subscriber::fmt::format::FmtSpan::CLOSE,
            );

        // Stderr layer: human-readable for operator convenience. The writer
        // must be stderr explicitly — fmt::layer() defaults to stdout, which
        // the daemon runs with /dev/null (and stdout is reserved for
        // structured results everywhere else in the system), so a default
        // writer here silently discards every human-readable daemon line,
        // including the boot heartbeats `ryeos start` points operators at.
        let stderr_layer = tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .with_target(true)
            .with_filter(filter.clone());

        let file_layer = file_layer.with_filter(filter.and(filter_fn(keeps_in_file_sink)));

        let _ = tracing_subscriber::registry()
            .with(stderr_layer)
            .with(file_layer)
            .try_init();

        (
            Self {
                default_filter: DAEMON_DEFAULT_FILTER.into(),
                ..Self::default()
            },
            opener,
        )
    }

    /// Config suitable for the graph runtime.
    pub fn for_graph_runtime() -> Self {
        Self {
            default_filter: "warn,ryeos_graph_runtime=info,ryeos_engine=info".into(),
            ..Self::default()
        }
    }

    /// Config suitable for the directive runtime.
    pub fn for_directive_runtime() -> Self {
        Self {
            default_filter: "warn,ryeos_directive_runtime=info,ryeos_engine=info".into(),
            ..Self::default()
        }
    }

    /// Config suitable for CLI tools (ryeos-core-tools, etc.).
    pub fn for_cli_tool() -> Self {
        Self {
            default_filter: "info".into(),
            ..Self::default()
        }
    }
}

/// The target of the signature-verification spans, which are far too frequent
/// for the on-disk sink.
pub const TRUST_TARGET: &str = "ryeos_engine::authority::trust";

/// Whether an event or span may reach the file sink, whatever `RUST_LOG`
/// says: trust-verification output below `warn` never does.
pub fn keeps_in_file_sink(metadata: &tracing::Metadata<'_>) -> bool {
    !(metadata.target() == TRUST_TARGET && *metadata.level() > tracing::Level::WARN)
}

/// The bounds of the pre-policy buffer: the most bytes and the most lines the
/// sink holds while it waits for the node policy to name its size. Code holds
/// them because no policy is in reach yet; the oldest line is dropped past
/// either and counted.
pub const WAITING_MAX_BYTES: usize = 1024 * 1024;
pub const WAITING_MAX_LINES: usize = 4096;

/// A size-capped `MakeWriter` sharing one appending `File` across all tracing
/// writes. Each write acquires the mutex, appends a line, and releases. Once
/// the file passes the rotation threshold it is renamed to `<name>.1`
/// (replacing any previous generation) and a fresh file is opened — total
/// disk usage stays bounded at ~2× the threshold.
///
/// A sink made with [`SharedFileWriter::waiting`] has no file and no size yet:
/// it holds the first lines in a bounded buffer until [`TraceSinkOpener::open`]
/// is given the size.
#[derive(Clone)]
pub struct SharedFileWriter(Arc<Mutex<TraceSink>>);

enum TraceSink {
    /// No size is known yet: lines wait here, oldest dropped past the bounds.
    Waiting {
        path: std::path::PathBuf,
        lines: std::collections::VecDeque<Vec<u8>>,
        bytes: usize,
        dropped: u64,
    },
    Open(OpenSink),
}

struct OpenSink {
    file: std::fs::File,
    path: std::path::PathBuf,
    bytes: u64,
    rotate_at: u64,
}

impl OpenSink {
    /// Rename the current file to `<name>.1` and open a fresh one. Failures
    /// are swallowed (a trace sink must never take the daemon down); the
    /// counter resets either way so a failing rotation is retried once per
    /// threshold's worth of writes, not on every line.
    fn rotate(&mut self) {
        let mut rotated_name = self
            .path
            .file_name()
            .map(ToOwned::to_owned)
            .unwrap_or_default();
        rotated_name.push(".1");
        let rotated = self.path.with_file_name(rotated_name);
        if std::fs::rename(&self.path, &rotated).is_ok()
            && let Ok(fresh) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
        {
            self.file = fresh;
        }
        self.bytes = 0;
    }

    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.bytes >= self.rotate_at {
            self.rotate();
        }
        let n = self.file.write(buf)?;
        self.bytes += n as u64;
        Ok(n)
    }
}

impl SharedFileWriter {
    /// Open (or create) an appending sink at `path`, rotating once it grows
    /// past `rotate_at` bytes. An already-oversized file rotates on the
    /// first write.
    pub fn open(path: &Path, rotate_at: u64) -> std::io::Result<Self> {
        Ok(Self(Arc::new(Mutex::new(TraceSink::Open(OpenSink::at(
            path, rotate_at,
        )?)))))
    }

    /// A sink at `path` with no file and no size yet. Nothing touches the
    /// disk until [`TraceSinkOpener::open`].
    pub fn waiting(path: &Path) -> Self {
        Self(Arc::new(Mutex::new(TraceSink::Waiting {
            path: path.to_path_buf(),
            lines: std::collections::VecDeque::new(),
            bytes: 0,
            dropped: 0,
        })))
    }
}

impl OpenSink {
    fn at(path: &Path, rotate_at: u64) -> std::io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            file,
            path: path.to_path_buf(),
            bytes,
            rotate_at,
        })
    }
}

/// Opens the daemon's waiting trace sink once the node policy names its size.
pub struct TraceSinkOpener(SharedFileWriter);

impl TraceSinkOpener {
    /// An opener for a waiting sink made elsewhere (tests drive one directly).
    pub fn for_writer(writer: &SharedFileWriter) -> Self {
        Self(writer.clone())
    }

    /// Create the file, write one line saying how many early lines were
    /// dropped when the waiting buffer overflowed, then the buffered lines in
    /// order, and from here on write straight to the file, rotating past
    /// `rotate_at` bytes.
    pub fn open(self, rotate_at: u64) -> std::io::Result<()> {
        let mut sink = self
            .0
            .0
            .lock()
            .map_err(|e| std::io::Error::other(format!("lock poisoned: {e}")))?;
        let TraceSink::Waiting {
            path,
            lines,
            dropped,
            ..
        } = &mut *sink
        else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut open = OpenSink::at(path, rotate_at)?;
        if *dropped > 0 {
            open.write(
                format!(
                    "{{\"level\":\"WARN\",\"fields\":{{\"message\":\"{dropped} trace lines were dropped before the sink opened\"}}}}\n"
                )
                .as_bytes(),
            )?;
        }
        for line in lines.drain(..) {
            open.write(&line)?;
        }
        *sink = TraceSink::Open(open);
        Ok(())
    }
}

impl std::io::Write for &SharedFileWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut sink = self
            .0
            .lock()
            .map_err(|e| std::io::Error::other(format!("lock poisoned: {e}")))?;
        match &mut *sink {
            TraceSink::Open(open) => open.write(buf),
            TraceSink::Waiting {
                lines,
                bytes,
                dropped,
                ..
            } => {
                lines.push_back(buf.to_vec());
                *bytes += buf.len();
                while *bytes > WAITING_MAX_BYTES || lines.len() > WAITING_MAX_LINES {
                    match lines.pop_front() {
                        Some(old) => {
                            *bytes -= old.len();
                            *dropped += 1;
                        }
                        None => break,
                    }
                }
                Ok(buf.len())
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut sink = self
            .0
            .lock()
            .map_err(|e| std::io::Error::other(format!("lock poisoned: {e}")))?;
        match &mut *sink {
            TraceSink::Open(open) => open.file.flush(),
            TraceSink::Waiting { .. } => Ok(()),
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedFileWriter {
    type Writer = &'a Self;

    fn make_writer(&'a self) -> Self::Writer {
        self
    }
}

/// Initialize the global tracing subscriber.
///
/// This is idempotent — safe to call multiple times. If a global subscriber
/// is already installed (e.g. by an earlier call or by a test harness),
/// subsequent calls are silent no-ops.
///
/// The `RUST_LOG` environment variable overrides `config.default_filter` when set.
pub fn init_subscriber(config: SubscriberConfig) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(&config.default_filter));

    // Tracing output MUST go to stderr — stdout is reserved for
    // structured runtime results (e.g. directive-runtime writes its
    // terminal `RuntimeResult` JSON to stdout for the daemon to
    // parse). Mixing tracing into stdout silently corrupts the
    // protocol and surfaces as "failed to parse runtime stdout"
    // errors at the daemon. The default `tracing_subscriber::fmt()`
    // writer is `std::io::stdout`, so this override is required.
    let _ = if config.json_output {
        tracing_subscriber::fmt()
            .json()
            .with_writer(std::io::stderr)
            .with_env_filter(filter)
            .with_target(config.with_target)
            .with_file(config.with_file)
            .with_thread_ids(config.with_thread_ids)
            .try_init()
    } else {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(filter)
            .with_target(config.with_target)
            .with_file(config.with_file)
            .with_thread_ids(config.with_thread_ids)
            .try_init()
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_are_sensible() {
        let config = SubscriberConfig::default();
        assert!(!config.json_output);
        assert!(config.with_target);
        assert!(!config.with_file);
        assert!(!config.with_thread_ids);
    }

    #[test]
    fn file_sink_rotates_past_the_size_cap() {
        use std::io::Write;

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("trace-events.ndjson");
        let writer = SharedFileWriter::open(&path, 32).unwrap();

        // First writes land in the primary file.
        (&writer)
            .write_all(b"line one, sized to fill the cap entirely\n")
            .unwrap();
        // The cap is now exceeded, so the next write rotates first.
        (&writer).write_all(b"line two\n").unwrap();

        let rotated = tmp.path().join("trace-events.ndjson.1");
        assert!(rotated.exists(), "expected a rotated generation");
        assert!(
            std::fs::read_to_string(&rotated)
                .unwrap()
                .contains("line one"),
            "rotated file should hold the pre-rotation content"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "line two\n",
            "primary file should hold only post-rotation content"
        );

        // A second rotation replaces the previous generation.
        (&writer)
            .write_all(b"line three, also fills the cap entirely\n")
            .unwrap();
        (&writer).write_all(b"line four\n").unwrap();
        assert!(
            std::fs::read_to_string(&rotated)
                .unwrap()
                .contains("line two"),
            "rotation should replace the previous generation"
        );
    }

    #[test]
    fn file_sink_rotates_an_already_oversized_file_on_first_write() {
        use std::io::Write;

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("trace-events.ndjson");
        std::fs::write(&path, vec![b'x'; 64]).unwrap();

        let writer = SharedFileWriter::open(&path, 32).unwrap();
        (&writer).write_all(b"fresh\n").unwrap();

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "fresh\n");
        assert!(tmp.path().join("trace-events.ndjson.1").exists());
    }

    #[test]
    fn preset_configs_have_distinct_filters() {
        let daemon = SubscriberConfig::for_daemon();
        let graph = SubscriberConfig::for_graph_runtime();
        let directive = SubscriberConfig::for_directive_runtime();
        let cli = SubscriberConfig::for_cli_tool();

        assert_ne!(daemon.default_filter, graph.default_filter);
        assert_ne!(daemon.default_filter, directive.default_filter);
        assert_ne!(daemon.default_filter, cli.default_filter);
        assert!(
            daemon.default_filter.contains("ryeos.metrics=info"),
            "daemon cache and execution metrics must be observable without a custom RUST_LOG"
        );
    }

    #[test]
    fn preset_filters_keep_every_crates_warnings() {
        for filter in [
            SubscriberConfig::for_daemon().default_filter,
            SubscriberConfig::for_graph_runtime().default_filter,
            SubscriberConfig::for_directive_runtime().default_filter,
        ] {
            assert!(
                filter.starts_with("warn,"),
                "a crate absent from the info list must still surface warnings: {filter}"
            );
        }
        let daemon = SubscriberConfig::for_daemon().default_filter;
        for target in ["ryeos_node=info", "ryeos_scheduler=info", "lillux=info"] {
            assert!(daemon.contains(target), "daemon filter lacks {target}");
        }
    }
}
