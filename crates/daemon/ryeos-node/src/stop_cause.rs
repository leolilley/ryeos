//! The cause a daemon leaves when it stops without a handled exit.
//!
//! A running daemon keeps one file beside its lifecycle marker. Its first line
//! is the incarnation's `started_at`; a panic or a fatal signal appends one
//! cause line. The next start reads it only when that first line names the
//! incarnation the marker showed ended, so a stale file never names the wrong
//! stop, and removes it once the journal holds the cause.
//!
//! Panics are written by a hook that then runs the hook that was installed
//! before it; fatal signals by `lillux::fatal_signal`, which writes a prebuilt
//! line and hands the signal back to the previous action. Neither runs while
//! the process is healthy, and no timer or background write exists.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const CAUSE_FILE: &str = "last-stop-cause";
/// Longest cause line kept, in bytes.
pub const MAX_CAUSE_BYTES: usize = 400;

/// The journal's text for a stop no in-process recorder could name.
pub const NO_IN_PROCESS_CAUSE: &str = "no in-process cause recorded: the daemon was stopped without a handler (SIGKILL, kernel out-of-memory kill, power loss) or before its cause recorder started";

pub fn cause_path(state_dir: &Path) -> PathBuf {
    state_dir.join(CAUSE_FILE)
}

static PANIC_FILE: OnceLock<Mutex<File>> = OnceLock::new();
/// The descriptor the fatal-signal recorder writes to: held here, open for the
/// life of the process.
#[cfg(unix)]
static SIGNAL_FILE: OnceLock<File> = OnceLock::new();

/// Start this incarnation's cause file and install the panic hook and the
/// fatal-signal recorder. Call once, after the previous run's cause was read.
pub fn install(state_dir: &Path, started_at: &str) -> anyhow::Result<()> {
    let path = cause_path(state_dir);
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&path)
        .map_err(|error| anyhow::anyhow!("open {}: {error}", path.display()))?;
    writeln!(file, "{started_at}")?;
    let file_for_signals = file.try_clone()?;
    PANIC_FILE
        .set(Mutex::new(file))
        .map_err(|_| anyhow::anyhow!("the stop-cause recorder is already installed"))?;
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let line = panic_line(info);
        if let Some(file) = PANIC_FILE.get()
            && let Ok(mut file) = file.lock()
        {
            // Best effort: the panic goes on whether or not this write lands.
            let _ = writeln!(file, "{line}");
        }
        previous(info);
    }));
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let held = SIGNAL_FILE.get_or_init(|| file_for_signals).as_raw_fd();
        lillux::fatal_signal::install(held, "")
            .map_err(|error| anyhow::anyhow!("install the fatal-signal recorder: {error}"))?;
    }
    #[cfg(not(unix))]
    drop(file_for_signals);
    Ok(())
}

fn panic_line(info: &std::panic::PanicHookInfo<'_>) -> String {
    let message = info
        .payload()
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| info.payload().downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic without a text message".to_owned());
    let location = info
        .location()
        .map(|location| format!("{}:{}", location.file(), location.line()))
        .unwrap_or_else(|| "unknown location".to_owned());
    let thread = std::thread::current();
    let text = format!(
        "panic in thread {} at {location}: {}",
        thread.name().unwrap_or("unnamed"),
        message.replace('\n', " ")
    );
    bound(&text)
}

fn bound(text: &str) -> String {
    let mut end = text.len().min(MAX_CAUSE_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// The cause the previous incarnation `started_at` left, when its cause file
/// names that incarnation and holds a cause line.
pub fn read_cause(state_dir: &Path, started_at: &str) -> Option<String> {
    let raw = std::fs::read(cause_path(state_dir)).ok()?;
    let text = String::from_utf8_lossy(&raw[..raw.len().min(4096)]).into_owned();
    let mut lines = text.lines();
    if lines.next()? != started_at {
        return None;
    }
    let cause = lines.next()?.trim();
    (!cause.is_empty()).then(|| bound(cause))
}

/// Remove the cause file once its cause is journaled (or has none to give).
pub fn remove(state_dir: &Path) {
    let _ = std::fs::remove_file(cause_path(state_dir));
}

/// Fill an inferred unclean exit with the cause its incarnation recorded, or
/// with [`NO_IN_PROCESS_CAUSE`] when it recorded none. Other inferences pass
/// through: an exit that was not proven unclean has no cause to name.
pub fn with_cause(
    inferred: Option<crate::lifecycle_marker::InferredExit>,
    state_dir: &Path,
) -> Option<crate::lifecycle_marker::InferredExit> {
    use crate::lifecycle_marker::InferredExit;
    match inferred? {
        InferredExit::Unclean(mut unclean) => {
            unclean.cause = Some(
                read_cause(state_dir, &unclean.started_at)
                    .unwrap_or_else(|| NO_IN_PROCESS_CAUSE.to_owned()),
            );
            Some(InferredExit::Unclean(unclean))
        }
        other => Some(other),
    }
}

#[cfg(test)]
mod tests;
