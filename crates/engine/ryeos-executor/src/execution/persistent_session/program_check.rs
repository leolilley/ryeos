//! A worker whose program the loader could not start is refused at admission.
//!
//! A dynamically linked program needs an interpreter and libraries that the
//! enclosure it runs in must show. The judgement reads the program's own ELF
//! tables (never executing anything) and searches the way the glibc loader
//! does, in the host's filesystem under node policy. A captured ceiling is not
//! judged (its mounts are resolved at spawn). It refuses only when it has read
//! every place and the interpreter or a needed library is in none; anything it
//! cannot read with certainty is left to the launch, as before.

use std::collections::BTreeMap;
use std::path::PathBuf;

use ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling as Ceiling;
use ryeos_engine::isolation::system_runtime_mount_roots;
use ryeos_state::objects::SessionProcessEnvironmentValue;

use lillux::library_search::{FilesystemView, LibraryVerdict, LoaderConfig, MissingKind, judge};

/// The stable code of a launch refused because the program cannot be loaded.
pub(crate) const WORKER_PROGRAM_UNRUNNABLE_CODE: &str = "worker_program_unrunnable";

/// What the loader could not find for a worker's program.
#[derive(Debug)]
pub(super) struct ProgramUnrunnable {
    pub(super) kind: MissingKind,
    pub(super) name: String,
    pub(super) needed_by: String,
    pub(super) program: PathBuf,
    pub(super) searched: Vec<PathBuf>,
}

impl std::fmt::Display for ProgramUnrunnable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = match self.kind {
            MissingKind::Interpreter => "its program interpreter",
            MissingKind::Library => "the library",
        };
        write!(
            formatter,
            "program {} cannot be loaded: {what} `{}` (needed by {}) is not present where it would run (searched {} places)",
            self.program.display(),
            self.name,
            self.needed_by,
            self.searched.len()
        )
    }
}

impl std::error::Error for ProgramUnrunnable {}

pub(super) fn refuse_unrunnable_program(
    program: Option<ryeos_app::thread_lifecycle::PlanProgram<'_>>,
    ceiling: Ceiling,
    session_environment: &BTreeMap<String, SessionProcessEnvironmentValue>,
) -> anyhow::Result<()> {
    let Some(program) = program else {
        return Ok(());
    };
    // The view is judged only where the enclosure's mounts are known here:
    // the spawn path binds the system runtime directories under node policy
    // and none under a captured ceiling (`system_runtime_mount_roots`, the one
    // function both read), but a captured plan's other readable mounts are
    // resolved at spawn and may hold the interpreter and libraries. So a
    // captured ceiling is left to the launch, and under node policy the host's
    // filesystem is the view.
    if system_runtime_mount_roots(ceiling).is_empty() {
        return Ok(());
    }
    // A session that sets the loader's own search path is read by the loader
    // from places this judgement does not see.
    if session_environment.contains_key("LD_LIBRARY_PATH") {
        return Ok(());
    }
    // Under node policy the path is what executes, so the path is what is
    // read; only the ranges the ELF reader asks for are read from it.
    let Ok(file) = std::fs::File::open(program.source_path) else {
        return Ok(());
    };
    let mut config = LoaderConfig::glibc_defaults();
    if let Some(value) = program.env.get("LD_LIBRARY_PATH") {
        config.ld_library_path = value
            .split(':')
            .filter(|part| !part.is_empty())
            .map(PathBuf::from)
            .collect();
    }
    let origin = program
        .source_path
        .parent()
        .unwrap_or(std::path::Path::new("/"));
    let view = FilesystemView {
        root: PathBuf::from("/"),
    };
    match judge(&file, origin, &config, &view) {
        LibraryVerdict::Missing {
            kind,
            name,
            needed_by,
            searched,
        } => Err(anyhow::Error::new(ProgramUnrunnable {
            kind,
            name,
            needed_by,
            program: program.source_path.to_path_buf(),
            searched,
        })),
        LibraryVerdict::Runnable | LibraryVerdict::Uncertain(_) => Ok(()),
    }
}
