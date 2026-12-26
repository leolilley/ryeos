//! A worker whose program the loader could not start is refused at admission.
//!
//! A dynamically linked program needs an interpreter and libraries that the
//! enclosure it runs in must show. The judgement reads the program's own ELF
//! tables (never executing anything) and searches the way the glibc loader
//! does, in the view the session's filesystem authority gives: the host under
//! node policy, nothing under a captured ceiling (such an enclosure mounts no
//! system directory). It refuses only when it has read every place and the
//! interpreter or a needed library is in none; anything it cannot read with
//! certainty is left to the launch, as before.

use std::collections::BTreeMap;
use std::path::PathBuf;

use ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling as Ceiling;
use ryeos_state::objects::SessionProcessEnvironmentValue;

use lillux::library_search::{
    EmptyView, FilesystemView, LibraryVerdict, LoaderConfig, LoaderHost, MAX_LIBRARY_BYTES,
    MissingKind, judge,
};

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
    // A session that sets the loader's own search path is read by the loader
    // from places this judgement does not see.
    if session_environment.contains_key("LD_LIBRARY_PATH") {
        return Ok(());
    }
    let Ok(metadata) = std::fs::metadata(program.source_path) else {
        return Ok(());
    };
    if !metadata.is_file() || metadata.len() > MAX_LIBRARY_BYTES {
        return Ok(());
    }
    let Ok(bytes) = std::fs::read(program.source_path) else {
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
    let view: Box<dyn LoaderHost> = match ceiling {
        Ceiling::NodePolicy => Box::new(FilesystemView {
            root: PathBuf::from("/"),
        }),
        Ceiling::CapturedExecution | Ceiling::CapturedInputs => {
            // Captured content may hold libraries the program's own search
            // paths reach; this judgement does not see those, so it judges
            // only a program that names none.
            match lillux::elf_linkage::read_linkage(&bytes) {
                lillux::elf_linkage::ElfLinkage::Dynamic(linkage)
                    if linkage.rpath.is_empty()
                        && linkage.runpath.is_empty()
                        && config.ld_library_path.is_empty() => {}
                _ => return Ok(()),
            }
            Box::new(EmptyView)
        }
    };
    let origin = program
        .source_path
        .parent()
        .unwrap_or(std::path::Path::new("/"));
    match judge(&bytes, origin, &config, view.as_ref()) {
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
