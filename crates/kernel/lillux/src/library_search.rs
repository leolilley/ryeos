//! Whether a dynamically linked program's loader can find what it asks for.
//!
//! The judgement reads files through a [`LoaderHost`], which is the view the
//! program will run in (the host, or an enclosure's mounts), and follows the
//! order the glibc loader itself uses for each needed library: the object's
//! `DT_RPATH` when it has no `DT_RUNPATH`, the session's `LD_LIBRARY_PATH`, the
//! object's `DT_RUNPATH`, the loader cache, then the loader's default
//! directories. The loader reads the cache and never `ld.so.conf`, which only
//! says what `ldconfig` put in the cache, so the cache is what is searched.
//! Nothing is executed.
//!
//! A library is reported missing only when every place was read and none holds
//! it. Anything the judgement cannot read with certainty (a path with a token
//! other than `$ORIGIN`, a cache it cannot parse, a file the host cannot show,
//! an inherited `DT_RPATH`, a program that is not a readable 64-bit ELF file)
//! makes the verdict [`LibraryVerdict::Uncertain`], never a refusal.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use crate::elf_linkage::{ElfLinkage, ElfSource, read_linkage_from};

/// The most objects (the program and the libraries it pulls in) judged.
pub const MAX_OBJECTS: usize = 128;
/// The largest loader cache read, in bytes.
pub const MAX_CACHE_BYTES: u64 = 64 * 1024 * 1024;
/// The most cache entries read.
pub const MAX_CACHE_ENTRIES: usize = 1 << 17;

/// What a view of the filesystem shows at one path.
pub enum HostFile {
    Present(Box<dyn ElfSource>),
    Absent,
    /// The file could not be read for a reason that says nothing about
    /// whether the loader would find it.
    Unknown,
}

/// The filesystem the program will run in.
pub trait LoaderHost {
    fn file(&self, path: &Path) -> HostFile;
}

/// The host filesystem below `root`; `/` for the host itself.
pub struct FilesystemView {
    pub root: PathBuf,
}

fn open_regular(full: &Path) -> HostFile {
    match std::fs::File::open(full) {
        Ok(file) => match file.metadata() {
            Ok(meta) if meta.is_file() => HostFile::Present(Box::new(file)),
            Ok(_) => HostFile::Absent,
            Err(_) => HostFile::Unknown,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => HostFile::Absent,
        Err(_) => HostFile::Unknown,
    }
}

impl LoaderHost for FilesystemView {
    fn file(&self, path: &Path) -> HostFile {
        open_regular(&self.root.join(path.strip_prefix("/").unwrap_or(path)))
    }
}

/// The host filesystem seen through a list of mounted roots: a path under one
/// of them is the host's file, any other path is not there. This is the view of
/// an enclosure that binds exactly those roots.
pub struct MountedRoots {
    pub roots: Vec<PathBuf>,
}

impl LoaderHost for MountedRoots {
    fn file(&self, path: &Path) -> HostFile {
        if self.roots.iter().any(|root| path.starts_with(root)) {
            open_regular(path)
        } else {
            HostFile::Absent
        }
    }
}

/// A view that shows nothing: the filesystem of an enclosure that mounts no
/// system directory.
pub struct EmptyView;

impl LoaderHost for EmptyView {
    fn file(&self, _path: &Path) -> HostFile {
        HostFile::Absent
    }
}

/// What the loader searches besides the program's own tables.
pub struct LoaderConfig {
    /// The session's `LD_LIBRARY_PATH`, split on `:`.
    pub ld_library_path: Vec<PathBuf>,
    /// The loader cache file.
    pub cache_path: PathBuf,
    /// The loader's directories after the cache.
    pub default_dirs: Vec<PathBuf>,
}

impl LoaderConfig {
    /// The glibc loader's own cache and default directories, with no
    /// `LD_LIBRARY_PATH`.
    pub fn glibc_defaults() -> Self {
        Self {
            ld_library_path: Vec::new(),
            cache_path: PathBuf::from("/etc/ld.so.cache"),
            default_dirs: ["/lib64", "/usr/lib64", "/lib", "/usr/lib"]
                .into_iter()
                .map(PathBuf::from)
                .collect(),
        }
    }
}

/// One thing the loader could not find.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MissingKind {
    Interpreter,
    Library,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LibraryVerdict {
    /// Everything the program asks for was found.
    Runnable,
    /// The loader would not find `name`; `searched` lists the paths read.
    Missing {
        kind: MissingKind,
        name: String,
        needed_by: String,
        searched: Vec<PathBuf>,
    },
    /// The judgement could not be made with certainty; nothing is refused.
    Uncertain(String),
}

fn read_all(source: &dyn ElfSource, limit: u64) -> Option<Vec<u8>> {
    if source.len() > limit {
        return None;
    }
    let mut bytes = vec![0u8; usize::try_from(source.len()).ok()?];
    source.read_at(0, &mut bytes).then_some(bytes)
}

/// The libraries the loader cache names, by file name, in cache order.
/// `None` for a cache this reader does not understand.
pub fn parse_loader_cache(bytes: &[u8]) -> Option<BTreeMap<String, Vec<PathBuf>>> {
    const MAGIC: &[u8] = b"glibc-ld.so.cache1.1";
    let start = bytes
        .windows(MAGIC.len())
        .position(|window| window == MAGIC)?;
    let table = &bytes[start..];
    let count = usize::try_from(u32::from_le_bytes(table.get(20..24)?.try_into().ok()?)).ok()?;
    if count > MAX_CACHE_ENTRIES {
        return None;
    }
    let entries = table.get(48..)?;
    let string_at = |offset: u32| -> Option<&str> {
        let tail = table.get(usize::try_from(offset).ok()?..)?;
        let end = tail.iter().take(4097).position(|byte| *byte == 0)?;
        std::str::from_utf8(&tail[..end]).ok()
    };
    let mut libraries: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for index in 0..count {
        let entry = entries.get(index.checked_mul(24)?..)?.get(..24)?;
        let key = string_at(u32::from_le_bytes(entry[4..8].try_into().ok()?))?;
        let value = string_at(u32::from_le_bytes(entry[8..12].try_into().ok()?))?;
        libraries
            .entry(key.to_owned())
            .or_default()
            .push(PathBuf::from(value));
    }
    Some(libraries)
}

enum Expanded {
    Dirs(Vec<PathBuf>),
    /// A token this judgement does not expand.
    Opaque,
}

fn expand(paths: &[String], origin: &Path) -> Expanded {
    let mut dirs = Vec::new();
    for path in paths {
        let mut text = path.clone();
        for token in ["$ORIGIN", "${ORIGIN}"] {
            text = text.replace(token, &origin.to_string_lossy());
        }
        if text.contains('$') || !text.starts_with('/') {
            return Expanded::Opaque;
        }
        dirs.push(normalize(Path::new(&text)));
    }
    Expanded::Dirs(dirs)
}

/// Remove `.` and resolve `..` by name, as the loader does for `$ORIGIN/..`.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

struct Object {
    name: String,
    origin: PathBuf,
    linkage: crate::elf_linkage::DynamicLinkage,
}

/// Judge the program `bytes`, which runs from `program_dir`.
pub fn judge(
    program: &dyn ElfSource,
    program_dir: &Path,
    config: &LoaderConfig,
    host: &dyn LoaderHost,
) -> LibraryVerdict {
    let linkage = match read_linkage_from(program) {
        ElfLinkage::Static => return LibraryVerdict::Runnable,
        ElfLinkage::Dynamic(linkage) => linkage,
        ElfLinkage::NotElf => return LibraryVerdict::Uncertain("not an ELF file".into()),
        ElfLinkage::Unsupported(reason) | ElfLinkage::Malformed(reason) => {
            return LibraryVerdict::Uncertain(reason.into());
        }
    };
    let mut uncertain: Option<String> = None;
    if let Some(interpreter) = &linkage.interpreter {
        // Only the glibc loader's search rules are known here; another loader
        // (musl reads its own path files) is not judged.
        let base = Path::new(interpreter)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !(base.starts_with("ld-linux") || base.starts_with("ld64.so") || base == "ld.so") {
            return LibraryVerdict::Uncertain(format!("{interpreter} is not a glibc loader"));
        }
    }
    let interpreter_name = linkage.interpreter.clone();
    if let Some(interpreter) = &interpreter_name {
        match host.file(Path::new(interpreter)) {
            HostFile::Present(_) => {}
            HostFile::Absent => {
                return LibraryVerdict::Missing {
                    kind: MissingKind::Interpreter,
                    name: interpreter.clone(),
                    needed_by: "the program".into(),
                    searched: vec![PathBuf::from(interpreter)],
                };
            }
            HostFile::Unknown => {
                uncertain = Some(format!("the interpreter {interpreter} could not be read"));
            }
        }
    }
    let interpreter_base = interpreter_name
        .as_deref()
        .and_then(|path| Path::new(path).file_name())
        .map(|name| name.to_string_lossy().into_owned());
    let cache = match host.file(&config.cache_path) {
        HostFile::Present(file) => read_all(file.as_ref(), MAX_CACHE_BYTES)
            .and_then(|bytes| parse_loader_cache(&bytes))
            .map(Some),
        HostFile::Absent => Some(None),
        HostFile::Unknown => None,
    };
    let mut queue = VecDeque::from([Object {
        name: "the program".into(),
        origin: program_dir.to_path_buf(),
        linkage,
    }]);
    let mut found: BTreeSet<String> = BTreeSet::new();
    let mut objects = 1usize;
    // A `DT_RPATH` anywhere in the closure is also searched for its
    // dependants, which this judgement does not follow.
    let mut any_rpath = !queue[0].linkage.rpath.is_empty();
    while let Some(object) = queue.pop_front() {
        let rpath = if object.linkage.runpath.is_empty() {
            expand(&object.linkage.rpath, &object.origin)
        } else {
            Expanded::Dirs(Vec::new())
        };
        let runpath = expand(&object.linkage.runpath, &object.origin);
        for name in &object.linkage.needed {
            if found.contains(name) || interpreter_base.as_deref() == Some(name.as_str()) {
                continue;
            }
            let mut certain = true;
            let mut candidates: Vec<PathBuf> = Vec::new();
            if name.contains('/') {
                if name.starts_with('/') {
                    candidates.push(PathBuf::from(name));
                } else {
                    certain = false;
                }
            } else {
                match &rpath {
                    Expanded::Dirs(dirs) => candidates.extend(dirs.iter().map(|d| d.join(name))),
                    Expanded::Opaque => certain = false,
                }
                candidates.extend(config.ld_library_path.iter().map(|d| d.join(name)));
                match &runpath {
                    Expanded::Dirs(dirs) => candidates.extend(dirs.iter().map(|d| d.join(name))),
                    Expanded::Opaque => certain = false,
                }
                match &cache {
                    Some(Some(libraries)) => {
                        if let Some(paths) = libraries.get(name) {
                            candidates.extend(paths.iter().cloned());
                        }
                    }
                    Some(None) => {}
                    None => certain = false,
                }
                candidates.extend(config.default_dirs.iter().map(|d| d.join(name)));
            }
            let mut located = None;
            for candidate in &candidates {
                match host.file(candidate) {
                    HostFile::Present(library) => {
                        located = Some((candidate.clone(), library));
                        break;
                    }
                    HostFile::Absent => {}
                    HostFile::Unknown => certain = false,
                }
            }
            match located {
                Some((path, library)) => {
                    found.insert(name.clone());
                    if let ElfLinkage::Dynamic(linkage) = read_linkage_from(library.as_ref()) {
                        if objects >= MAX_OBJECTS {
                            return LibraryVerdict::Uncertain(
                                "more objects than the judgement reads".into(),
                            );
                        }
                        objects += 1;
                        any_rpath |= !linkage.rpath.is_empty();
                        queue.push_back(Object {
                            name: name.clone(),
                            origin: path.parent().unwrap_or(Path::new("/")).to_path_buf(),
                            linkage,
                        });
                    }
                }
                None if certain && uncertain.is_none() && !any_rpath => {
                    return LibraryVerdict::Missing {
                        kind: MissingKind::Library,
                        name: name.clone(),
                        needed_by: object.name.clone(),
                        searched: candidates,
                    };
                }
                None => {
                    uncertain.get_or_insert_with(|| {
                        format!("{name} was not found, but not every place could be read")
                    });
                }
            }
        }
    }
    match uncertain {
        Some(reason) => LibraryVerdict::Uncertain(reason),
        None => LibraryVerdict::Runnable,
    }
}
