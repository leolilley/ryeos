//! The loader search judged against synthetic programs, libraries and a
//! synthetic host.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use lillux::library_search::{
    HostFile, LibraryVerdict, LoaderConfig, LoaderHost, MissingKind, parse_loader_cache,
};

#[path = "support/elf_builder.rs"]
mod elf_builder;
use elf_builder::Builder;

struct Owned(Vec<u8>);

impl lillux::elf_linkage::ElfSource for Owned {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bool {
        lillux::elf_linkage::SliceSource(&self.0).read_at(offset, buf)
    }
}

fn judge(bytes: &[u8], dir: &Path, config: &LoaderConfig, host: &dyn LoaderHost) -> LibraryVerdict {
    lillux::library_search::judge(&lillux::elf_linkage::SliceSource(bytes), dir, config, host)
}

#[derive(Default)]
struct Host {
    files: BTreeMap<PathBuf, Vec<u8>>,
    unreadable: Vec<PathBuf>,
}

impl LoaderHost for Host {
    fn file(&self, path: &Path) -> HostFile {
        if self.unreadable.iter().any(|p| p == path) {
            return HostFile::Unknown;
        }
        match self.files.get(path) {
            Some(bytes) => HostFile::Present(Box::new(Owned(bytes.clone()))),
            None => HostFile::Absent,
        }
    }
}

fn config() -> LoaderConfig {
    LoaderConfig {
        ld_library_path: Vec::new(),
        cache_path: PathBuf::from("/etc/ld.so.cache"),
        default_dirs: vec![PathBuf::from("/lib"), PathBuf::from("/usr/lib")],
    }
}

fn program(needed: &[&str]) -> Builder {
    let mut builder = Builder::new();
    builder.interpreter = Some("/lib/ld.so");
    builder.needed = needed.iter().map(|name| (*name).to_owned()).collect();
    builder
}

fn library(needed: &[&str]) -> Vec<u8> {
    let mut builder = Builder::new();
    builder.needed = needed.iter().map(|name| (*name).to_owned()).collect();
    builder.build()
}

fn host_with(files: &[(&str, Vec<u8>)]) -> Host {
    let mut host = Host::default();
    host.files
        .insert(PathBuf::from("/lib/ld.so"), b"loader".to_vec());
    for (path, bytes) in files {
        host.files.insert(PathBuf::from(path), bytes.clone());
    }
    host
}

fn cache(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut strings = Vec::new();
    let mut offsets = Vec::new();
    for (key, value) in entries {
        let key_at = strings.len();
        strings.extend_from_slice(key.as_bytes());
        strings.push(0);
        let value_at = strings.len();
        strings.extend_from_slice(value.as_bytes());
        strings.push(0);
        offsets.push((key_at, value_at));
    }
    let table = 48 + entries.len() * 24;
    let mut out = b"glibc-ld.so.cache1.1".to_vec();
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.resize(48, 0);
    for (key_at, value_at) in offsets {
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&((table + key_at) as u32).to_le_bytes());
        out.extend_from_slice(&((table + value_at) as u32).to_le_bytes());
        out.extend_from_slice(&[0u8; 12]);
    }
    out.extend_from_slice(&strings);
    out
}

#[test]
fn a_library_in_a_default_directory_is_found() {
    let host = host_with(&[("/usr/lib/libz.so.1", library(&[]))]);
    let bytes = program(&["libz.so.1"]).build();
    assert_eq!(
        judge(&bytes, Path::new("/app/bin"), &config(), &host),
        LibraryVerdict::Runnable
    );
}

#[test]
fn a_library_in_no_place_is_missing_and_the_places_are_named() {
    let host = host_with(&[]);
    let bytes = program(&["libgone.so.3"]).build();
    let LibraryVerdict::Missing {
        kind,
        name,
        searched,
        ..
    } = judge(&bytes, Path::new("/app/bin"), &config(), &host)
    else {
        panic!("a missing library");
    };
    assert_eq!(kind, MissingKind::Library);
    assert_eq!(name, "libgone.so.3");
    assert!(searched.contains(&PathBuf::from("/usr/lib/libgone.so.3")));
}

#[test]
fn a_missing_interpreter_is_refused_naming_it() {
    let mut host = host_with(&[]);
    host.files.remove(Path::new("/lib/ld.so"));
    let bytes = program(&[]).build();
    let LibraryVerdict::Missing { kind, name, .. } =
        judge(&bytes, Path::new("/app/bin"), &config(), &host)
    else {
        panic!("a missing interpreter");
    };
    assert_eq!(kind, MissingKind::Interpreter);
    assert_eq!(name, "/lib/ld.so");
}

#[test]
fn runpath_with_origin_ld_library_path_and_the_cache_each_find_a_library() {
    let mut with_runpath = program(&["libx.so"]);
    with_runpath.runpath = Some("$ORIGIN/../lib");
    let host = host_with(&[("/app/lib/libx.so", library(&[]))]);
    assert_eq!(
        judge(
            &with_runpath.build(),
            Path::new("/app/bin"),
            &config(),
            &host
        ),
        LibraryVerdict::Runnable
    );
    let mut env = config();
    env.ld_library_path = vec![PathBuf::from("/opt/x")];
    let host = host_with(&[("/opt/x/libx.so", library(&[]))]);
    assert_eq!(
        judge(
            &program(&["libx.so"]).build(),
            Path::new("/app/bin"),
            &env,
            &host
        ),
        LibraryVerdict::Runnable
    );
    let host = host_with(&[
        (
            "/etc/ld.so.cache",
            cache(&[("libx.so", "/srv/libs/libx.so")]),
        ),
        ("/srv/libs/libx.so", library(&[])),
    ]);
    assert_eq!(
        judge(
            &program(&["libx.so"]).build(),
            Path::new("/app/bin"),
            &config(),
            &host
        ),
        LibraryVerdict::Runnable
    );
}

#[test]
fn needed_libraries_are_followed_transitively() {
    let host = host_with(&[("/lib/liba.so", library(&["libb.so"]))]);
    let bytes = program(&["liba.so"]).build();
    let LibraryVerdict::Missing {
        name, needed_by, ..
    } = judge(&bytes, Path::new("/app/bin"), &config(), &host)
    else {
        panic!("libb.so is missing behind liba.so");
    };
    assert_eq!((name.as_str(), needed_by.as_str()), ("libb.so", "liba.so"));
}

#[test]
fn what_cannot_be_read_is_never_refused() {
    // A path token this judgement does not expand.
    let mut tokens = program(&["libx.so"]);
    tokens.runpath = Some("/opt/$LIB");
    assert!(matches!(
        judge(
            &tokens.build(),
            Path::new("/app"),
            &config(),
            &host_with(&[])
        ),
        LibraryVerdict::Uncertain(_)
    ));
    // A directory the host cannot show.
    let mut host = host_with(&[]);
    host.unreadable.push(PathBuf::from("/usr/lib/libx.so"));
    assert!(matches!(
        judge(
            &program(&["libx.so"]).build(),
            Path::new("/app"),
            &config(),
            &host
        ),
        LibraryVerdict::Uncertain(_)
    ));
    // A cache this reader does not understand.
    let host = host_with(&[("/etc/ld.so.cache", b"garbage".to_vec())]);
    assert!(matches!(
        judge(
            &program(&["libx.so"]).build(),
            Path::new("/app"),
            &config(),
            &host
        ),
        LibraryVerdict::Uncertain(_)
    ));
    // A DT_RPATH, which dependants inherit.
    let mut rpath = program(&["libx.so"]);
    rpath.rpath = Some("/opt/none");
    assert!(matches!(
        judge(
            &rpath.build(),
            Path::new("/app"),
            &config(),
            &host_with(&[])
        ),
        LibraryVerdict::Uncertain(_)
    ));
    // Not an ELF file, and a 32-bit one.
    assert!(matches!(
        judge(
            b"#!/bin/sh\n",
            Path::new("/app"),
            &config(),
            &host_with(&[])
        ),
        LibraryVerdict::Uncertain(_)
    ));
    let mut thirty_two = program(&["libx.so"]).build();
    thirty_two[4] = 1;
    assert!(matches!(
        judge(&thirty_two, Path::new("/app"), &config(), &host_with(&[])),
        LibraryVerdict::Uncertain(_)
    ));
}

#[test]
fn a_program_that_asks_nothing_is_runnable_on_an_empty_host() {
    assert_eq!(
        judge(
            &Builder::new().build(),
            Path::new("/app"),
            &config(),
            &Host::default()
        ),
        LibraryVerdict::Runnable
    );
}

#[test]
fn the_cache_reader_reads_entries_and_refuses_malformed_caches() {
    let bytes = cache(&[("liba.so", "/x/liba.so"), ("liba.so", "/y/liba.so")]);
    let parsed = parse_loader_cache(&bytes).expect("a cache");
    assert_eq!(
        parsed["liba.so"],
        [PathBuf::from("/x/liba.so"), PathBuf::from("/y/liba.so")]
    );
    for cut in 0..bytes.len() {
        let _ = parse_loader_cache(&bytes[..cut]);
    }
    assert!(parse_loader_cache(&bytes[..60]).is_none());
    assert!(parse_loader_cache(b"").is_none());
}

#[test]
fn the_filesystem_view_reads_the_running_systems_loader_for_this_test() {
    let exe = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let view = lillux::library_search::FilesystemView {
        root: PathBuf::from("/"),
    };
    let config = LoaderConfig {
        ld_library_path: Vec::new(),
        cache_path: PathBuf::from("/etc/ld.so.cache"),
        default_dirs: vec![
            PathBuf::from("/lib"),
            PathBuf::from("/lib64"),
            PathBuf::from("/usr/lib"),
            PathBuf::from("/usr/lib64"),
            PathBuf::from("/lib/x86_64-linux-gnu"),
            PathBuf::from("/usr/lib/x86_64-linux-gnu"),
        ],
    };
    // The test runner itself runs here, so its libraries are all present.
    assert!(!matches!(
        judge(&exe, Path::new("/tmp"), &config, &view),
        LibraryVerdict::Missing { .. }
    ));
}

#[test]
fn another_loader_is_not_judged() {
    let mut musl = program(&["libx.so"]);
    musl.interpreter = Some("/lib/ld-musl-x86_64.so.1");
    assert!(matches!(
        judge(&musl.build(), Path::new("/app"), &config(), &host_with(&[])),
        LibraryVerdict::Uncertain(_)
    ));
}

#[test]
fn an_enclosure_that_shows_nothing_refuses_a_dynamic_program_by_its_interpreter() {
    let bytes = program(&["libx.so"]).build();
    let LibraryVerdict::Missing { kind, .. } = judge(
        &bytes,
        Path::new("/app"),
        &LoaderConfig::glibc_defaults(),
        &lillux::library_search::EmptyView,
    ) else {
        panic!("a dynamic program has no loader in an empty view");
    };
    assert_eq!(kind, MissingKind::Interpreter);
}
