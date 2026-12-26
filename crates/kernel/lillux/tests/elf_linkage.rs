//! The ELF linkage reader: synthetic files, malformed files and a real
//! dynamically linked program.

use lillux::elf_linkage::{ElfLinkage, MAX_NEEDED, read_linkage};

#[path = "support/elf_builder.rs"]
mod elf_builder;
use elf_builder::Builder;

#[test]
fn a_dynamic_program_reads_its_interpreter_libraries_and_paths() {
    let mut builder = Builder::new();
    builder.interpreter = Some("/lib64/ld-linux-x86-64.so.2");
    builder.needed = vec!["libc.so.6".into(), "libm.so.6".into()];
    builder.runpath = Some("$ORIGIN/../lib:/opt/lib");
    builder.rpath = Some("/old");
    let ElfLinkage::Dynamic(linkage) = read_linkage(&builder.build()) else {
        panic!("a dynamic program");
    };
    assert_eq!(
        linkage.interpreter.as_deref(),
        Some("/lib64/ld-linux-x86-64.so.2")
    );
    assert_eq!(linkage.needed, ["libc.so.6", "libm.so.6"]);
    assert_eq!(linkage.runpath, ["$ORIGIN/../lib", "/opt/lib"]);
    assert_eq!(linkage.rpath, ["/old"]);
}

#[test]
fn a_program_that_asks_nothing_of_a_loader_is_static() {
    assert_eq!(read_linkage(&Builder::new().build()), ElfLinkage::Static);
}

#[test]
fn files_that_are_not_judged_are_said_so() {
    assert_eq!(read_linkage(b"#!/bin/sh\n"), ElfLinkage::NotElf);
    assert_eq!(read_linkage(b""), ElfLinkage::NotElf);
    let mut thirty_two = Builder::new().build();
    thirty_two[4] = 1;
    assert!(matches!(
        read_linkage(&thirty_two),
        ElfLinkage::Unsupported(_)
    ));
    let mut big_endian = Builder::new().build();
    big_endian[5] = 2;
    assert!(matches!(
        read_linkage(&big_endian),
        ElfLinkage::Unsupported(_)
    ));
}

#[test]
fn malformed_files_are_reported_and_never_read_out_of_bounds() {
    let mut builder = Builder::new();
    builder.interpreter = Some("/lib64/ld.so");
    builder.needed = vec!["libc.so.6".into()];
    let good = builder.build();
    // Every truncation either reads or reports; none panics.
    for cut in 0..good.len() {
        let _ = read_linkage(&good[..cut]);
    }
    assert!(matches!(
        read_linkage(&good[..good.len() - 8]),
        ElfLinkage::Malformed(_)
    ));
    // A header size other than 56.
    let mut bad_size = good.clone();
    bad_size[54] = 32;
    assert!(matches!(read_linkage(&bad_size), ElfLinkage::Malformed(_)));
    // A program header table that points past the file.
    let mut bad_offset = good.clone();
    bad_offset[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        read_linkage(&bad_offset),
        ElfLinkage::Malformed(_)
    ));
    // An interpreter with no terminator in its bytes.
    let mut unterminated = good.clone();
    let at = unterminated
        .windows(12)
        .position(|w| w == b"/lib64/ld.so")
        .unwrap();
    for byte in &mut unterminated[at..at + 13] {
        *byte = b'x';
    }
    assert!(matches!(
        read_linkage(&unterminated),
        ElfLinkage::Malformed(_)
    ));
    // A needed name past the string table's size.
    let mut bad_name = good.clone();
    let dynamic = bad_name.len() - 4 * 16;
    bad_name[dynamic + 8..dynamic + 16].copy_from_slice(&(1u64 << 40).to_le_bytes());
    assert!(matches!(read_linkage(&bad_name), ElfLinkage::Malformed(_)));
    // More needed libraries than the bound.
    let mut many = Builder::new();
    many.needed = (0..=MAX_NEEDED).map(|n| format!("lib{n}.so")).collect();
    assert!(matches!(
        read_linkage(&many.build()),
        ElfLinkage::Malformed(_)
    ));
}

#[test]
fn a_real_dynamic_executable_reads_its_interpreter_and_needs_libc() {
    let exe = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    match read_linkage(&exe) {
        ElfLinkage::Dynamic(linkage) => {
            assert!(linkage.interpreter.is_some(), "{linkage:?}");
            assert!(
                linkage
                    .needed
                    .iter()
                    .any(|name| name.starts_with("libc.so")),
                "{linkage:?}"
            );
        }
        // A statically linked test runner asks a loader for nothing.
        ElfLinkage::Static => {}
        other => panic!("the test executable reads as {other:?}"),
    }
}

#[test]
fn a_file_is_read_by_ranges_never_whole() {
    use std::io::Write as _;
    let mut builder = Builder::new();
    builder.interpreter = Some("/lib64/ld.so");
    builder.needed = vec!["libc.so.6".into()];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big");
    let mut file = std::fs::File::create(&path).unwrap();
    file.write_all(&builder.build()).unwrap();
    // A sparse tail far larger than any cap: a whole-file read would need
    // gigabytes, a ranged read never touches it.
    file.set_len(64 * 1024 * 1024 * 1024).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    let ElfLinkage::Dynamic(linkage) = lillux::elf_linkage::read_linkage_from(&file) else {
        panic!("a dynamic program");
    };
    assert_eq!(linkage.needed, ["libc.so.6"]);
}
