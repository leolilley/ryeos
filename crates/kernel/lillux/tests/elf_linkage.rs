//! The ELF linkage reader: synthetic files, malformed files and a real
//! dynamically linked program.

use lillux::elf_linkage::{ElfLinkage, MAX_NEEDED, read_linkage};

struct Builder {
    interpreter: Option<&'static str>,
    needed: Vec<String>,
    rpath: Option<&'static str>,
    runpath: Option<&'static str>,
}

fn p64(out: &mut Vec<u8>, kind: u32, offset: u64, vaddr: u64, filesz: u64) {
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&5u32.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&vaddr.to_le_bytes());
    out.extend_from_slice(&vaddr.to_le_bytes());
    out.extend_from_slice(&filesz.to_le_bytes());
    out.extend_from_slice(&filesz.to_le_bytes());
    out.extend_from_slice(&8u64.to_le_bytes());
}

impl Builder {
    fn new() -> Self {
        Self {
            interpreter: None,
            needed: Vec::new(),
            rpath: None,
            runpath: None,
        }
    }

    /// One PT_LOAD covering the whole file at vaddr `0x400000 + offset`.
    fn build(&self) -> Vec<u8> {
        let mut strings = vec![0u8];
        let mut add = |text: &str| {
            let at = strings.len() as u64;
            strings.extend_from_slice(text.as_bytes());
            strings.push(0);
            at
        };
        let needed: Vec<u64> = self.needed.iter().map(|name| add(name)).collect();
        let rpath = self.rpath.map(&mut add);
        let runpath = self.runpath.map(&mut add);
        let interpreter = self.interpreter.map(|path| {
            let mut bytes = path.as_bytes().to_vec();
            bytes.push(0);
            bytes
        });
        let headers = 3 + usize::from(interpreter.is_some());
        let mut out = vec![0u8; 64];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[32..40].copy_from_slice(&64u64.to_le_bytes());
        out[54..56].copy_from_slice(&56u16.to_le_bytes());
        out[56..58].copy_from_slice(&(headers as u16).to_le_bytes());
        let body = 64 + headers * 56;
        let interp_at = body;
        let interp_len = interpreter.as_ref().map_or(0, Vec::len);
        let strtab_at = interp_at + interp_len;
        let dynamic_at = strtab_at + strings.len();
        let mut entries: Vec<(i64, u64)> = needed.iter().map(|at| (1, *at)).collect();
        entries.push((5, 0x400000 + strtab_at as u64));
        entries.push((10, strings.len() as u64));
        if let Some(at) = rpath {
            entries.push((15, at));
        }
        if let Some(at) = runpath {
            entries.push((29, at));
        }
        entries.push((0, 0));
        let dynamic_len = entries.len() * 16;
        let total = (dynamic_at + dynamic_len) as u64;
        p64(&mut out, 1, 0, 0x400000, total);
        if interpreter.is_some() {
            p64(
                &mut out,
                3,
                interp_at as u64,
                0x400000 + interp_at as u64,
                interp_len as u64,
            );
        }
        p64(
            &mut out,
            2,
            dynamic_at as u64,
            0x400000 + dynamic_at as u64,
            dynamic_len as u64,
        );
        p64(&mut out, 0x6474e551, 0, 0, 0);
        out.extend(interpreter.unwrap_or_default());
        out.extend(&strings);
        for (tag, value) in entries {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&value.to_le_bytes());
        }
        out
    }
}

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
