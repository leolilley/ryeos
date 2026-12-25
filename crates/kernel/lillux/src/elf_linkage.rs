//! What a dynamically linked ELF program asks its loader for.
//!
//! The reader takes the bytes of one 64-bit little-endian ELF file and returns
//! its requested interpreter, needed libraries and library search paths. It
//! never executes anything and reads only the bytes it is given, bounded in
//! every count and length. A file it cannot read with certainty (another ELF
//! class or byte order, a truncated table) is reported as such, so a caller
//! that refuses on a missing library never refuses on a guess.

/// The most program headers read from one file.
pub const MAX_PROGRAM_HEADERS: usize = 512;
/// The most dynamic entries read from one file.
pub const MAX_DYNAMIC_ENTRIES: usize = 4096;
/// The most needed libraries kept from one file.
pub const MAX_NEEDED: usize = 256;
/// The longest interpreter path or library name read.
pub const MAX_NAME_BYTES: usize = 4096;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const DT_RPATH: i64 = 15;
const DT_RUNPATH: i64 = 29;

/// What one program asks of the loader.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DynamicLinkage {
    /// The program interpreter's absolute path (`PT_INTERP`).
    pub interpreter: Option<String>,
    /// The library names it needs (`DT_NEEDED`), in file order.
    pub needed: Vec<String>,
    /// `DT_RPATH` entries, split on `:`.
    pub rpath: Vec<String>,
    /// `DT_RUNPATH` entries, split on `:`.
    pub runpath: Vec<String>,
}

/// The reading of one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfLinkage {
    /// The bytes do not start with the ELF magic.
    NotElf,
    /// An ELF file this reader does not judge, with the reason.
    Unsupported(&'static str),
    /// An ELF file whose tables are inconsistent or out of bounds.
    Malformed(&'static str),
    /// No interpreter and no needed library: nothing is asked of a loader.
    Static,
    /// The program asks the loader for an interpreter or libraries.
    Dynamic(DynamicLinkage),
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// The NUL-terminated string at `at`, at most `limit` bytes before its end.
fn c_string(bytes: &[u8], at: usize, limit: usize) -> Option<&str> {
    let tail = bytes.get(at..)?;
    let window = &tail[..tail.len().min(limit.min(MAX_NAME_BYTES + 1))];
    let end = window.iter().position(|byte| *byte == 0)?;
    std::str::from_utf8(&window[..end]).ok()
}

fn split_paths(value: &str) -> Vec<String> {
    value
        .split(':')
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

#[derive(Clone, Copy)]
struct Segment {
    vaddr: u64,
    offset: u64,
    filesz: u64,
}

/// Read what `bytes` asks of a loader.
pub fn read_linkage(bytes: &[u8]) -> ElfLinkage {
    if bytes.get(..4) != Some(b"\x7fELF".as_slice()) {
        return ElfLinkage::NotElf;
    }
    if bytes.get(4) != Some(&2) {
        return ElfLinkage::Unsupported("not a 64-bit ELF file");
    }
    if bytes.get(5) != Some(&1) {
        return ElfLinkage::Unsupported("not a little-endian ELF file");
    }
    let (Some(phoff), Some(phentsize), Some(phnum)) =
        (u64_at(bytes, 32), u16_at(bytes, 54), u16_at(bytes, 56))
    else {
        return ElfLinkage::Malformed("the ELF header is truncated");
    };
    if phentsize != 56 {
        return ElfLinkage::Malformed("the program header size is not 56");
    }
    if usize::from(phnum) > MAX_PROGRAM_HEADERS {
        return ElfLinkage::Unsupported("too many program headers");
    }
    let mut interpreter = None;
    let mut loads = Vec::new();
    let mut dynamic = None;
    for index in 0..usize::from(phnum) {
        let Some(at) = usize::try_from(phoff)
            .ok()
            .and_then(|base| base.checked_add(index * 56))
            .filter(|at| *at <= bytes.len())
        else {
            return ElfLinkage::Malformed("a program header is out of bounds");
        };
        let (Some(kind), Some(offset), Some(vaddr), Some(filesz)) = (
            u32_at(bytes, at),
            u64_at(bytes, at + 8),
            u64_at(bytes, at + 16),
            u64_at(bytes, at + 32),
        ) else {
            return ElfLinkage::Malformed("a program header is out of bounds");
        };
        match kind {
            PT_INTERP => {
                let Some(start) = usize::try_from(offset).ok() else {
                    return ElfLinkage::Malformed("the interpreter is out of bounds");
                };
                let limit = usize::try_from(filesz).unwrap_or(usize::MAX);
                match c_string(bytes, start, limit) {
                    Some(path) if !path.is_empty() => interpreter = Some(path.to_owned()),
                    _ => return ElfLinkage::Malformed("the interpreter path is unreadable"),
                }
            }
            PT_LOAD => loads.push(Segment {
                vaddr,
                offset,
                filesz,
            }),
            PT_DYNAMIC => {
                dynamic = Some(Segment {
                    vaddr,
                    offset,
                    filesz,
                })
            }
            _ => {}
        }
    }
    let mut linkage = DynamicLinkage {
        interpreter,
        ..DynamicLinkage::default()
    };
    if let Some(segment) = dynamic
        && let Err(reason) = read_dynamic(bytes, segment, &loads, &mut linkage)
    {
        return ElfLinkage::Malformed(reason);
    }
    if linkage.interpreter.is_none() && linkage.needed.is_empty() {
        ElfLinkage::Static
    } else {
        ElfLinkage::Dynamic(linkage)
    }
}

fn read_dynamic(
    bytes: &[u8],
    dynamic: Segment,
    loads: &[Segment],
    linkage: &mut DynamicLinkage,
) -> Result<(), &'static str> {
    let start =
        usize::try_from(dynamic.offset).map_err(|_| "the dynamic table is out of bounds")?;
    let size = usize::try_from(dynamic.filesz).map_err(|_| "the dynamic table is out of bounds")?;
    let end = start
        .checked_add(size)
        .filter(|end| *end <= bytes.len())
        .ok_or("the dynamic table is out of bounds")?;
    let (mut strtab, mut strsz) = (None, None);
    let (mut needed, mut rpath, mut runpath) = (Vec::new(), None, None);
    let mut at = start;
    let mut count = 0usize;
    while at + 16 <= end {
        count += 1;
        if count > MAX_DYNAMIC_ENTRIES {
            return Err("the dynamic table has too many entries");
        }
        let tag = u64_at(bytes, at).ok_or("a dynamic entry is truncated")? as i64;
        let value = u64_at(bytes, at + 8).ok_or("a dynamic entry is truncated")?;
        match tag {
            DT_NULL => break,
            DT_NEEDED => {
                if needed.len() >= MAX_NEEDED {
                    return Err("too many needed libraries");
                }
                needed.push(value);
            }
            DT_STRTAB => strtab = Some(value),
            DT_STRSZ => strsz = Some(value),
            DT_RPATH => rpath = Some(value),
            DT_RUNPATH => runpath = Some(value),
            _ => {}
        }
        at += 16;
    }
    if needed.is_empty() && rpath.is_none() && runpath.is_none() {
        return Ok(());
    }
    let strtab = strtab.ok_or("the dynamic table has no string table")?;
    let strsz = strsz.ok_or("the dynamic table has no string table size")?;
    let table = loads
        .iter()
        .find(|segment| strtab >= segment.vaddr && strtab - segment.vaddr < segment.filesz)
        .map(|segment| segment.offset + (strtab - segment.vaddr))
        .ok_or("the string table is in no loaded segment")?;
    let name = |value: u64| -> Result<&str, &'static str> {
        if value >= strsz {
            return Err("a string table offset is out of bounds");
        }
        let at = usize::try_from(table + value).map_err(|_| "a string is out of bounds")?;
        let limit = usize::try_from(strsz - value).unwrap_or(usize::MAX);
        c_string(bytes, at, limit).ok_or("a string table entry is unreadable")
    };
    for value in needed {
        linkage.needed.push(name(value)?.to_owned());
    }
    if let Some(value) = rpath {
        linkage.rpath = split_paths(name(value)?);
    }
    if let Some(value) = runpath {
        linkage.runpath = split_paths(name(value)?);
    }
    Ok(())
}
