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

/// Where the bytes of one file come from. The reader asks only for the ranges
/// it needs, so a large program is never read whole.
pub trait ElfSource {
    /// The file's length in bytes.
    fn len(&self) -> u64;
    /// Fill `buf` from `offset`; `false` when the range is not all there.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bool;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Bytes already in memory.
pub struct SliceSource<'a>(pub &'a [u8]);

impl ElfSource for SliceSource<'_> {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bool {
        let Ok(start) = usize::try_from(offset) else {
            return false;
        };
        match start
            .checked_add(buf.len())
            .and_then(|end| self.0.get(start..end))
        {
            Some(range) => {
                buf.copy_from_slice(range);
                true
            }
            None => false,
        }
    }
}

impl ElfSource for std::fs::File {
    fn len(&self) -> u64 {
        self.metadata().map(|meta| meta.len()).unwrap_or(0)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bool {
        use std::os::unix::fs::FileExt as _;
        self.read_exact_at(buf, offset).is_ok()
    }
}

fn bytes_at(src: &dyn ElfSource, at: u64, len: usize) -> Option<Vec<u8>> {
    if at.checked_add(len as u64)? > src.len() {
        return None;
    }
    let mut buf = vec![0u8; len];
    src.read_at(at, &mut buf).then_some(buf)
}

fn u16_at(src: &dyn ElfSource, at: u64) -> Option<u16> {
    Some(u16::from_le_bytes(bytes_at(src, at, 2)?.try_into().ok()?))
}

fn u64_at(src: &dyn ElfSource, at: u64) -> Option<u64> {
    Some(u64::from_le_bytes(bytes_at(src, at, 8)?.try_into().ok()?))
}

/// A little-endian `u32`/`u64` from a buffer already read.
fn le32(buf: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        buf.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn le64(buf: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        buf.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// The NUL-terminated string at `at`, whose terminator is within `limit` bytes.
fn c_string(src: &dyn ElfSource, at: u64, limit: u64) -> Option<String> {
    let window = usize::try_from(limit.min(MAX_NAME_BYTES as u64 + 1))
        .ok()?
        .min(usize::try_from(src.len().checked_sub(at)?).ok()?);
    let buf = bytes_at(src, at, window)?;
    let end = buf.iter().position(|byte| *byte == 0)?;
    String::from_utf8(buf[..end].to_vec()).ok()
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

/// Read what the bytes `bytes` ask of a loader.
pub fn read_linkage(bytes: &[u8]) -> ElfLinkage {
    read_linkage_from(&SliceSource(bytes))
}

/// Read what a program asks of a loader, reading only the header, the program
/// headers, the dynamic table and the strings it names.
pub fn read_linkage_from(src: &dyn ElfSource) -> ElfLinkage {
    let Some(ident) = bytes_at(src, 0, 6) else {
        return ElfLinkage::NotElf;
    };
    if ident[..4] != *b"\x7fELF" {
        return ElfLinkage::NotElf;
    }
    if ident[4] != 2 {
        return ElfLinkage::Unsupported("not a 64-bit ELF file");
    }
    if ident[5] != 1 {
        return ElfLinkage::Unsupported("not a little-endian ELF file");
    }
    let (Some(phoff), Some(phentsize), Some(phnum)) =
        (u64_at(src, 32), u16_at(src, 54), u16_at(src, 56))
    else {
        return ElfLinkage::Malformed("the ELF header is truncated");
    };
    if phentsize != 56 {
        return ElfLinkage::Malformed("the program header size is not 56");
    }
    if usize::from(phnum) > MAX_PROGRAM_HEADERS {
        return ElfLinkage::Unsupported("too many program headers");
    }
    let Some(headers) = bytes_at(src, phoff, usize::from(phnum) * 56) else {
        return ElfLinkage::Malformed("a program header is out of bounds");
    };
    let mut interpreter = None;
    let mut loads = Vec::new();
    let mut dynamic = None;
    for entry in headers.chunks_exact(56) {
        let (Some(kind), Some(offset), Some(vaddr), Some(filesz)) = (
            le32(entry, 0),
            le64(entry, 8),
            le64(entry, 16),
            le64(entry, 32),
        ) else {
            return ElfLinkage::Malformed("a program header is out of bounds");
        };
        match kind {
            PT_INTERP => match c_string(src, offset, filesz) {
                Some(path) if !path.is_empty() => interpreter = Some(path),
                _ => return ElfLinkage::Malformed("the interpreter path is unreadable"),
            },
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
        && let Err(reason) = read_dynamic(src, segment, &loads, &mut linkage)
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
    src: &dyn ElfSource,
    dynamic: Segment,
    loads: &[Segment],
    linkage: &mut DynamicLinkage,
) -> Result<(), &'static str> {
    let size = usize::try_from(dynamic.filesz)
        .ok()
        .filter(|size| *size <= MAX_DYNAMIC_ENTRIES * 16 + 16)
        .ok_or("the dynamic table is too large")?;
    let table_bytes =
        bytes_at(src, dynamic.offset, size).ok_or("the dynamic table is out of bounds")?;
    let (mut strtab, mut strsz) = (None, None);
    let (mut needed, mut rpath, mut runpath) = (Vec::new(), None, None);
    for entry in table_bytes.chunks_exact(16) {
        let tag = le64(entry, 0).ok_or("a dynamic entry is truncated")? as i64;
        let value = le64(entry, 8).ok_or("a dynamic entry is truncated")?;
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
    let name = |value: u64| -> Result<String, &'static str> {
        if value >= strsz {
            return Err("a string table offset is out of bounds");
        }
        c_string(src, table + value, strsz - value).ok_or("a string table entry is unreadable")
    };
    for value in needed {
        linkage.needed.push(name(value)?);
    }
    if let Some(value) = rpath {
        linkage.rpath = split_paths(&name(value)?);
    }
    if let Some(value) = runpath {
        linkage.runpath = split_paths(&name(value)?);
    }
    Ok(())
}
