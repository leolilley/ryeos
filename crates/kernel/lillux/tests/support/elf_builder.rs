//! A synthetic 64-bit ELF file with the tables the linkage reader reads.
#![allow(dead_code)]

pub struct Builder {
    pub interpreter: Option<&'static str>,
    pub needed: Vec<String>,
    pub rpath: Option<&'static str>,
    pub runpath: Option<&'static str>,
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
    pub fn new() -> Self {
        Self {
            interpreter: None,
            needed: Vec::new(),
            rpath: None,
            runpath: None,
        }
    }

    /// One PT_LOAD covering the whole file at vaddr `0x400000 + offset`.
    pub fn build(&self) -> Vec<u8> {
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
