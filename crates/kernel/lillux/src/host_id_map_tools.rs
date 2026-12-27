//! The host's setuid id-mapping tools and their digests.
//!
//! `newuidmap` and `newgidmap` belong to the host and are trusted as the host:
//! a root enclosure runs them to install its id maps and never checks them.
//! This module names them in one place (the enclosure reads the same names)
//! and digests whichever exist, so a node can record the digests at its start
//! and a doctor can show a later change. Nothing here refuses a launch.

use std::io::Read as _;
use std::path::Path;

/// The host tools, in the order an enclosure runs them.
pub const ID_MAP_TOOL_PATHS: [&str; 2] = ["/usr/bin/newuidmap", "/usr/bin/newgidmap"];

/// The largest tool file that is digested; a larger one is an error, not a
/// digest of a prefix.
pub const MAX_ID_MAP_TOOL_BYTES: u64 = 16 * 1024 * 1024;

/// One tool path and the digest of its bytes, `None` when no file is there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdMapToolDigest {
    pub path: String,
    pub sha256: Option<String>,
}

/// The digest of each named path that exists. A test names its own paths.
pub fn id_map_tool_digests_at(paths: &[&Path]) -> Result<Vec<IdMapToolDigest>, String> {
    paths
        .iter()
        .map(|path| {
            let sha256 = match std::fs::File::open(path) {
                Ok(file) => {
                    let mut bytes = Vec::new();
                    file.take(MAX_ID_MAP_TOOL_BYTES + 1)
                        .read_to_end(&mut bytes)
                        .map_err(|error| format!("read {}: {error}", path.display()))?;
                    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_ID_MAP_TOOL_BYTES {
                        return Err(format!(
                            "{} is larger than {MAX_ID_MAP_TOOL_BYTES} bytes",
                            path.display()
                        ));
                    }
                    Some(crate::sha256_hex(&bytes))
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(format!("open {}: {error}", path.display())),
            };
            Ok(IdMapToolDigest {
                path: path.display().to_string(),
                sha256,
            })
        })
        .collect()
}

/// The digest of each host tool that exists.
pub fn id_map_tool_digests() -> Result<Vec<IdMapToolDigest>, String> {
    let paths: Vec<&Path> = ID_MAP_TOOL_PATHS.iter().map(Path::new).collect();
    id_map_tool_digests_at(&paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_present_tool_is_digested_and_an_absent_one_has_none() {
        let dir = tempfile::tempdir().unwrap();
        let present = dir.path().join("newuidmap");
        std::fs::write(&present, b"tool bytes").unwrap();
        let absent = dir.path().join("newgidmap");
        let digests = id_map_tool_digests_at(&[&present, &absent]).unwrap();
        assert_eq!(digests[0].sha256, Some(crate::sha256_hex(b"tool bytes")));
        assert_eq!(digests[1].sha256, None);
        std::fs::write(&present, b"other bytes").unwrap();
        let changed = id_map_tool_digests_at(&[&present]).unwrap();
        assert_ne!(changed[0].sha256, digests[0].sha256);
    }

    #[test]
    fn a_tool_over_the_bound_is_an_error_not_a_prefix_digest() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big");
        let file = std::fs::File::create(&big).unwrap();
        file.set_len(MAX_ID_MAP_TOOL_BYTES + 1).unwrap();
        assert!(id_map_tool_digests_at(&[&big]).is_err());
    }
}
