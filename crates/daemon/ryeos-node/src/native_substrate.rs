//! The identity digest of a native substrate: the `ryeosd` and `ryeos`
//! binaries installed together in one directory.
//!
//! A fresh node binds to the substrate it runs on. For a native install the
//! offered image digest is `sha256:<hex>` where the hex is the SHA-256 of the
//! line `ryeos/native-substrate/v1`, then one line `<name> <sha256 of the
//! file>` for `ryeosd` and then `ryeos`, each line ending in a newline. The
//! substrate protocol that goes with this digest is
//! [`NATIVE_SUBSTRATE_PROTOCOL`].

use std::io::Read as _;
use std::path::Path;

use anyhow::{Context as _, Result, bail};
use sha2::{Digest as _, Sha256};

/// Substrate protocol offered together with a native substrate digest.
pub const NATIVE_SUBSTRATE_PROTOCOL: u32 = 1;

const NATIVE_SUBSTRATE_DOMAIN_LINE: &str = "ryeos/native-substrate/v1\n";

/// The binaries a native substrate is made of, in digest order.
const NATIVE_SUBSTRATE_BINARIES: [&str; 2] = ["ryeosd", "ryeos"];

/// Digest of the native substrate installed in `bin_dir`, as
/// `sha256:<lowercase hex>`. Each binary must be a regular file; a missing
/// file, a symlink or any other kind of entry is refused.
pub fn native_substrate_image_digest(bin_dir: &Path) -> Result<String> {
    let mut hasher = Sha256::new();
    hasher.update(NATIVE_SUBSTRATE_DOMAIN_LINE.as_bytes());
    for name in NATIVE_SUBSTRATE_BINARIES {
        let path = bin_dir.join(name);
        let file_digest = regular_file_sha256_hex(&path)
            .with_context(|| format!("native substrate binary {}", path.display()))?;
        hasher.update(format!("{name} {file_digest}\n").as_bytes());
    }
    Ok(format!("sha256:{:x}", hasher.finalize()))
}

fn regular_file_sha256_hex(path: &Path) -> Result<String> {
    let (mut file, opened) = lillux::open_tree_regular_file_no_follow(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut read_total = 0_u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        read_total = read_total.saturating_add(read as u64);
        if read_total > opened.size {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    if read_total != opened.size {
        bail!("changed while it was hashed");
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bin_dir(ryeosd: &[u8], ryeos: &[u8]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ryeosd"), ryeosd).unwrap();
        std::fs::write(dir.path().join("ryeos"), ryeos).unwrap();
        dir
    }

    #[test]
    fn digest_covers_the_domain_line_and_each_binary_in_order() {
        let dir = bin_dir(b"daemon bytes", b"cli bytes");
        let mut expected = Vec::new();
        expected.extend_from_slice(b"ryeos/native-substrate/v1\n");
        for (name, bytes) in [("ryeosd", &b"daemon bytes"[..]), ("ryeos", b"cli bytes")] {
            expected.extend_from_slice(format!("{name} {:x}\n", Sha256::digest(bytes)).as_bytes());
        }
        let want = format!("sha256:{:x}", Sha256::digest(&expected));
        assert_eq!(native_substrate_image_digest(dir.path()).unwrap(), want);

        let other = bin_dir(b"daemon bytes", b"cli bytes changed");
        assert_ne!(native_substrate_image_digest(other.path()).unwrap(), want);
    }

    #[test]
    fn a_missing_binary_is_refused() {
        let dir = bin_dir(b"daemon bytes", b"cli bytes");
        std::fs::remove_file(dir.path().join("ryeos")).unwrap();
        let error = native_substrate_image_digest(dir.path()).unwrap_err();
        assert!(format!("{error:#}").contains("ryeos"), "{error:#}");
    }

    #[test]
    fn a_symlink_in_place_of_a_binary_is_refused() {
        let dir = bin_dir(b"daemon bytes", b"cli bytes");
        let real = dir.path().join("real-ryeos");
        std::fs::write(&real, b"cli bytes").unwrap();
        std::fs::remove_file(dir.path().join("ryeos")).unwrap();
        lillux::tree_entry::test_support::make_symlink(&real, &dir.path().join("ryeos")).unwrap();
        assert!(native_substrate_image_digest(dir.path()).is_err());
    }
}
