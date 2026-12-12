//! D8 reader 10: the vault fingerprint of each stored remote pin.
//!
//! Mirrors `RemoteConfig::validate` in `ryeos-api`'s `remote/config.rs`: a
//! pin whose `remote.vault_fingerprint` is not written `sha256:<hex>` does
//! not load (`remote_pin_invalid`) and its remote is refused authenticated
//! contact, so it is a finding here. Only that one field is peeked; the pin
//! is never verified or read as content, and nothing is followed through a
//! link.

use std::path::Path;

use super::{Observed, StoredRecordFinding};

const CURE: &str = "pin the remote again on this release: `ryeos remote configure <name> --url <url> --expect-fingerprint <fingerprint>` (or `--descriptor <file>`)";

/// The remote pins whose vault fingerprint is not the tagged form.
pub(super) fn detect_remote_pins(app_root: &Path) -> Observed<Vec<StoredRecordFinding>> {
    use ryeos_api::remote::config::{MAX_REMOTE_PIN_BYTES, MAX_REMOTE_PINS, remote_pins_dir};
    let root = remote_pins_dir(app_root);
    let mut found = Vec::new();
    let mut count = 0_usize;
    lillux::visit_regular_files_no_follow_bounded(
        &root,
        lillux::DirectoryTraversalBudget::new(MAX_REMOTE_PINS + 1, 1),
        |_, is_directory| Ok(is_directory),
        |relative, file| {
            count += 1;
            if count > MAX_REMOTE_PINS {
                anyhow::bail!("more than {MAX_REMOTE_PINS} remote pin records");
            }
            let path = root.join(relative);
            if path.extension().and_then(std::ffi::OsStr::to_str) != Some("yaml") {
                return Ok(());
            }
            let bytes = lillux::read_open_regular_file_bounded(file, MAX_REMOTE_PIN_BYTES)?;
            let tagged = peek_vault_fingerprint(&bytes)
                .map_err(|reason| anyhow::anyhow!("{} {reason}", path.display()))?;
            if !tagged.1 {
                found.push(StoredRecordFinding {
                    record_kind: "remote pin",
                    file: path.display().to_string(),
                    found: "vault_fingerprint not written sha256:<hex>".to_owned(),
                    expected: "vault_fingerprint written sha256:<hex>".to_owned(),
                    cure: CURE.to_owned(),
                });
            }
            Ok(())
        },
    )
    .map_err(|error| format!("{}: {error:#}", root.display()))?;
    found.sort_by(|a, b| a.file.cmp(&b.file));
    Ok(found)
}

/// Read `remote.vault_fingerprint` out of a signed pin without verifying it.
/// `Ok((value, tagged))`; a pin with no such text is damaged.
fn peek_vault_fingerprint(bytes: &[u8]) -> std::result::Result<(String, bool), String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "is not UTF-8".to_owned())?;
    let body = lillux::signature::strip_signature_lines_with_envelope(text, "#", None);
    let document: serde_yaml::Value =
        serde_yaml::from_str(&body).map_err(|error| format!("is not YAML ({error})"))?;
    let value = document
        .get("remote")
        .and_then(|remote| remote.get("vault_fingerprint"))
        .and_then(serde_yaml::Value::as_str)
        .ok_or_else(|| "has no `remote.vault_fingerprint` text".to_owned())?;
    Ok((
        value.to_owned(),
        ryeos_api::remote::descriptor::is_tagged_vault_fingerprint(value),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plant(app: &Path, name: &str, text: &str) {
        let dir = ryeos_api::remote::config::remote_pins_dir(app);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(name), text).unwrap();
    }

    fn pin(vault: &str) -> String {
        format!(
            "# ryeos:signed:x\nschema: ryeos/remote-pin/v1\nremote:\n  name: a\n  vault_fingerprint: {vault}\n"
        )
    }

    #[test]
    fn no_remote_pin_directory_gives_no_finding() {
        let app = tempfile::tempdir().unwrap();
        assert_eq!(detect_remote_pins(app.path()), Ok(Vec::new()));
    }

    #[test]
    fn a_tagged_pin_gives_no_finding() {
        let app = tempfile::tempdir().unwrap();
        plant(app.path(), "a.yaml", &pin("sha256:abc"));
        assert_eq!(detect_remote_pins(app.path()), Ok(Vec::new()));
    }

    #[test]
    fn a_bare_or_empty_tagged_pin_is_a_finding() {
        for vault in ["abc", "\"sha256:\"", "\"\""] {
            let app = tempfile::tempdir().unwrap();
            plant(app.path(), "a.yaml", &pin(vault));
            let found = detect_remote_pins(app.path()).unwrap();
            assert_eq!(found.len(), 1, "{vault}");
            assert_eq!(found[0].record_kind, "remote pin");
            assert!(found[0].file.ends_with("a.yaml"));
            assert!(found[0].cure.contains("ryeos remote configure"));
        }
    }

    #[test]
    fn a_damaged_pin_is_an_unobserved_check() {
        for text in ["remote: {}\n", "{", "remote:\n  vault_fingerprint: 5\n"] {
            let app = tempfile::tempdir().unwrap();
            plant(app.path(), "a.yaml", text);
            assert!(detect_remote_pins(app.path()).is_err(), "{text}");
        }
    }

    #[test]
    fn an_oversized_pin_is_an_unobserved_check() {
        let app = tempfile::tempdir().unwrap();
        let big = " ".repeat(ryeos_api::remote::config::MAX_REMOTE_PIN_BYTES as usize + 1);
        plant(app.path(), "a.yaml", &big);
        assert!(detect_remote_pins(app.path()).is_err());
    }

    #[test]
    fn a_symlinked_pin_is_not_followed() {
        let app = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("a.yaml"), pin("abc")).unwrap();
        let dir = ryeos_api::remote::config::remote_pins_dir(app.path());
        std::fs::create_dir_all(&dir).unwrap();
        lillux::create_tree_symlink(&outside.path().join("a.yaml"), &dir.join("a.yaml")).unwrap();
        let observed = detect_remote_pins(app.path());
        assert!(
            !matches!(&observed, Ok(found) if !found.is_empty()),
            "the link target was read"
        );
    }
}
