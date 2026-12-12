//! `ryeos node upgrade` D8 readers for the node's grant files and its
//! unclaimed admission tokens: each file whose format version this build
//! refuses is a finding. Each reader peeks only the version field, verifies
//! nothing and follows no link.

use std::path::Path;

use crate::node_upgrade::{Observed, StoredRecordFinding};

const GRANT_CURE: &str = "with the node stopped, run `ryeos node reset authorization --confirm`, then admit every other key again (`ryeos authorize-client`, or a new admission token)";
const TOKEN_CURE: &str = "remove the file and mint the token again with `ryeos admission-token`";

/// Reader 11: every grant file in the node's authorized-keys directory whose
/// `schema_version` is not the one this build reads.
pub(crate) fn detect_stale_grants(app_root: &Path) -> Observed<Vec<StoredRecordFinding>> {
    let directory = ryeos_node_runtime::config::Config::stored_authorized_keys_dir(app_root)
        .map_err(|error| format!("{error:#}"))?;
    detect_versions(
        &directory,
        "schema_version",
        ryeos_node_runtime::identity::AUTHORIZED_KEY_SCHEMA_VERSION,
        "authorized-key grant",
        GRANT_CURE,
    )
}

/// Reader 12: every unclaimed admission token (`<hash>.toml`) whose `version`
/// is not the one this build reads. Claimed tokens (`.claimed`) are not read:
/// the grants they gave are reader 11's.
pub(crate) fn detect_stale_admission_tokens(app_root: &Path) -> Observed<Vec<StoredRecordFinding>> {
    detect_versions(
        &ryeos_node_runtime::admission_token::admission_tokens_dir(app_root),
        "version",
        ryeos_node_runtime::admission_token::ADMISSION_TOKEN_FORMAT_VERSION,
        "admission token",
        TOKEN_CURE,
    )
}

fn detect_versions(
    root: &Path,
    field: &str,
    expected: u32,
    record_kind: &'static str,
    cure: &str,
) -> Observed<Vec<StoredRecordFinding>> {
    use ryeos_engine::trust::{
        MAX_TRUST_DIRECTORY_BYTES, MAX_TRUST_DOCUMENT_BYTES, MAX_TRUST_DOCUMENTS,
        MAX_TRUST_TRAVERSAL_ENTRIES,
    };
    let mut found = Vec::new();
    let mut documents = 0_usize;
    let mut total = 0_u64;
    lillux::visit_regular_files_no_follow_bounded(
        root,
        lillux::DirectoryTraversalBudget::new(MAX_TRUST_TRAVERSAL_ENTRIES, 1),
        |_, _| Ok(false),
        |relative, file| {
            let name = relative
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .unwrap_or_default();
            if relative.components().count() != 1 || !name.ends_with(".toml") {
                return Ok(());
            }
            documents += 1;
            if documents > MAX_TRUST_DOCUMENTS {
                anyhow::bail!("{} exceeds {MAX_TRUST_DOCUMENTS} documents", root.display());
            }
            let bytes = lillux::read_open_regular_file_bounded(file, MAX_TRUST_DOCUMENT_BYTES)?;
            total = total.saturating_add(bytes.len() as u64);
            if total > MAX_TRUST_DIRECTORY_BYTES {
                anyhow::bail!(
                    "{} exceeds {MAX_TRUST_DIRECTORY_BYTES} aggregate bytes",
                    root.display()
                );
            }
            let path = root.join(relative);
            let version = peek_version(&bytes, field)
                .map_err(|reason| anyhow::anyhow!("{} {reason}", path.display()))?;
            if version != Some(i64::from(expected)) {
                found.push(StoredRecordFinding {
                    record_kind,
                    file: path.display().to_string(),
                    found: match version {
                        Some(version) => format!("{field} {version}"),
                        None => format!("no {field}"),
                    },
                    expected: format!("{field} {expected}"),
                    cure: cure.to_owned(),
                });
            }
            Ok(())
        },
    )
    .map_err(|error| format!("{}: {error:#}", root.display()))?;
    found.sort_by(|a, b| a.file.cmp(&b.file));
    Ok(found)
}

/// The integer at top-level `field` in one node-signed TOML record: the
/// signature line removed, nothing verified. Only the top-level `field = <n>`
/// line is read, before the first table header.
fn peek_version(bytes: &[u8], field: &str) -> std::result::Result<Option<i64>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "is not UTF-8".to_owned())?;
    let body = lillux::signature::strip_signature_lines_with_envelope(text, "#", None);
    for line in body.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            break;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() == field {
            return value
                .trim()
                .parse::<i64>()
                .map(Some)
                .map_err(|_| format!("has a `{field}` that is not an integer"));
        }
    }
    Ok(None)
}

#[cfg(test)]
#[path = "node_upgrade_grants_tests.rs"]
mod tests;
