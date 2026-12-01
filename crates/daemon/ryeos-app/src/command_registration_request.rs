//! The request document a bundle may carry to say which command-registration
//! capabilities it would like.
//!
//! The document is data for the operator to read. Nothing here widens any
//! authority: a grant takes its caps only from the operator's explicit list,
//! never from this file, and the document's digest is recorded on a grant
//! only as evidence of what the operator was shown.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// Schema tag of the request document.
pub const REQUEST_DOCUMENT_SCHEMA: &str = "ryeos/command-registration-request/v1";
/// Where the document sits below an installed bundle's root.
pub const REQUEST_DOCUMENT_PATH: &str = ".ryeos/command-registration-request.yaml";
/// Largest document read, in bytes.
pub const MAX_REQUEST_DOCUMENT_BYTES: u64 = 64 * 1024;

/// A bundle's statement of the caps it asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandRegistrationRequestDocument {
    pub schema: String,
    pub bundle: String,
    pub requested_caps: Vec<String>,
    pub reason: String,
}

/// The document as found, with the digest of its exact bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FoundRequestDocument {
    pub document: CommandRegistrationRequestDocument,
    /// Lowercase SHA-256 of the file's bytes.
    pub digest: String,
}

/// Read the request document of the bundle rooted at `bundle_root`. `None`
/// when the bundle carries none. A document that does not parse, carries
/// another schema, or names another bundle is an error.
pub fn read_request_document(
    bundle_root: &Path,
    bundle: &str,
) -> anyhow::Result<Option<FoundRequestDocument>> {
    let path = bundle_root.join(REQUEST_DOCUMENT_PATH);
    let Some(bytes) =
        lillux::read_optional_regular_file_bounded_no_follow(&path, MAX_REQUEST_DOCUMENT_BYTES)?
    else {
        return Ok(None);
    };
    let document: CommandRegistrationRequestDocument = serde_yaml::from_slice(&bytes)
        .map_err(|error| anyhow::anyhow!("{} does not parse: {error}", path.display()))?;
    anyhow::ensure!(
        document.schema == REQUEST_DOCUMENT_SCHEMA,
        "{} carries schema `{}`, not `{REQUEST_DOCUMENT_SCHEMA}`",
        path.display(),
        document.schema
    );
    anyhow::ensure!(
        document.bundle == bundle,
        "{} names bundle `{}`, not `{bundle}`",
        path.display(),
        document.bundle
    );
    Ok(Some(FoundRequestDocument {
        digest: lillux::sha256_hex(&bytes),
        document,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, text: &str) {
        let path = root.join(REQUEST_DOCUMENT_PATH);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn a_missing_document_is_none() {
        let root = tempfile::TempDir::new().unwrap();
        assert!(
            read_request_document(root.path(), "tools")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_document_is_read_with_the_digest_of_its_bytes() {
        let root = tempfile::TempDir::new().unwrap();
        let text = "schema: ryeos/command-registration-request/v1\nbundle: tools\nrequested_caps: [cap.a]\nreason: needs a command\n";
        write(root.path(), text);
        let found = read_request_document(root.path(), "tools")
            .unwrap()
            .unwrap();
        assert_eq!(found.document.requested_caps, vec!["cap.a".to_owned()]);
        assert_eq!(found.digest, lillux::sha256_hex(text.as_bytes()));
    }

    #[test]
    fn a_document_naming_another_bundle_is_refused() {
        let root = tempfile::TempDir::new().unwrap();
        write(
            root.path(),
            "schema: ryeos/command-registration-request/v1\nbundle: other\nrequested_caps: []\nreason: x\n",
        );
        assert!(read_request_document(root.path(), "tools").is_err());
    }
}
