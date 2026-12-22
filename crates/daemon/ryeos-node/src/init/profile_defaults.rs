//! What a first initialization reads from the profile it is given when the
//! deployment names nothing else.

use super::*;

/// The host class the publisher-signed profile `name` under `source_dir`
/// names for a first initialization. The profile verifies under the same
/// keys a fresh init pins: the official publisher's and `trust_files`.
/// A profile that names none is refused `profile_host_class_missing`.
pub fn profile_host_class(
    source_dir: &Path,
    name: &str,
    trust_files: &[PathBuf],
) -> Result<String> {
    let mut publishers = vec![(
        decode_official_publisher_pubkey()?,
        "ryeos-official".to_owned(),
    )];
    for trust_file in trust_files {
        publishers.push(
            read_trust_file(trust_file)
                .with_context(|| format!("read trust file {}", trust_file.display()))?,
        );
    }
    let trust = bootstrap_trust_store(None, &publishers)?;
    let profile = load_trusted_init_node_profile(source_dir, name, &trust)?;
    profile.host_class.ok_or_else(|| {
        anyhow!(
            "profile_host_class_missing: node profile {name} names no host class; name one \
             with --host-class"
        )
    })
}

#[cfg(test)]
#[path = "profile_defaults_tests.rs"]
mod tests;
