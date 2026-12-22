//! What a first initialization reads from the profile it is given when the
//! deployment names nothing else.

use super::*;

/// The host class the publisher-signed profile `name` under `source_dir`
/// gives a first initialization on a machine that has a host service or not,
/// with the profile field it came from. The profile verifies under the same
/// keys a fresh init pins: the official publisher's and `trust_files`. A
/// profile that names none is refused `profile_host_class_missing`.
pub fn profile_host_class(
    source_dir: &Path,
    name: &str,
    trust_files: &[PathBuf],
    has_host_service: bool,
) -> Result<(String, &'static str)> {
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
    let rule = profile.host_class_rule()?.ok_or_else(|| {
        anyhow!(
            "profile_host_class_missing: node profile {name} names no host class; name one \
             with --host-class"
        )
    })?;
    let (class, field) = rule.select(has_host_service);
    Ok((class.to_owned(), field))
}

/// The host setup rules of the profile `name` under `source_dir`, verified
/// under the node's own signer registry at `app_root`. A profile with no
/// `host_setup` is refused `profile_host_setup_rule_missing`.
pub fn profile_host_setup_rules(
    source_dir: &Path,
    name: &str,
    app_root: &Path,
) -> Result<[ryeos_node_runtime::node_policy::host_setup_rules::Rule; 4]> {
    let trust = TrustStore::load_node_registry(app_root)
        .map_err(|error| anyhow!("read the node's signer registry: {error}"))?;
    let profile = load_trusted_init_node_profile(source_dir, name, &trust)?;
    let rules = profile.host_setup.as_ref().ok_or_else(|| {
        anyhow!("profile_host_setup_rule_missing: node profile {name} has no host_setup rules")
    })?;
    ryeos_node_runtime::node_policy::host_setup_rules::read_rules(rules)
}

#[cfg(test)]
#[path = "profile_defaults_tests.rs"]
mod tests;
