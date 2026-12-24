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
    let trust = first_init_trust(trust_files)?;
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

/// What a first-run plan shows about the profile it initializes from, all
/// read from the one verified file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePlanFacts {
    /// The profile file read.
    pub path: PathBuf,
    /// Its signed content hash, as its signature line states and the
    /// verification checked.
    pub content_hash: String,
    /// The fingerprint of the key that signed it.
    pub signer: String,
    /// The host class the profile gives this machine, with the field it came
    /// from; `None` when the profile names none.
    pub class: Option<(String, &'static str)>,
    /// `policies.authority_change.node_may_be_sealed`, when stated.
    pub node_may_be_sealed: Option<bool>,
    /// Each class's isolation `mode`
    /// (`policies.isolation.policy.host_classes.<class>.mode`).
    pub isolation_modes: BTreeMap<String, String>,
}

/// The plan facts of the profile `name` under `source_dir`, verified as
/// [`profile_host_class`] verifies it.
pub fn profile_plan_facts(
    source_dir: &Path,
    name: &str,
    trust_files: &[PathBuf],
    has_host_service: bool,
) -> Result<ProfilePlanFacts> {
    let trust = first_init_trust(trust_files)?;
    let profile = load_trusted_init_node_profile(source_dir, name, &trust)?;
    let path = source_init_profiles_dir(source_dir).join(format!("{name}.yaml"));
    let raw = read_trusted_seed_yaml(&path, &trust)?;
    let header = raw
        .lines()
        .next()
        .and_then(|line| lillux::signature::parse_signature_line(line, "#", None))
        .ok_or_else(|| anyhow!("init node profile {} has no signature line", path.display()))?;
    let class = profile.host_class_rule()?.map(|rule| {
        let (class, field) = rule.select(has_host_service);
        (class.to_owned(), field)
    });
    let node_may_be_sealed = profile
        .policies
        .get("authority_change")
        .and_then(|section| section.get("node_may_be_sealed"))
        .and_then(serde_json::Value::as_bool);
    let isolation_modes = profile
        .policies
        .get("isolation")
        .and_then(|section| section.pointer("/policy/host_classes"))
        .and_then(serde_json::Value::as_object)
        .map(|classes| {
            classes
                .iter()
                .filter_map(|(class, body)| {
                    Some((class.clone(), body.get("mode")?.as_str()?.to_owned()))
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(ProfilePlanFacts {
        path,
        content_hash: header.content_hash,
        signer: header.signer_fingerprint,
        class,
        node_may_be_sealed,
        isolation_modes,
    })
}

/// The trust a fresh init pins: the official publisher's key and
/// `trust_files`.
fn first_init_trust(trust_files: &[PathBuf]) -> Result<TrustStore> {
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
    bootstrap_trust_store(None, &publishers)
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
