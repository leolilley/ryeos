//! What a node-policy replacement left of the operator's own sections, and
//! the operator's answer to it.
//!
//! A policy generation replacement that resets an operator-applied section
//! leaves that section at the shipped profile's value. Two records, signed by
//! the node key and kept beside the policy generation, say what happened and
//! what the operator did about it:
//!
//! - `policy-sections-not-reapplied.json` names each such section with the
//!   digest of the operator's value that was replaced and the digest of the
//!   shipped value that replaced it (absent when the profile dropped the
//!   section).
//! - `policy-shipped-acceptances.json` names each section whose shipped value
//!   the operator accepted, with the digest of exactly the value accepted.
//!
//! A recorded section stays pending until the operator applies a value of
//! their own again, or accepts the shipped value as it is now. An acceptance
//! names a digest, so a later, different shipped value is pending again. Both
//! records are evidence for the operator; neither selects or alters policy.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use lillux::crypto::{Ed25519SigningKey, PublicKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::offline_operation::contract::{decode_signature, encode_signature};

/// Schema of the not-re-applied record's body.
pub const NOT_REAPPLIED_SCHEMA_VERSION: &str = "ryeos/policy-sections-not-reapplied/v1";
/// Schema of the acceptance record's body.
pub const SHIPPED_ACCEPTANCE_SCHEMA_VERSION: &str = "ryeos/policy-shipped-acceptances/v1";
/// Refusal code: the section named to accept is not in the not-re-applied
/// record.
pub const CODE_POLICY_SECTION_NOT_PENDING_ACCEPTANCE: &str =
    "policy_section_not_pending_acceptance";

const MAX_RECORD_BYTES: u64 = 256 * 1024;

/// One operator-applied section a replacement reset to the shipped value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotReappliedSection {
    pub section: String,
    /// Digest of the operator's value the replacement discarded.
    pub operator_digest: String,
    /// Digest of the shipped value the section ended at; `None` when the
    /// shipped profile has no such section.
    pub shipped_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotReappliedRecord {
    pub schema: String,
    /// Sorted by section name, one entry per section.
    pub sections: Vec<NotReappliedSection>,
}

/// One accepted shipped value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShippedAcceptance {
    pub section: String,
    /// Digest of the shipped value accepted; `None` accepts the profile
    /// carrying no such section.
    pub shipped_digest: Option<String>,
    /// Digest of the operator-signed request that made the acceptance.
    pub request_digest: String,
}

/// One section and the shipped value digest a signed request accepts. The
/// request pins these, and the handler writes only what it pinned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedSection {
    pub section: String,
    pub shipped_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceRecord {
    pub schema: String,
    /// Sorted by section name, one entry per section.
    pub accepted: Vec<ShippedAcceptance>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedDocument<T> {
    body: T,
    /// `ed25519:<base64>` by the node key over the canonical body.
    signature: String,
}

/// Where the not-re-applied record lives.
pub fn not_reapplied_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/policy-sections-not-reapplied.json")
}

/// Where the acceptance record lives.
pub fn acceptances_path(app_root: &Path) -> PathBuf {
    app_root
        .join(ryeos_engine::AI_DIR)
        .join("node/policy-shipped-acceptances.json")
}

/// `sha256:<hex>` over a section value's canonical JSON.
pub fn section_value_digest(value: &Value) -> Result<String> {
    let text = lillux::canonical_json(value).context("canonicalise the section value")?;
    Ok(format!("sha256:{}", lillux::sha256_hex(text.as_bytes())))
}

/// A refusal to accept a section the record does not hold. The code is a
/// structured field; nothing reads the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionNotPendingAcceptance {
    pub code: &'static str,
    pub section: String,
}

impl SectionNotPendingAcceptance {
    /// The refusal in `error`'s cause chain, if any.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for SectionNotPendingAcceptance {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{}: section `{}` is not in the record of operator sections a policy replacement \
             left unapplied, so there is no shipped value to accept",
            self.code, self.section
        )
    }
}

impl std::error::Error for SectionNotPendingAcceptance {}

fn valid_digest(text: &str) -> bool {
    text.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn validate_names<'a>(names: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut seen = BTreeSet::new();
    for name in names {
        if name.is_empty() {
            bail!("a section name is empty");
        }
        if !seen.insert(name) {
            bail!("section `{name}` is listed twice");
        }
    }
    Ok(())
}

fn validate_not_reapplied(record: &NotReappliedRecord) -> Result<()> {
    if record.schema != NOT_REAPPLIED_SCHEMA_VERSION {
        bail!(
            "unsupported not-re-applied record schema `{}`",
            record.schema
        );
    }
    validate_names(record.sections.iter().map(|entry| entry.section.as_str()))?;
    for entry in &record.sections {
        if !valid_digest(&entry.operator_digest)
            || entry
                .shipped_digest
                .as_deref()
                .is_some_and(|d| !valid_digest(d))
        {
            bail!(
                "section `{}` carries a digest that is not sha256:<hex>",
                entry.section
            );
        }
    }
    Ok(())
}

fn validate_acceptances(record: &AcceptanceRecord) -> Result<()> {
    if record.schema != SHIPPED_ACCEPTANCE_SCHEMA_VERSION {
        bail!("unsupported acceptance record schema `{}`", record.schema);
    }
    validate_names(record.accepted.iter().map(|entry| entry.section.as_str()))?;
    for entry in &record.accepted {
        if entry.request_digest.is_empty() {
            bail!("section `{}` names no request digest", entry.section);
        }
        if entry
            .shipped_digest
            .as_deref()
            .is_some_and(|d| !valid_digest(d))
        {
            bail!(
                "section `{}` carries a digest that is not sha256:<hex>",
                entry.section
            );
        }
    }
    Ok(())
}

fn canonical_body<T: Serialize>(body: &T) -> Result<String> {
    Ok(lillux::canonical_json(&serde_json::to_value(body)?)?)
}

fn signed_bytes<T: Serialize>(node_key: &Ed25519SigningKey, body: T) -> Result<Vec<u8>> {
    let signature = encode_signature(&node_key.sign(canonical_body(&body)?.as_bytes()));
    Ok(serde_json::to_vec_pretty(&SignedDocument {
        body,
        signature,
    })?)
}

fn write_signed<T: Serialize>(path: &Path, node_key: &Ed25519SigningKey, body: T) -> Result<()> {
    let bytes = signed_bytes(node_key, body)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    lillux::atomic_write(path, &bytes)
        .map_err(|error| anyhow::anyhow!("write {}: {error}", path.display()))
}

/// Whether the path names anything, without following a link: only a missing
/// path is absent; anything present that is not a regular file is an error.
fn record_present(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => bail!("{} is present and is not a regular file", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

fn read_signed<T: DeserializeOwned + Serialize>(
    path: &Path,
    node_key: &PublicKey,
) -> Result<Option<T>> {
    let bytes = match lillux::read_regular_file_bounded_no_follow(path, MAX_RECORD_BYTES) {
        Ok(bytes) => bytes,
        Err(_) if !record_present(path)? => return Ok(None),
        Err(error) => bail!("read {}: {error}", path.display()),
    };
    let document: SignedDocument<T> =
        serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
    let signature = decode_signature(&document.signature)
        .with_context(|| format!("the signature of {} is not readable", path.display()))?;
    node_key
        .verify(canonical_body(&document.body)?.as_bytes(), &signature)
        .with_context(|| format!("{} is not signed by this node", path.display()))?;
    Ok(Some(document.body))
}

fn read_not_reapplied_at(path: &Path, node_key: &PublicKey) -> Result<Option<NotReappliedRecord>> {
    let record: Option<NotReappliedRecord> = read_signed(path, node_key)?;
    if let Some(record) = &record {
        validate_not_reapplied(record)?;
    }
    Ok(record)
}

fn read_acceptances_at(path: &Path, node_key: &PublicKey) -> Result<Option<AcceptanceRecord>> {
    let record: Option<AcceptanceRecord> = read_signed(path, node_key)?;
    if let Some(record) = &record {
        validate_acceptances(record)?;
    }
    Ok(record)
}

/// The not-re-applied record, verified under the node's own key; `None` when
/// no record exists. A record that does not parse or verify is an error.
pub fn load_not_reapplied(app_root: &Path) -> Result<Option<NotReappliedRecord>> {
    let path = not_reapplied_path(app_root);
    if !record_present(&path)? {
        return Ok(None);
    }
    let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)
        .context("load the pinned node key for the not-re-applied record")?;
    read_not_reapplied_at(&path, &node_key)
}

/// The acceptance record, verified under the node's own key; `None` when no
/// record exists.
pub fn load_acceptances(app_root: &Path) -> Result<Option<AcceptanceRecord>> {
    let path = acceptances_path(app_root);
    if !record_present(&path)? {
        return Ok(None);
    }
    let node_key = ryeos_engine::trust::load_node_verifying_key(app_root)
        .context("load the pinned node key for the acceptance record")?;
    read_acceptances_at(&path, &node_key)
}

/// The node's own signing key, read from its volume.
pub fn load_node_signing_key(app_root: &Path) -> Result<Ed25519SigningKey> {
    let path =
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf()).node_signing_key_path();
    let identity = ryeos_node_runtime::identity::NodeIdentity::load(&path)
        .context("load the node identity to sign the policy section records")?;
    Ok(identity.signing_key().clone())
}

/// Record sections a replacement reset to the shipped value. An entry for a
/// section replaces any earlier entry for it and discards any earlier
/// acceptance of it, since the operator has applied a value of their own
/// since; entries for other sections are kept. The caller holds the node's
/// state lock.
pub fn record_not_reapplied(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
    entries: Vec<NotReappliedSection>,
) -> Result<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let verifying = node_key.public_key();
    let mut by_section: BTreeMap<String, NotReappliedSection> =
        read_not_reapplied_at(&not_reapplied_path(app_root), &verifying)?
            .into_iter()
            .flat_map(|record| record.sections)
            .map(|entry| (entry.section.clone(), entry))
            .collect();
    let replaced: BTreeSet<String> = entries.iter().map(|entry| entry.section.clone()).collect();
    for entry in entries {
        by_section.insert(entry.section.clone(), entry);
    }
    let record = NotReappliedRecord {
        schema: NOT_REAPPLIED_SCHEMA_VERSION.to_owned(),
        sections: by_section.into_values().collect(),
    };
    validate_not_reapplied(&record)?;
    // Acceptances first: a crash between the two writes leaves a stale
    // acceptance removed and the section not yet recorded, never an accepted
    // section the new record hides.
    if let Some(mut accepted) = read_acceptances_at(&acceptances_path(app_root), &verifying)? {
        let before = accepted.accepted.len();
        accepted
            .accepted
            .retain(|entry| !replaced.contains(&entry.section));
        if accepted.accepted.len() != before {
            write_signed(&acceptances_path(app_root), node_key, accepted)?;
        }
    }
    write_signed(&not_reapplied_path(app_root), node_key, record)
}

fn not_pending(section: &str) -> anyhow::Error {
    anyhow::Error::new(SectionNotPendingAcceptance {
        code: CODE_POLICY_SECTION_NOT_PENDING_ACCEPTANCE,
        section: section.to_owned(),
    })
}

/// What accepting each named section's shipped value as it is now would
/// pin. Every section must be in the not-re-applied record; the first that is
/// not is refused with [`SectionNotPendingAcceptance`]. Writes nothing: the
/// operator's request carries this plan, and the handler applies it.
pub fn plan_acceptances(
    record: Option<&NotReappliedRecord>,
    sections: &[String],
    shipped: &BTreeMap<String, Value>,
) -> Result<Vec<AcceptedSection>> {
    let recorded: BTreeSet<&str> = record
        .into_iter()
        .flat_map(|record| record.sections.iter().map(|entry| entry.section.as_str()))
        .collect();
    sections
        .iter()
        .map(|section| {
            if !recorded.contains(section.as_str()) {
                return Err(not_pending(section));
            }
            Ok(AcceptedSection {
                section: section.clone(),
                shipped_digest: shipped.get(section).map(section_value_digest).transpose()?,
            })
        })
        .collect()
}

/// Write the acceptances a signed request pinned, naming the request's
/// digest. Every section is checked against the not-re-applied record again
/// and the first that is absent is refused with
/// [`SectionNotPendingAcceptance`], with nothing written. An earlier
/// acceptance of the same section is replaced. The caller holds the node's
/// state lock.
pub fn write_acceptances(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
    accepted: &[AcceptedSection],
    request_digest: &str,
) -> Result<Vec<ShippedAcceptance>> {
    let (accepting, bytes) = signed_acceptances(app_root, node_key, accepted, request_digest)?;
    let path = acceptances_path(app_root);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    lillux::atomic_write(&path, &bytes)
        .map_err(|error| anyhow::anyhow!("write {}: {error}", path.display()))?;
    Ok(accepting)
}

/// What [`write_acceptances`] would write, without writing it: the
/// acceptances and the node-signed record's bytes, for the act applier.
pub fn signed_acceptances(
    app_root: &Path,
    node_key: &Ed25519SigningKey,
    accepted: &[AcceptedSection],
    request_digest: &str,
) -> Result<(Vec<ShippedAcceptance>, Vec<u8>)> {
    let verifying = node_key.public_key();
    let recorded: BTreeSet<String> =
        read_not_reapplied_at(&not_reapplied_path(app_root), &verifying)?
            .into_iter()
            .flat_map(|record| record.sections)
            .map(|entry| entry.section)
            .collect();
    let mut accepting = Vec::new();
    for entry in accepted {
        if !recorded.contains(&entry.section) {
            return Err(not_pending(&entry.section));
        }
        accepting.push(ShippedAcceptance {
            section: entry.section.clone(),
            shipped_digest: entry.shipped_digest.clone(),
            request_digest: request_digest.to_owned(),
        });
    }
    let mut by_section: BTreeMap<String, ShippedAcceptance> =
        read_acceptances_at(&acceptances_path(app_root), &verifying)?
            .into_iter()
            .flat_map(|record| record.accepted)
            .map(|entry| (entry.section.clone(), entry))
            .collect();
    for entry in &accepting {
        by_section.insert(entry.section.clone(), entry.clone());
    }
    let record = AcceptanceRecord {
        schema: SHIPPED_ACCEPTANCE_SCHEMA_VERSION.to_owned(),
        accepted: by_section.into_values().collect(),
    };
    validate_acceptances(&record)?;
    Ok((accepting, signed_bytes(node_key, record)?))
}

/// The arguments of the signed accept-shipped request: the sections and the
/// shipped digests it accepts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptShippedArguments {
    pub sections: Vec<AcceptedSection>,
}

impl AcceptShippedArguments {
    pub fn validate(&self) -> Result<()> {
        if self.sections.is_empty() {
            bail!("the request accepts no section");
        }
        validate_names(self.sections.iter().map(|entry| entry.section.as_str()))?;
        for entry in &self.sections {
            if entry
                .shipped_digest
                .as_deref()
                .is_some_and(|d| !valid_digest(d))
            {
                bail!(
                    "section `{}` carries a digest that is not sha256:<hex>",
                    entry.section
                );
            }
        }
        Ok(())
    }
}

/// A recorded section that is still waiting for the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingSection {
    pub section: String,
    pub operator_digest: String,
    /// The shipped digest the replacement left the section at.
    pub recorded_shipped_digest: Option<String>,
    /// The shipped digest now.
    pub current_shipped_digest: Option<String>,
}

/// The recorded sections the operator has neither re-applied nor accepted.
///
/// A section is re-applied when the node's generation holds it, records it as
/// operator-applied, and its body differs from the shipped value now: that
/// is what `policy-apply` leaves, and a replacement that reset the section
/// removed it from the operator record. A section is accepted when an
/// acceptance names the digest of the shipped value now; a shipped value that
/// has changed since is not accepted.
pub fn pending_sections(
    record: &NotReappliedRecord,
    acceptances: Option<&AcceptanceRecord>,
    installed: &BTreeMap<String, Value>,
    operator_sections: Option<&BTreeSet<String>>,
    shipped: &BTreeMap<String, Value>,
) -> Result<Vec<PendingSection>> {
    let mut pending = Vec::new();
    for entry in &record.sections {
        let shipped_body = shipped.get(&entry.section);
        let reapplied = operator_sections.is_some_and(|applied| applied.contains(&entry.section))
            && installed
                .get(&entry.section)
                .is_some_and(|body| Some(body) != shipped_body);
        if reapplied {
            continue;
        }
        let current = shipped_body.map(section_value_digest).transpose()?;
        let accepted = acceptances.is_some_and(|record| {
            record
                .accepted
                .iter()
                .any(|a| a.section == entry.section && a.shipped_digest == current)
        });
        if accepted {
            continue;
        }
        pending.push(PendingSection {
            section: entry.section.clone(),
            operator_digest: entry.operator_digest.clone(),
            recorded_shipped_digest: entry.shipped_digest.clone(),
            current_shipped_digest: current,
        });
    }
    Ok(pending)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn key(seed: u8) -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed(&[seed; 32])
    }

    fn values(pairs: &[(&str, Value)]) -> BTreeMap<String, Value> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .collect()
    }

    fn applied(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn entry(section: &str, shipped: &Value) -> NotReappliedSection {
        NotReappliedSection {
            section: section.to_owned(),
            operator_digest: section_value_digest(&json!({ "operator": section })).unwrap(),
            shipped_digest: Some(section_value_digest(shipped).unwrap()),
        }
    }

    /// A node whose generation was replaced: `isolation` was the operator's
    /// and now holds the shipped value.
    fn node_with_record(shipped: &Value) -> (tempfile::TempDir, Ed25519SigningKey) {
        let root = tempfile::tempdir().unwrap();
        let node = key(1);
        record_not_reapplied(root.path(), &node, vec![entry("isolation", shipped)]).unwrap();
        (root, node)
    }

    /// What the CLI plans and the handler writes for one signed request.
    fn accept(
        root: &Path,
        node: &Ed25519SigningKey,
        sections: &[&str],
        shipped: &BTreeMap<String, Value>,
    ) -> Result<Vec<ShippedAcceptance>> {
        let record = read_not_reapplied_at(&not_reapplied_path(root), &node.public_key())?;
        let names: Vec<String> = sections.iter().map(|name| (*name).to_owned()).collect();
        let plan = plan_acceptances(record.as_ref(), &names, shipped)?;
        write_acceptances(root, node, &plan, &format!("sha256:{}", "7".repeat(64)))
    }

    fn pending_now(
        root: &Path,
        node: &Ed25519SigningKey,
        installed: &BTreeMap<String, Value>,
        operator: &BTreeSet<String>,
        shipped: &BTreeMap<String, Value>,
    ) -> Vec<String> {
        let record = read_not_reapplied_at(&not_reapplied_path(root), &node.public_key())
            .unwrap()
            .unwrap();
        let acceptances = read_acceptances_at(&acceptances_path(root), &node.public_key()).unwrap();
        pending_sections(
            &record,
            acceptances.as_ref(),
            installed,
            Some(operator),
            shipped,
        )
        .unwrap()
        .into_iter()
        .map(|section| section.section)
        .collect()
    }

    #[test]
    fn a_reset_section_is_pending_until_accepted_at_its_current_shipped_digest() {
        let shipped = json!({ "lane": "enforced" });
        let (root, node) = node_with_record(&shipped);
        let shipped_now = values(&[("isolation", shipped.clone())]);
        let installed = shipped_now.clone();
        let none = applied(&[]);
        assert_eq!(
            pending_now(root.path(), &node, &installed, &none, &shipped_now),
            ["isolation"]
        );

        accept(root.path(), &node, &["isolation"], &shipped_now).unwrap();
        assert!(pending_now(root.path(), &node, &installed, &none, &shipped_now).is_empty());
    }

    #[test]
    fn a_changed_shipped_value_brings_an_accepted_section_back() {
        let shipped = json!({ "lane": "enforced" });
        let (root, node) = node_with_record(&shipped);
        let shipped_now = values(&[("isolation", shipped)]);
        accept(root.path(), &node, &["isolation"], &shipped_now).unwrap();

        let changed = values(&[("isolation", json!({ "lane": "disabled" }))]);
        let none = applied(&[]);
        assert_eq!(
            pending_now(root.path(), &node, &changed, &none, &changed),
            ["isolation"]
        );
        // Accepting the new value clears it again.
        accept(root.path(), &node, &["isolation"], &changed).unwrap();
        assert!(pending_now(root.path(), &node, &changed, &none, &changed).is_empty());
    }

    #[test]
    fn applying_a_value_of_the_operators_own_clears_the_section() {
        let shipped = json!({ "lane": "enforced" });
        let (root, node) = node_with_record(&shipped);
        let shipped_now = values(&[("isolation", shipped)]);
        let reapplied = values(&[("isolation", json!({ "lane": "disabled" }))]);
        assert!(
            pending_now(
                root.path(),
                &node,
                &reapplied,
                &applied(&["isolation"]),
                &shipped_now
            )
            .is_empty()
        );
        // The same body that is not recorded as operator-applied is the
        // shipped profile's, not a re-application.
        assert_eq!(
            pending_now(root.path(), &node, &reapplied, &applied(&[]), &shipped_now),
            ["isolation"]
        );
    }

    #[test]
    fn a_section_outside_the_record_is_refused_with_its_code_and_writes_nothing() {
        let shipped = json!({ "lane": "enforced" });
        let (root, node) = node_with_record(&shipped);
        let shipped_now = values(&[("isolation", shipped), ("launch_trust", json!({}))]);
        let error = accept(
            root.path(),
            &node,
            &["isolation", "launch_trust"],
            &shipped_now,
        )
        .unwrap_err();
        let refusal = SectionNotPendingAcceptance::find(&error).unwrap();
        assert_eq!(refusal.code, CODE_POLICY_SECTION_NOT_PENDING_ACCEPTANCE);
        assert_eq!(refusal.section, "launch_trust");
        assert!(!acceptances_path(root.path()).exists());
    }

    #[test]
    fn a_new_record_of_a_section_discards_its_earlier_acceptance_and_keeps_others() {
        let shipped = json!({ "lane": "enforced" });
        let (root, node) = node_with_record(&shipped);
        record_not_reapplied(root.path(), &node, vec![entry("launch_trust", &json!({}))]).unwrap();
        let shipped_now = values(&[("isolation", shipped.clone()), ("launch_trust", json!({}))]);
        accept(
            root.path(),
            &node,
            &["isolation", "launch_trust"],
            &shipped_now,
        )
        .unwrap();
        record_not_reapplied(root.path(), &node, vec![entry("isolation", &shipped)]).unwrap();
        let none = applied(&[]);
        assert_eq!(
            pending_now(root.path(), &node, &shipped_now, &none, &shipped_now),
            ["isolation"]
        );
        let record = read_not_reapplied_at(&not_reapplied_path(root.path()), &node.public_key())
            .unwrap()
            .unwrap();
        assert_eq!(record.sections.len(), 2);
    }

    #[test]
    fn a_dropped_section_is_accepted_as_absent_and_returns_when_the_profile_ships_it() {
        let root = tempfile::tempdir().unwrap();
        let node = key(1);
        record_not_reapplied(
            root.path(),
            &node,
            vec![NotReappliedSection {
                section: "extra".to_owned(),
                operator_digest: section_value_digest(&json!({ "a": 1 })).unwrap(),
                shipped_digest: None,
            }],
        )
        .unwrap();
        let none = applied(&[]);
        let absent = values(&[]);
        accept(root.path(), &node, &["extra"], &absent).unwrap();
        assert!(pending_now(root.path(), &node, &absent, &none, &absent).is_empty());
        let shipped_later = values(&[("extra", json!({ "b": 2 }))]);
        assert_eq!(
            pending_now(root.path(), &node, &shipped_later, &none, &shipped_later),
            ["extra"]
        );
    }

    #[test]
    fn an_acceptance_names_the_request_that_made_it() {
        let shipped = json!({ "lane": "enforced" });
        let (root, node) = node_with_record(&shipped);
        let shipped_now = values(&[("isolation", shipped)]);
        accept(root.path(), &node, &["isolation"], &shipped_now).unwrap();
        let record = read_acceptances_at(&acceptances_path(root.path()), &node.public_key())
            .unwrap()
            .unwrap();
        assert_eq!(
            record.accepted[0].request_digest,
            format!("sha256:{}", "7".repeat(64))
        );
    }

    #[test]
    fn the_request_arguments_refuse_an_empty_duplicate_or_malformed_set() {
        let one = |section: &str, digest: Option<&str>| AcceptedSection {
            section: section.to_owned(),
            shipped_digest: digest.map(str::to_owned),
        };
        let good = format!("sha256:{}", "a".repeat(64));
        assert!(
            AcceptShippedArguments { sections: vec![] }
                .validate()
                .is_err()
        );
        assert!(
            AcceptShippedArguments {
                sections: vec![one("a", None), one("a", None)]
            }
            .validate()
            .is_err()
        );
        assert!(
            AcceptShippedArguments {
                sections: vec![one("a", Some("nope"))]
            }
            .validate()
            .is_err()
        );
        assert!(
            AcceptShippedArguments {
                sections: vec![one("a", Some(&good)), one("b", None)]
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn a_record_signed_by_another_key_or_altered_is_refused() {
        let shipped = json!({ "lane": "enforced" });
        let (root, node) = node_with_record(&shipped);
        let path = not_reapplied_path(root.path());
        assert!(read_not_reapplied_at(&path, &key(2).public_key()).is_err());
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, text.replace("isolation", "isolatioN")).unwrap();
        assert!(read_not_reapplied_at(&path, &node.public_key()).is_err());
    }
}
