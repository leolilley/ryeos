//! The words a client draws about a signature.
//!
//! Every sentence comes from the node's one signed entry, shipped as
//! `config:ryeos/ui/signature-wording`. This build also carries that file as
//! its starting copy, so a client that has not read the node's entry yet draws
//! the same sentences rather than literals of its own. A sentence the entry
//! does not list reads as its `fallback`, which claims nothing about trust.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The contract a node serves the entry under.
pub const SIGNATURE_WORDING_CONTRACT: &str = "ryeos.ui.signature_wording.v1";

/// The tones an entry may name.
pub const TONES: [&str; 5] = ["none", "good", "warn", "danger", "accent"];

const SHIPPED: &str =
    include_str!("../../../../bundles/ryeos-ui/.ryeos/config/ryeos/ui/signature-wording.yaml");

/// One sentence and the tone it is drawn in. `binds` names the signed record
/// field a `reviewed by` or `approved by` sentence may be drawn on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureSentence {
    pub label: String,
    pub tone: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binds: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureWording {
    pub fallback: SignatureSentence,
    pub signed_by_label: SignatureSentence,
    pub signed_by_key: SignatureSentence,
    pub signed_by_separator: String,
    pub signer_not_trusted: SignatureSentence,
    pub verification_failed: SignatureSentence,
    pub reviewed_by: SignatureSentence,
    pub approved_by: SignatureSentence,
}

impl SignatureWording {
    /// The entry this build shipped with, parsed once.
    pub fn shipped_ref() -> &'static Self {
        static SHIPPED_WORDING: std::sync::OnceLock<SignatureWording> = std::sync::OnceLock::new();
        SHIPPED_WORDING.get_or_init(Self::shipped)
    }

    /// The entry this build shipped with.
    pub fn shipped() -> Self {
        let value: Value = serde_yaml::from_str(SHIPPED).expect("shipped signature wording parses");
        Self::from_config(value).expect("shipped signature wording is valid")
    }

    /// Parse a verified config body. The envelope fields are dropped; any other
    /// unknown field, an empty sentence, a tone outside the closed list, or a
    /// `reviewed by` / `approved by` sentence with no bound record is refused.
    pub fn from_config(mut value: Value) -> Result<Self, String> {
        let Some(object) = value.as_object_mut() else {
            return Err("signature wording is not a mapping".into());
        };
        for envelope in ["category", "version", "description"] {
            object.remove(envelope);
        }
        let wording: Self =
            serde_json::from_value(value).map_err(|error| format!("signature wording: {error}"))?;
        for sentence in wording.sentences() {
            if sentence.label.trim().is_empty() {
                return Err("signature wording has an empty sentence".into());
            }
            if !TONES.contains(&sentence.tone.as_str()) {
                return Err(format!(
                    "signature wording has an unknown tone {}",
                    sentence.tone
                ));
            }
        }
        for bound in [&wording.reviewed_by, &wording.approved_by] {
            if bound
                .binds
                .as_deref()
                .is_none_or(|binds| binds.trim().is_empty())
            {
                return Err(
                    "signature wording has a reviewed or approved sentence with no bound record"
                        .into(),
                );
            }
        }
        if wording.signed_by_separator.is_empty() {
            return Err("signature wording has an empty separator".into());
        }
        Ok(wording)
    }

    fn sentences(&self) -> [&SignatureSentence; 7] {
        [
            &self.fallback,
            &self.signed_by_label,
            &self.signed_by_key,
            &self.signer_not_trusted,
            &self.verification_failed,
            &self.reviewed_by,
            &self.approved_by,
        ]
    }

    /// The line drawn beside a signature: the sentence for a labelled or an
    /// unlabelled key, then the authored parts after the separator.
    pub fn signed_by_line(&self, label: Option<&str>, fingerprint: &str, text: &str) -> String {
        let signed = match label {
            Some(label) => fill(
                &self.signed_by_label.label,
                &[("label", label), ("fingerprint", fingerprint)],
            ),
            None => fill(&self.signed_by_key.label, &[("fingerprint", fingerprint)]),
        };
        if text.is_empty() {
            signed
        } else {
            format!("{signed}{}{text}", self.signed_by_separator)
        }
    }

    /// The refusal drawn for a signer the node does not list as trusted.
    pub fn signer_not_trusted_line(&self, fingerprint: &str) -> String {
        fill(
            &self.signer_not_trusted.label,
            &[("fingerprint", fingerprint)],
        )
    }

    /// The sentence for a failed check, naming the check's own reason code.
    pub fn verification_failed_line(&self, reason: &str) -> String {
        fill(&self.verification_failed.label, &[("reason", reason)])
    }
}

impl Default for SignatureWording {
    fn default() -> Self {
        Self::shipped()
    }
}

/// Replace each `{name}` with its value.
fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let mut out = template.to_owned();
    for (name, value) in values {
        out = out.replace(&format!("{{{name}}}"), value);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_entry_parses_and_words_a_labelled_signer() {
        let wording = SignatureWording::shipped();
        assert_eq!(
            wording.signed_by_line(Some("ops"), "01234567", ""),
            "signed by a key this node labels ops (01234567)"
        );
        assert_eq!(
            wording.signed_by_line(None, "01234567", "Mon"),
            "signed by key 01234567 · Mon"
        );
    }

    #[test]
    fn an_empty_sentence_a_bad_tone_or_an_unbound_review_is_refused() {
        let mut base = serde_yaml::from_str::<Value>(SHIPPED).unwrap();
        base["fallback"]["label"] = Value::from(" ");
        assert!(SignatureWording::from_config(base).is_err());
        let mut base = serde_yaml::from_str::<Value>(SHIPPED).unwrap();
        base["signer_not_trusted"]["tone"] = Value::from("loud");
        assert!(SignatureWording::from_config(base).is_err());
        let mut base = serde_yaml::from_str::<Value>(SHIPPED).unwrap();
        base["approved_by"].as_object_mut().unwrap().remove("binds");
        assert!(SignatureWording::from_config(base).is_err());
    }

    #[test]
    fn a_changed_entry_changes_the_refusal_and_signed_by_sentences_it_draws() {
        let shipped = SignatureWording::shipped();
        let mut changed = serde_yaml::from_str::<Value>(SHIPPED).unwrap();
        changed["signer_not_trusted"]["label"] =
            Value::from("key {fingerprint} is not on this node's list");
        changed["verification_failed"]["label"] = Value::from("the check refused: {reason}");
        changed["signed_by_key"]["label"] = Value::from("signed with key {fingerprint}");
        let changed = SignatureWording::from_config(changed).unwrap();
        assert_ne!(
            changed.signer_not_trusted_line("0123"),
            shipped.signer_not_trusted_line("0123")
        );
        assert_eq!(
            changed.signer_not_trusted_line("0123"),
            "key 0123 is not on this node's list"
        );
        assert_eq!(
            changed.verification_failed_line("signer_revoked"),
            "the check refused: signer_revoked"
        );
        assert_eq!(
            changed.signed_by_line(None, "0123", ""),
            "signed with key 0123"
        );
    }
}
