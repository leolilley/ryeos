//! The node-signed record of whether the enforced isolation validators have
//! run against the adapter and AppArmor profile now in place.
//!
//! When enforced isolation cannot resolve a backend because the host's
//! AppArmor restriction withholds user namespaces, initialization skips the
//! validators that need an enforced subprocess and records `unvalidated`. A
//! later start whose backend resolves runs them before it is ready, and only a
//! start whose validators passed records `validated`.
//!
//! The record is signed by the node key and bound to the adapter digest and
//! the profile file's digest. It is read bounded and without following links.
//! An absent, unsigned, unparsable, wrongly signed or differently bound record
//! is never an error: it means unvalidated, so the validators run. Nothing
//! reads a `validated` status without its signature and both digests.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// Schema of the signed validation record.
pub const ISOLATION_VALIDATION_SCHEMA: &str = "ryeos.node.isolation-validation/v1";
const RECORD_FILE: &str = "isolation-validation.json";
const MAX_RECORD_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationStatus {
    Validated,
    Unvalidated,
}

/// What the validators were run against. `None` for a digest that could not
/// be determined, such as the profile file on a host without AppArmor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationBinding {
    pub adapter_sha256: Option<String>,
    pub profile_file_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolationValidationRecord {
    pub schema: String,
    pub node_fingerprint: String,
    pub status: ValidationStatus,
    pub binding: ValidationBinding,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedIsolationValidation {
    pub record: IsolationValidationRecord,
    pub digest: String,
    pub signer: String,
    pub signature: String,
}

fn signed_message(digest: &str) -> String {
    format!("{ISOLATION_VALIDATION_SCHEMA}\n{digest}")
}

impl IsolationValidationRecord {
    pub fn new(
        node_fingerprint: &str,
        status: ValidationStatus,
        binding: ValidationBinding,
    ) -> Self {
        Self {
            schema: ISOLATION_VALIDATION_SCHEMA.to_owned(),
            node_fingerprint: node_fingerprint.to_owned(),
            status,
            binding,
        }
    }

    fn digest(&self) -> Result<String> {
        let canonical = lillux::canonical_json(&serde_json::to_value(self)?)
            .context("canonicalize isolation validation record")?;
        Ok(format!(
            "sha256:{}",
            lillux::sha256_hex(canonical.as_bytes())
        ))
    }

    pub fn sign(
        self,
        signing_key: &lillux::crypto::SigningKey,
    ) -> Result<SignedIsolationValidation> {
        use lillux::crypto::Signer as _;
        let digest = self.digest()?;
        let signature = signing_key.sign(signed_message(&digest).as_bytes());
        Ok(SignedIsolationValidation {
            signer: format!("fp:{}", self.node_fingerprint),
            record: self,
            digest,
            signature: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
        })
    }
}

impl SignedIsolationValidation {
    pub fn path(app_root: &Path) -> PathBuf {
        ryeos_engine::roots::RuntimeRoot::new(app_root.to_path_buf())
            .state()
            .join(RECORD_FILE)
    }

    pub fn write(&self, app_root: &Path) -> Result<PathBuf> {
        let path = Self::path(app_root);
        lillux::atomic_fs::atomic_write(&path, &serde_json::to_vec_pretty(self)?)
            .with_context(|| format!("write isolation validation record {}", path.display()))?;
        Ok(path)
    }

    /// Verify the signature and digest of this record against the node's
    /// public identity. `Err` is any reason it cannot be trusted.
    fn verify(&self, app_root: &Path) -> Result<()> {
        anyhow::ensure!(
            self.record.schema == ISOLATION_VALIDATION_SCHEMA,
            "isolation validation record has another schema"
        );
        anyhow::ensure!(
            self.record.digest()? == self.digest,
            "isolation validation record digest does not match its content"
        );
        let identity_path = app_root
            .join(ryeos_engine::AI_DIR)
            .join("node/identity/public-identity.json");
        let identity: ryeos_node_runtime::identity::PublicIdentityDoc = serde_json::from_slice(
            &lillux::read_regular_file_bounded_no_follow(&identity_path, 64 * 1024)
                .with_context(|| format!("read {}", identity_path.display()))?,
        )?;
        let fingerprint = identity.verified_fingerprint()?;
        anyhow::ensure!(
            fingerprint == self.record.node_fingerprint
                && self.signer == format!("fp:{fingerprint}"),
            "isolation validation record was not signed by this node"
        );
        let key_bytes: [u8; 32] = base64::engine::general_purpose::STANDARD
            .decode(
                identity
                    .signing_key
                    .strip_prefix("ed25519:")
                    .context("public node identity requires an ed25519 key")?,
            )?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid public node key length"))?;
        let key = lillux::crypto::VerifyingKey::from_bytes(&key_bytes)?;
        anyhow::ensure!(
            lillux::signature::verify_signature(
                &signed_message(&self.digest),
                &self.signature,
                &key
            ),
            "isolation validation record signature is invalid"
        );
        Ok(())
    }

    /// What the record file says. Never an error: nothing that is wrong with
    /// this file may stop a start.
    pub fn read_state(app_root: &Path) -> RecordState {
        let path = Self::path(app_root);
        if matches!(
            std::fs::symlink_metadata(&path),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        ) {
            return RecordState::Absent;
        }
        let trusted = (|| {
            let bytes =
                lillux::read_regular_file_bounded_no_follow(&path, MAX_RECORD_BYTES).ok()?;
            let signed: Self = serde_json::from_slice(&bytes).ok()?;
            signed.verify(app_root).ok()?;
            Some(signed.record)
        })();
        match trusted {
            Some(record) => RecordState::Trusted(record),
            None => RecordState::Untrusted,
        }
    }

    /// The trusted record, or `None` for any other state.
    pub fn read_trusted(app_root: &Path) -> Option<IsolationValidationRecord> {
        match Self::read_state(app_root) {
            RecordState::Trusted(record) => Some(record),
            RecordState::Absent | RecordState::Untrusted => None,
        }
    }
}

/// The record file as a start finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordState {
    /// No record: deleted, or written before this release. Read as
    /// unvalidated.
    Absent,
    /// A record that is unreadable, oversized, unsigned, wrongly signed,
    /// hand-edited or of another schema. It is never believed.
    Untrusted,
    Trusted(IsolationValidationRecord),
}

/// What a start did about the enforced validators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartValidation {
    /// Isolation is not enforced.
    NotNeeded,
    /// The backend refuses launches: recorded unvalidated, no validator ran.
    RecordedUnvalidated,
    /// A trusted validated record bound to exactly what is in place.
    Skipped,
    /// The validators ran and passed; recorded validated.
    Validated,
}

/// Decide and perform what a start does about the enforced validators. The
/// start runs it once, after the isolation runtime is resolved and before the
/// node is ready; no launch is admitted before it returns, and a validator
/// failure is its error, which refuses the start. Nothing else calls it, so
/// nothing changes under a running node.
///
/// - A refusing backend records unvalidated and runs nothing: a start that
///   comes up refusing resets the record, so an unloaded profile that is
///   loaded again validates anew.
/// - Only a trusted validated record bound to exactly this adapter and
///   profile file skips the validators. An absent record, an untrusted one,
///   an unvalidated one, or one bound to other digests runs them, and records
///   validated only after they pass. Every init writes a record, so an absent
///   one is a deleted or pre-existing one, never a skip.
pub fn settle_at_start(
    refusing: bool,
    enforced: bool,
    state: RecordState,
    current: &ValidationBinding,
    run_validators: &mut dyn FnMut() -> Result<()>,
    record: &mut dyn FnMut(ValidationStatus, &ValidationBinding) -> Result<()>,
) -> Result<StartValidation> {
    if refusing {
        record(ValidationStatus::Unvalidated, current)?;
        return Ok(StartValidation::RecordedUnvalidated);
    }
    if !enforced {
        return Ok(StartValidation::NotNeeded);
    }
    if let RecordState::Trusted(trusted) = &state
        && validators_may_be_skipped(Some(trusted), current)
    {
        return Ok(StartValidation::Skipped);
    }
    run_validators().context(
        "the enforced isolation validators failed, so this start is refused; the node stays \
         unvalidated",
    )?;
    record(ValidationStatus::Validated, current)?;
    Ok(StartValidation::Validated)
}

/// Run the validators of every installed bundle in `plan` under `isolation`:
/// the same verification initialization runs, now that the backend resolves.
pub fn run_installed_validators(
    app_root: &Path,
    plan: &ryeos_bundle::plan::BundlePlan,
    isolation: &std::sync::Arc<ryeos_engine::isolation::IsolationRuntime>,
) -> Result<()> {
    let parse_results = std::sync::Arc::new(ryeos_engine::parsers::ParseResultCache::default());
    for job in &plan.verification_jobs {
        ryeos_bundle::preflight::preflight_verify_bundle_in_context_with_parse_results(
            &job.subject_root,
            &job.dependency_roots,
            app_root,
            std::sync::Arc::clone(isolation),
            &parse_results,
        )
        .with_context(|| format!("verify {} against its pinned publisher key", job.subject))?;
    }
    Ok(())
}

/// The start-time settlement over the real runtime and node key.
pub fn settle_start_with_runtime(
    app_root: &Path,
    plan: &ryeos_bundle::plan::BundlePlan,
    isolation: &std::sync::Arc<ryeos_engine::isolation::IsolationRuntime>,
    signing_key: &lillux::crypto::SigningKey,
    node_fingerprint: &str,
) -> Result<StartValidation> {
    let current = current_binding(app_root);
    settle_at_start(
        isolation.refusing().is_some(),
        isolation.is_enforced(),
        SignedIsolationValidation::read_state(app_root),
        &current,
        &mut || run_installed_validators(app_root, plan, isolation),
        &mut |status, binding| {
            IsolationValidationRecord::new(node_fingerprint, status, binding.clone())
                .sign(signing_key)?
                .write(app_root)
                .map(drop)
        },
    )
}

/// Whether the validators may be skipped: the record is trusted, says
/// validated, and was bound to exactly this adapter and profile file.
pub fn validators_may_be_skipped(
    record: Option<&IsolationValidationRecord>,
    current: &ValidationBinding,
) -> bool {
    matches!(
        record,
        Some(record)
            if record.status == ValidationStatus::Validated && &record.binding == current
    )
}

/// The digests the validators would be bound to now: the installed signed
/// adapter's, and the AppArmor profile file's for this node's association.
pub fn current_binding(app_root: &Path) -> ValidationBinding {
    ValidationBinding {
        adapter_sha256: crate::supervision::installed_isolation_adapter_sha256(app_root).ok(),
        profile_file_sha256: crate::supervision::userns_profile_file_sha256(app_root)
            .ok()
            .flatten(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(adapter: &str, profile: Option<&str>) -> ValidationBinding {
        ValidationBinding {
            adapter_sha256: Some(adapter.to_owned()),
            profile_file_sha256: profile.map(str::to_owned),
        }
    }

    fn record(status: ValidationStatus, binding: ValidationBinding) -> IsolationValidationRecord {
        IsolationValidationRecord::new("fp-test", status, binding)
    }

    #[test]
    fn only_a_validated_record_with_the_same_binding_skips_the_validators() {
        let bound = binding("aa", Some("pp"));
        let validated = record(ValidationStatus::Validated, bound.clone());
        assert!(validators_may_be_skipped(Some(&validated), &bound));
        // Absent, unvalidated, or any changed digest runs the validators.
        assert!(!validators_may_be_skipped(None, &bound));
        let unvalidated = record(ValidationStatus::Unvalidated, bound.clone());
        assert!(!validators_may_be_skipped(Some(&unvalidated), &bound));
        assert!(!validators_may_be_skipped(
            Some(&validated),
            &binding("bb", Some("pp"))
        ));
        assert!(!validators_may_be_skipped(
            Some(&validated),
            &binding("aa", Some("qq"))
        ));
        // An unloaded and reloaded profile is a changed binding only through
        // its file; a start that came up refusing rewrote the record as
        // unvalidated, so the reload validates again.
        assert!(!validators_may_be_skipped(
            Some(&validated),
            &binding("aa", None)
        ));
    }

    #[test]
    fn the_digest_covers_status_and_binding() {
        let bound = binding("aa", Some("pp"));
        let a = record(ValidationStatus::Validated, bound.clone())
            .digest()
            .unwrap();
        let b = record(ValidationStatus::Unvalidated, bound)
            .digest()
            .unwrap();
        let c = record(ValidationStatus::Validated, binding("aa", Some("qq")))
            .digest()
            .unwrap();
        assert!(a != b && a != c && b != c);
    }

    #[test]
    fn the_record_refuses_unknown_fields_and_a_foreign_schema() {
        let json = serde_json::json!({
            "record": {
                "schema": ISOLATION_VALIDATION_SCHEMA,
                "node_fingerprint": "fp",
                "status": "validated",
                "binding": {"adapter_sha256": "aa", "profile_file_sha256": null},
                "extra": 1
            },
            "digest": "d", "signer": "s", "signature": "x"
        });
        assert!(serde_json::from_value::<SignedIsolationValidation>(json).is_err());
    }

    fn app_root_with_record(bytes: &[u8]) -> tempfile::TempDir {
        let app_root = tempfile::tempdir().unwrap();
        let path = SignedIsolationValidation::path(app_root.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
        app_root
    }

    #[test]
    fn a_hand_edited_or_unsigned_or_broken_record_is_never_trusted() {
        let bound = binding("aa", Some("pp"));
        let unsigned = SignedIsolationValidation {
            record: record(ValidationStatus::Validated, bound.clone()),
            digest: record(ValidationStatus::Validated, bound).digest().unwrap(),
            signer: "fp:fp-test".to_owned(),
            signature: String::new(),
        };
        for bytes in [
            serde_json::to_vec(&unsigned).unwrap(),
            b"not json".to_vec(),
            vec![b' '; (MAX_RECORD_BYTES + 1) as usize],
            Vec::new(),
        ] {
            let app_root = app_root_with_record(&bytes);
            assert!(
                SignedIsolationValidation::read_trusted(app_root.path()).is_none(),
                "{} bytes",
                bytes.len()
            );
        }
        // An absent record is unvalidated too, and is not an error.
        let empty = tempfile::tempdir().unwrap();
        assert!(SignedIsolationValidation::read_trusted(empty.path()).is_none());
    }

    #[derive(Default)]
    struct Log(std::cell::RefCell<Vec<String>>);

    impl Log {
        fn push(&self, line: impl Into<String>) {
            self.0.borrow_mut().push(line.into());
        }
        fn lines(&self) -> Vec<String> {
            self.0.borrow().clone()
        }
    }

    fn run_start(
        refusing: bool,
        enforced: bool,
        state: RecordState,
        current: &ValidationBinding,
        validators_pass: bool,
        log: &Log,
    ) -> Result<StartValidation> {
        settle_at_start(
            refusing,
            enforced,
            state,
            current,
            &mut || {
                log.push("validators");
                if validators_pass {
                    Ok(())
                } else {
                    anyhow::bail!("a validator refused")
                }
            },
            &mut |status, _| {
                log.push(format!("record {status:?}"));
                Ok(())
            },
        )
    }

    fn trusted(status: ValidationStatus, binding: &ValidationBinding) -> RecordState {
        RecordState::Trusted(record(status, binding.clone()))
    }

    #[test]
    fn validators_run_before_anything_is_recorded_validated() {
        let bound = binding("aa", Some("pp"));
        let log = Log::default();
        let outcome = run_start(
            false,
            true,
            trusted(ValidationStatus::Unvalidated, &bound),
            &bound,
            true,
            &log,
        )
        .unwrap();
        assert_eq!(outcome, StartValidation::Validated);
        assert_eq!(log.lines(), ["validators", "record Validated"]);
    }

    #[test]
    fn a_validator_failure_refuses_the_start_and_records_nothing() {
        let bound = binding("aa", Some("pp"));
        let log = Log::default();
        let error = run_start(
            false,
            true,
            trusted(ValidationStatus::Unvalidated, &bound),
            &bound,
            false,
            &log,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("a validator refused"));
        assert_eq!(log.lines(), ["validators"]);
    }

    #[test]
    fn a_valid_record_skips_and_a_changed_or_untrusted_one_validates() {
        let bound = binding("aa", Some("pp"));
        let skip_log = Log::default();
        assert_eq!(
            run_start(
                false,
                true,
                trusted(ValidationStatus::Validated, &bound),
                &bound,
                true,
                &skip_log
            )
            .unwrap(),
            StartValidation::Skipped
        );
        assert!(skip_log.lines().is_empty());
        for (name, state, current) in [
            (
                "adapter changed",
                trusted(ValidationStatus::Validated, &bound),
                binding("bb", Some("pp")),
            ),
            (
                "profile changed",
                trusted(ValidationStatus::Validated, &bound),
                binding("aa", Some("qq")),
            ),
            (
                "hand-edited or unsigned",
                RecordState::Untrusted,
                bound.clone(),
            ),
        ] {
            let log = Log::default();
            assert_eq!(
                run_start(false, true, state, &current, true, &log).unwrap(),
                StartValidation::Validated,
                "{name}"
            );
            assert_eq!(log.lines(), ["validators", "record Validated"], "{name}");
        }
    }

    #[test]
    fn unload_then_refusing_then_reload_validates_again() {
        let bound = binding("aa", Some("pp"));
        // Start 1: validated and in place.
        let log = Log::default();
        assert_eq!(
            run_start(
                false,
                true,
                trusted(ValidationStatus::Validated, &bound),
                &bound,
                true,
                &log
            )
            .unwrap(),
            StartValidation::Skipped
        );
        // Start 2: the profile was unloaded, so the backend refuses. The
        // record is reset to unvalidated and no validator runs.
        let log = Log::default();
        assert_eq!(
            run_start(
                true,
                true,
                trusted(ValidationStatus::Validated, &bound),
                &bound,
                true,
                &log
            )
            .unwrap(),
            StartValidation::RecordedUnvalidated
        );
        assert_eq!(log.lines(), ["record Unvalidated"]);
        // Start 3: loaded again. The record says unvalidated even though the
        // digests are unchanged, so the validators run.
        let log = Log::default();
        assert_eq!(
            run_start(
                false,
                true,
                trusted(ValidationStatus::Unvalidated, &bound),
                &bound,
                true,
                &log
            )
            .unwrap(),
            StartValidation::Validated
        );
        assert_eq!(log.lines(), ["validators", "record Validated"]);
    }

    #[test]
    fn nothing_runs_when_isolation_is_off() {
        let bound = binding("aa", Some("pp"));
        let log = Log::default();
        assert_eq!(
            run_start(false, false, RecordState::Untrusted, &bound, true, &log).unwrap(),
            StartValidation::NotNeeded
        );
        assert!(log.lines().is_empty());
    }

    #[test]
    fn a_deleted_record_after_a_deferring_init_runs_the_validators() {
        // The deferring init wrote a trusted unvalidated record; the node
        // account deletes it. The next resolving start finds none and must
        // validate, never skip.
        let bound = binding("aa", Some("pp"));
        let log = Log::default();
        assert_eq!(
            run_start(false, true, RecordState::Absent, &bound, true, &log).unwrap(),
            StartValidation::Validated
        );
        assert_eq!(log.lines(), ["validators", "record Validated"]);
    }

    #[test]
    fn a_normal_inits_validated_record_lets_the_next_start_skip() {
        let bound = binding("aa", Some("pp"));
        let log = Log::default();
        assert_eq!(
            run_start(
                false,
                true,
                trusted(ValidationStatus::Validated, &bound),
                &bound,
                true,
                &log
            )
            .unwrap(),
            StartValidation::Skipped
        );
        assert!(log.lines().is_empty());
    }
}
