//! Verified remote CAS import.
//!
//! This is the substrate path for turning remote admission evidence into local
//! mirrored CAS state: verify the remote attestation, fetch the admitted object
//! closure, stage every entry with attribution, then promote the verified set
//! to `mirrored`.

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::{Context, Result};
use base64::Engine as _;
use serde_json::Value;

use crate::remote::client::{
    AdmissionAttestationRemoteRecord, NodeAdmittedObjectsClosureRequestOptions, RemoteClient,
};
use ryeos_app::state::AppState;
use ryeos_state::object_closure::ObjectClosureLimits;
use ryeos_state::sync::{ExportPayload, ImportAttribution, SyncEntry};
use ryeos_state::{
    CasEntryKind, CasEntryState, FinishSyncJobAttempt, NewSyncJob, NewSyncJobAttempt,
    SyncJobAttemptState, SyncJobState, SyncJobUpdate,
};

#[derive(Debug, Clone)]
pub struct VerifiedRemoteImportRequest {
    pub subject_hash: String,
    pub policy: String,
    pub expected_issuer: String,
    pub expected_key: lillux::crypto::PublicKey,
    pub expected_attestation_hash: Option<String>,
    pub source_peer: Option<String>,
    pub job_id: Option<String>,
    pub closure_options: NodeAdmittedObjectsClosureRequestOptions,
}

#[derive(Debug, Clone)]
pub struct VerifiedRemoteImportResult {
    pub subject_hash: String,
    pub policy: String,
    pub attestation_hash: String,
    pub imported: usize,
    pub already_present: usize,
    pub bytes_written: usize,
    pub mirrored_objects: usize,
    pub mirrored_blobs: usize,
}

#[derive(Debug, Clone)]
pub struct VerifiedRemoteImportJobResult {
    pub job_id: String,
    pub attempt_id: String,
    pub import: VerifiedRemoteImportResult,
}

/// Require every large-object dependency advertised by a CAS closure to be
/// present under this node's own pinned large-object authority.
///
/// CAS/object sync deliberately does not copy this distinct storage tier.
/// Worker placement uses the returned hashes as local realization
/// requirements, then normal capsule admission checks each sidecar against
/// the signed external-content manifest before any process can run.
pub fn require_local_large_object_dependencies(state: &AppState, hashes: &[String]) -> Result<()> {
    let unique = hashes.iter().map(String::as_str).collect::<BTreeSet<_>>();
    state.state_store.with_state_db(|db| {
        let authority = db.pinned_authority()?;
        let store = authority.large_object_store()?;
        for hash in unique {
            let size = store.object_size(hash)?.ok_or_else(|| {
                anyhow::anyhow!(
                    "required large-object realization {hash} is not resident on this node"
                )
            })?;
            let sidecar = store.sidecar(hash)?.ok_or_else(|| {
                anyhow::anyhow!(
                    "required large-object realization {hash} has no integrity sidecar"
                )
            })?;
            if sidecar.size != size {
                anyhow::bail!(
                    "required large-object realization {hash} size contradicts its integrity sidecar"
                );
            }
            store.verify_resident_object(hash, size)?;
        }
        Ok(())
    })
}

pub async fn import_admitted_root_with_job(
    state: &Arc<AppState>,
    client: &RemoteClient,
    mut req: VerifiedRemoteImportRequest,
) -> Result<VerifiedRemoteImportJobResult> {
    let job_id = format!("remote-import:{}", uuid::Uuid::new_v4());
    let attempt_id = format!("remote-import-attempt:{}", uuid::Uuid::new_v4());
    let peer = req
        .source_peer
        .clone()
        .unwrap_or_else(|| client.base_url().to_string());
    state.state_store.with_state_db(|db| {
        db.create_sync_job(&NewSyncJob {
            job_id: job_id.clone(),
            operation_type: "remote_import_admitted_root".to_string(),
            operation: serde_json::json!({
                "schema": 1,
                "operation_type": "remote_import_admitted_root",
                "subject_hash": req.subject_hash,
                "policy": req.policy,
                "expected_issuer": req.expected_issuer,
                "expected_attestation_hash": req.expected_attestation_hash,
                "source_peer": peer,
            }),
            peer: Some(peer.clone()),
            roots: vec![req.subject_hash.clone()],
            heads: Vec::new(),
            max_attempts: 1,
        })?;
        db.create_sync_job_attempt(&NewSyncJobAttempt {
            attempt_id: attempt_id.clone(),
            job_id: job_id.clone(),
            worker_id: Some("remote-import".to_string()),
            phase: "verifying_admission".to_string(),
        })?;
        db.update_sync_job(
            &job_id,
            &SyncJobUpdate {
                state: SyncJobState::Running,
                phase: "verifying_admission".to_string(),
                roots: Some(vec![req.subject_hash.clone()]),
                heads: None,
                uploaded_hashes: Vec::new(),
                fetched_hashes: Vec::new(),
                last_error: None,
                result: None,
            },
        )?;
        Ok(())
    })?;

    req.job_id = Some(job_id.clone());
    req.source_peer = Some(peer);
    match import_admitted_root(state, client, req).await {
        Ok(import) => {
            let result_json = serde_json::json!({
                "subject_hash": import.subject_hash,
                "policy": import.policy,
                "attestation_hash": import.attestation_hash,
                "imported": import.imported,
                "already_present": import.already_present,
                "bytes_written": import.bytes_written,
                "mirrored_objects": import.mirrored_objects,
                "mirrored_blobs": import.mirrored_blobs,
            });
            state.state_store.with_state_db(|db| {
                db.finish_sync_job_attempt_and_update_job(
                    &attempt_id,
                    &FinishSyncJobAttempt {
                        state: SyncJobAttemptState::Completed,
                        phase: "completed".to_string(),
                        error: None,
                        result: Some(result_json.clone()),
                    },
                    &job_id,
                    &SyncJobUpdate {
                        state: SyncJobState::Completed,
                        phase: "completed".to_string(),
                        roots: None,
                        heads: Some(vec![import.attestation_hash.clone()]),
                        uploaded_hashes: Vec::new(),
                        fetched_hashes: vec![
                            import.subject_hash.clone(),
                            import.attestation_hash.clone(),
                        ],
                        last_error: None,
                        result: Some(result_json),
                    },
                )
            })?;
            Ok(VerifiedRemoteImportJobResult {
                job_id,
                attempt_id,
                import,
            })
        }
        Err(err) => {
            let message = format!("{err:#}");
            let _ = state.state_store.with_state_db(|db| {
                db.finish_sync_job_attempt_and_update_job(
                    &attempt_id,
                    &FinishSyncJobAttempt {
                        state: SyncJobAttemptState::Failed,
                        phase: "failed".to_string(),
                        error: Some(message.clone()),
                        result: None,
                    },
                    &job_id,
                    &SyncJobUpdate {
                        state: SyncJobState::Failed,
                        phase: "failed".to_string(),
                        roots: None,
                        heads: None,
                        uploaded_hashes: Vec::new(),
                        fetched_hashes: Vec::new(),
                        last_error: Some(message),
                        result: None,
                    },
                )
            });
            Err(err)
        }
    }
}

pub async fn import_admitted_root(
    state: &Arc<AppState>,
    client: &RemoteClient,
    req: VerifiedRemoteImportRequest,
) -> Result<VerifiedRemoteImportResult> {
    if !is_canonical_hash(&req.subject_hash) {
        anyhow::bail!("invalid remote import subject hash: {}", req.subject_hash);
    }
    if req.policy.is_empty() {
        anyhow::bail!("remote import policy must not be empty");
    }
    if req.expected_issuer.is_empty() {
        anyhow::bail!("remote import expected issuer must not be empty");
    }
    if let Some(expected_attestation_hash) = req.expected_attestation_hash.as_deref()
        && !is_canonical_hash(expected_attestation_hash)
    {
        anyhow::bail!(
            "invalid remote import expected attestation hash: {}",
            expected_attestation_hash
        );
    }

    let attestations = client
        .admission_attestations_for_subject(&req.subject_hash, Some(&req.policy))
        .await?;
    let attestation = attestations
        .attestations
        .iter()
        .find(|record| {
            record.state == "accepted"
                && record.claim == "accepted"
                && record.issuer == req.expected_issuer
                && req
                    .expected_attestation_hash
                    .as_deref()
                    .is_none_or(|expected| record.attestation_hash == expected)
        })
        .ok_or_else(|| {
            anyhow::anyhow!(
                "remote returned no accepted admission attestation for {} under {} from {} matching selected head",
                req.subject_hash,
                req.policy,
                req.expected_issuer
            )
        })?;
    verify_remote_attestation_record(
        attestation,
        &req.subject_hash,
        &req.policy,
        &req.expected_issuer,
        &req.expected_key,
    )?;

    let closure_options = req.closure_options.clone();
    let attestation_entry = attestation_sync_entry(attestation)?;
    let fetch_options = closure_options.reserving_supplemental_entry(&attestation_entry)?;
    let closure = client
        .objects_closure_get(
            &crate::objects_read_scope::ReadRoot::AdmittedSubject {
                subject_hash: req.subject_hash.clone(),
            },
            std::slice::from_ref(&req.subject_hash),
            fetch_options,
        )
        .await?;
    let mut payload = closure_response_to_export_payload(
        &format!("remote-admission:{}", req.subject_hash),
        &req.subject_hash,
        &closure.entries,
    )?;
    if !payload
        .entries
        .iter()
        .any(|entry| !entry.is_blob && entry.hash == req.subject_hash)
    {
        anyhow::bail!(
            "remote closure did not include admitted subject root object {}",
            req.subject_hash
        );
    }
    append_admitted_supplemental_entry(&mut payload, attestation_entry, closure_options.limits())?;

    let attribution = ImportAttribution {
        source_principal: Some(req.expected_issuer.clone()),
        source_peer: req.source_peer.clone(),
        job_id: req.job_id.clone(),
    };
    let authority = state
        .state_store
        .with_state_db(|db| db.pinned_authority())?;
    let cas_guard = authority.acquire_shared_guard()?;
    let cas = authority.cas_store()?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|e| anyhow::anyhow!("cannot acquire CAS write permit: {e:#}"))?;
    let import = state.state_store.with_state_db(|db| {
        ryeos_state::sync::import_objects_staged(db, &payload, &attribution, &cas_guard)
    })?;
    if import.hash_mismatches != 0 {
        anyhow::bail!(
            "remote import encountered {} hash mismatch(es)",
            import.hash_mismatches
        );
    }
    verify_local_imported_closure(&cas, &req.subject_hash, &closure_options)?;

    let object_hashes = payload
        .entries
        .iter()
        .filter(|entry| !entry.is_blob)
        .map(|entry| entry.hash.clone())
        .collect::<Vec<_>>();
    let blob_hashes = payload
        .entries
        .iter()
        .filter(|entry| entry.is_blob)
        .map(|entry| entry.hash.clone())
        .collect::<Vec<_>>();
    state.state_store.with_state_db(|db| {
        for hash in &object_hashes {
            db.set_cas_entry_state(CasEntryKind::Object, hash, CasEntryState::Mirrored)?;
        }
        for hash in &blob_hashes {
            db.set_cas_entry_state(CasEntryKind::Blob, hash, CasEntryState::Mirrored)?;
        }
        Ok(())
    })?;

    Ok(VerifiedRemoteImportResult {
        subject_hash: req.subject_hash,
        policy: req.policy,
        attestation_hash: attestation.attestation_hash.clone(),
        imported: import.imported,
        already_present: import.already_present,
        bytes_written: import.bytes_written,
        mirrored_objects: object_hashes.len(),
        mirrored_blobs: blob_hashes.len(),
    })
}

fn verify_local_imported_closure(
    cas: &lillux::CasStore,
    subject_hash: &str,
    options: &NodeAdmittedObjectsClosureRequestOptions,
) -> Result<()> {
    let admitted = options.limits();
    let limits = ObjectClosureLimits {
        max_objects: admitted.max_objects,
        max_blobs: admitted.max_blobs,
        max_object_bytes: admitted.max_object_bytes,
        max_total_object_bytes: admitted.max_total_object_bytes,
        max_blob_bytes: admitted.max_blob_bytes,
        max_total_blob_bytes: admitted.max_total_blob_bytes,
        max_links_per_object: admitted.max_links_per_object,
    };
    let report = ryeos_state::object_closure::collect_object_closure_with_cas_and_limits(
        cas,
        [subject_hash.to_string()],
        limits,
    )?;
    if !report.is_complete() {
        anyhow::bail!(
            "imported remote closure is incomplete after local verification: missing_objects={}, missing_blobs={}, malformed_objects={}, unsupported_objects={}",
            report.missing_objects.len(),
            report.missing_blobs.len(),
            report.malformed_objects.len(),
            report.unsupported_objects.len(),
        );
    }
    if report.blob_hashes.len() > admitted.max_blobs {
        anyhow::bail!(
            "imported remote closure exceeds max_blobs after local verification: {} > {}",
            report.blob_hashes.len(),
            admitted.max_blobs,
        );
    }
    Ok(())
}

pub fn verify_remote_attestation_record(
    record: &AdmissionAttestationRemoteRecord,
    subject_hash: &str,
    policy: &str,
    expected_issuer: &str,
    expected_key: &lillux::crypto::PublicKey,
) -> Result<ryeos_state::Attestation> {
    if record.subject_hash != subject_hash || record.policy != policy {
        anyhow::bail!("remote admission attestation does not match requested subject/policy");
    }
    if record.claim != "accepted" || record.state != "accepted" {
        anyhow::bail!("remote admission attestation is not accepted");
    }
    if record.issuer != expected_issuer {
        anyhow::bail!(
            "remote admission attestation issuer mismatch: expected {}, got {}",
            expected_issuer,
            record.issuer
        );
    }
    let canonical = lillux::canonical_json(&record.attestation)?;
    let actual = lillux::sha256_hex(canonical.as_bytes());
    if actual != record.attestation_hash {
        anyhow::bail!(
            "remote admission attestation hash mismatch: expected {}, got {}",
            record.attestation_hash,
            actual
        );
    }
    let attestation = ryeos_state::Attestation::from_value(&record.attestation)?;
    if attestation.subject_hash != record.subject_hash
        || attestation.policy != record.policy
        || attestation.claim != record.claim
        || attestation.issuer != record.issuer
        || attestation.issued_at != record.issued_at
        || attestation.expires_at != record.expires_at
    {
        anyhow::bail!("remote admission attestation object does not match index row");
    }
    attestation.verify_with_key(expected_key)?;
    Ok(attestation)
}

/// Convert one already shape-validated remote closure response into RyeOS's
/// ordinary sync payload while retaining the caller's exact chain coordinate.
///
/// This helper is deliberately authority-neutral: it verifies every encoded
/// entry digest, but it does not publish a head or decide whether the named
/// root is an admission subject, an execution chain, or another typed object.
/// The importing authority performs that decision after staging.
pub fn closure_response_to_export_payload(
    chain_root_id: &str,
    chain_head_hash: &str,
    entries: &[crate::remote::client::CasEntry],
) -> Result<ExportPayload> {
    if chain_root_id.trim().is_empty() {
        anyhow::bail!("remote closure sync payload requires a chain root id");
    }
    if !is_canonical_hash(chain_head_hash) {
        anyhow::bail!("remote closure sync payload has an invalid chain head hash");
    }
    let mut sync_entries = Vec::with_capacity(entries.len());
    let mut total_bytes = 0usize;
    for entry in entries {
        match entry.kind.as_str() {
            "object" => {
                let value = entry
                    .value
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("object closure entry missing value"))?;
                let data = entry.value_bytes.clone().ok_or_else(|| {
                    anyhow::anyhow!("object closure entry missing verified raw canonical bytes")
                })?;
                anyhow::ensure!(
                    lillux::canonical_json_bounded(value, data.len())?.as_slice()
                        == data.as_slice(),
                    "object closure raw bytes differ from decoded value"
                );
                let hash = lillux::sha256_hex(&data);
                if hash != entry.hash {
                    anyhow::bail!(
                        "object closure entry hash mismatch: expected {}, got {}",
                        entry.hash,
                        hash
                    );
                }
                total_bytes = total_bytes.saturating_add(data.len());
                sync_entries.push(SyncEntry {
                    hash: entry.hash.clone(),
                    is_blob: false,
                    data,
                });
            }
            "blob" => {
                let data = base64::engine::general_purpose::STANDARD
                    .decode(
                        entry
                            .data
                            .as_ref()
                            .ok_or_else(|| anyhow::anyhow!("blob closure entry missing data"))?,
                    )
                    .context("invalid base64 in remote blob closure entry")?;
                let hash = lillux::sha256_hex(&data);
                if hash != entry.hash {
                    anyhow::bail!(
                        "blob closure entry hash mismatch: expected {}, got {}",
                        entry.hash,
                        hash
                    );
                }
                total_bytes = total_bytes.saturating_add(data.len());
                sync_entries.push(SyncEntry {
                    hash: entry.hash.clone(),
                    is_blob: true,
                    data,
                });
            }
            "missing" => anyhow::bail!("remote closure returned missing entry {}", entry.hash),
            other => anyhow::bail!("remote closure returned invalid entry kind: {other}"),
        }
    }
    Ok(ExportPayload {
        chain_root_id: chain_root_id.to_owned(),
        chain_head_hash: chain_head_hash.to_owned(),
        entries: sync_entries,
        total_bytes,
    })
}

fn attestation_sync_entry(attestation: &AdmissionAttestationRemoteRecord) -> Result<SyncEntry> {
    let data = lillux::canonical_json(&attestation.attestation)?.into_bytes();
    let actual = lillux::sha256_hex(&data);
    if actual != attestation.attestation_hash {
        anyhow::bail!(
            "remote attestation payload hash mismatch: expected {}, got {}",
            attestation.attestation_hash,
            actual
        );
    }
    Ok(SyncEntry {
        hash: attestation.attestation_hash.clone(),
        is_blob: false,
        data,
    })
}

/// Add one already semantically verified supplemental object/blob to a staged
/// remote payload without stepping outside the same node-admitted resource
/// contract as the fetched closure.
pub(crate) fn append_admitted_supplemental_entry(
    payload: &mut ExportPayload,
    entry: SyncEntry,
    limits: &ryeos_node_runtime::node_policy::sections::object_closure::AdmittedObjectTransferLimits,
) -> Result<()> {
    if let Some(existing) = payload
        .entries
        .iter()
        .find(|candidate| candidate.hash == entry.hash)
    {
        if existing.is_blob != entry.is_blob || existing.data != entry.data {
            anyhow::bail!("supplemental entry contradicts an existing staged hash");
        }
        return Ok(());
    }
    if !is_canonical_hash(&entry.hash) || lillux::sha256_hex(&entry.data) != entry.hash {
        anyhow::bail!("supplemental entry has an invalid content identity");
    }
    let entry_bytes = u64::try_from(entry.data.len()).context("supplemental size exceeds u64")?;
    let same_kind_count = payload
        .entries
        .iter()
        .filter(|candidate| candidate.is_blob == entry.is_blob)
        .count();
    let (max_count, max_entry_bytes, max_total_bytes, label) = if entry.is_blob {
        (
            limits.max_blobs,
            limits.max_blob_bytes,
            limits.max_total_blob_bytes,
            "blob",
        )
    } else {
        if entry_bytes > limits.max_object_bytes {
            anyhow::bail!("supplemental object exceeds admitted per-entry bytes");
        }
        let max_object_bytes = usize::try_from(limits.max_object_bytes)
            .context("admitted per-object byte limit exceeds this platform")?;
        let capsule = lillux::cas::json_object_is_capsule_kind(&entry.data)
            .context("supplemental object kind is not valid or unambiguous JSON")?;
        if capsule && entry.data.len() > ryeos_state::objects::MAX_ADMITTED_LAUNCH_CAPSULE_BYTES {
            anyhow::bail!("supplemental capsule exceeds its raw byte ceiling");
        }
        let value: Value =
            serde_json::from_slice(&entry.data).context("supplemental object is not JSON")?;
        let cap = if capsule {
            max_object_bytes.min(ryeos_state::objects::MAX_ADMITTED_LAUNCH_CAPSULE_BYTES)
        } else {
            max_object_bytes
        };
        if lillux::canonical_json_bounded(&value, cap)?.as_slice() != entry.data.as_slice() {
            anyhow::bail!("supplemental object is not canonical JSON");
        }
        let link_count = ryeos_state::object_closure::object_link_count(&value)
            .map_err(|error| anyhow::anyhow!("invalid supplemental object: {error}"))?;
        let Some(link_count) = link_count else {
            anyhow::bail!("unsupported supplemental object kind");
        };
        if link_count > limits.max_links_per_object {
            anyhow::bail!("supplemental object exceeds admitted link count");
        }
        (
            limits.max_objects,
            limits.max_object_bytes,
            limits.max_total_object_bytes,
            "object",
        )
    };
    if same_kind_count >= max_count {
        anyhow::bail!("supplemental {label} exceeds admitted count");
    }
    if entry_bytes > max_entry_bytes {
        anyhow::bail!("supplemental {label} exceeds admitted per-entry bytes");
    }
    let existing_kind_bytes = payload
        .entries
        .iter()
        .filter(|candidate| candidate.is_blob == entry.is_blob)
        .try_fold(0_u64, |total, candidate| {
            total
                .checked_add(
                    u64::try_from(candidate.data.len()).context("staged size exceeds u64")?,
                )
                .context("staged supplemental byte count overflow")
        })?;
    if existing_kind_bytes
        .checked_add(entry_bytes)
        .context("staged supplemental byte count overflow")?
        > max_total_bytes
    {
        anyhow::bail!("supplemental {label} exceeds admitted aggregate bytes");
    }
    payload.total_bytes = payload
        .total_bytes
        .checked_add(entry.data.len())
        .context("staged payload byte count overflow")?;
    payload.entries.push(entry);
    Ok(())
}

fn is_canonical_hash(hash: &str) -> bool {
    lillux::valid_hash(hash) && !hash.bytes().any(|b| b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_state::Signer;

    struct TestSigner {
        signing_key: lillux::crypto::Ed25519SigningKey,
        fingerprint: String,
    }

    impl TestSigner {
        fn new(seed: [u8; 32]) -> Self {
            let signing_key = lillux::crypto::Ed25519SigningKey::from_seed(&seed);
            let fingerprint = lillux::crypto::fingerprint(&signing_key.verifying_key());
            Self {
                signing_key,
                fingerprint,
            }
        }

        fn verifying_key(&self) -> lillux::crypto::PublicKey {
            lillux::crypto::PublicKey::from_ed25519(self.signing_key.verifying_key())
                .expect("a verifying key derived from a signing key is a valid public key")
        }
    }

    impl Signer for TestSigner {
        fn sign(&self, data: &[u8]) -> Vec<u8> {
            use lillux::crypto::Signer as Ed25519Signer;
            self.signing_key.sign(data).to_bytes().to_vec()
        }

        fn fingerprint(&self) -> &str {
            &self.fingerprint
        }

        fn verifying_key(&self) -> lillux::crypto::PublicKey {
            lillux::crypto::PublicKey::from_ed25519(self.signing_key.verifying_key())
                .expect("a verifying key derived from a signing key is a valid public key")
        }
    }

    fn signed_attestation(
        subject: &str,
        policy: &str,
        signer: &TestSigner,
    ) -> (String, serde_json::Value) {
        let attestation = ryeos_state::Attestation::unsigned(
            subject.to_string(),
            "accepted".to_string(),
            policy.to_string(),
            "2026-05-30T00:00:00Z".to_string(),
            None,
            serde_json::json!({}),
        )
        .sign(signer)
        .unwrap();
        let value = attestation.to_value();
        let hash = lillux::sha256_hex(lillux::canonical_json(&value).unwrap().as_bytes());
        (hash, value)
    }

    #[test]
    fn remote_attestation_record_verifies_signature_and_fields() {
        let signer = TestSigner::new([42_u8; 32]);
        let subject = "11".repeat(32);
        let policy = "local-node-v1";
        let (hash, value) = signed_attestation(&subject, policy, &signer);
        let issuer = format!("fp:{}", signer.fingerprint());
        let record = AdmissionAttestationRemoteRecord {
            attestation_hash: hash,
            subject_hash: subject.clone(),
            policy: policy.to_string(),
            claim: "accepted".to_string(),
            issuer: issuer.clone(),
            issued_at: "2026-05-30T00:00:00Z".to_string(),
            expires_at: None,
            head_ref_path: None,
            indexed_at: "2026-05-30T00:00:01Z".to_string(),
            state: "accepted".to_string(),
            attestation: value,
        };

        verify_remote_attestation_record(
            &record,
            &subject,
            policy,
            &issuer,
            &signer.verifying_key(),
        )
        .unwrap();
    }

    #[test]
    fn remote_attestation_record_rejects_wrong_key() {
        let signer = TestSigner::new([42_u8; 32]);
        let wrong_signer = TestSigner::new([7_u8; 32]);
        let subject = "11".repeat(32);
        let policy = "local-node-v1";
        let (hash, value) = signed_attestation(&subject, policy, &signer);
        let issuer = format!("fp:{}", signer.fingerprint());
        let record = AdmissionAttestationRemoteRecord {
            attestation_hash: hash,
            subject_hash: subject.clone(),
            policy: policy.to_string(),
            claim: "accepted".to_string(),
            issuer: issuer.clone(),
            issued_at: "2026-05-30T00:00:00Z".to_string(),
            expires_at: None,
            head_ref_path: None,
            indexed_at: "2026-05-30T00:00:01Z".to_string(),
            state: "accepted".to_string(),
            attestation: value,
        };

        assert!(
            verify_remote_attestation_record(
                &record,
                &subject,
                policy,
                &issuer,
                &wrong_signer.verifying_key(),
            )
            .is_err()
        );
    }

    #[test]
    fn remote_closure_conversion_retains_exact_chain_coordinate() {
        let value = serde_json::json!({"kind":"fixture","schema":1});
        let object_bytes = lillux::canonical_json(&value).unwrap().into_bytes();
        let object_hash = lillux::sha256_hex(&object_bytes);
        let blob = b"portable-placement-ledger";
        let blob_hash = lillux::sha256_hex(blob);
        let payload = closure_response_to_export_payload(
            "T-chain-root",
            &object_hash,
            &[
                crate::remote::client::CasEntry {
                    hash: object_hash.clone(),
                    kind: "object".to_owned(),
                    data: None,
                    value: Some(value),
                    value_bytes: Some(object_bytes.clone()),
                },
                crate::remote::client::CasEntry {
                    hash: blob_hash.clone(),
                    kind: "blob".to_owned(),
                    data: Some(base64::engine::general_purpose::STANDARD.encode(blob)),
                    value: None,
                    value_bytes: None,
                },
            ],
        )
        .unwrap();
        assert_eq!(payload.chain_root_id, "T-chain-root");
        assert_eq!(payload.chain_head_hash, object_hash);
        assert_eq!(payload.entries.len(), 2);
        assert_eq!(payload.total_bytes, object_bytes.len() + blob.len());
    }

    #[test]
    fn remote_closure_conversion_refuses_corrupt_entries() {
        let error = closure_response_to_export_payload(
            "T-chain-root",
            &"1".repeat(64),
            &[crate::remote::client::CasEntry {
                hash: "2".repeat(64),
                kind: "blob".to_owned(),
                data: Some(base64::engine::general_purpose::STANDARD.encode(b"wrong")),
                value: None,
                value_bytes: None,
            }],
        )
        .unwrap_err();
        assert!(error.to_string().contains("hash mismatch"));
    }

    #[test]
    fn supplemental_object_size_limit_precedes_json_materialization() {
        let limits = ryeos_node_runtime::node_policy::sections::object_closure::AdmittedObjectTransferLimits {
            max_roots: 1,
            max_objects: 2,
            max_blobs: 2,
            max_object_bytes: 64,
            max_total_object_bytes: 128,
            max_blob_bytes: 64,
            max_total_blob_bytes: 128,
            max_response_bytes: 256,
            max_links_per_object: 8,
        };
        let data = vec![b'!'; 65];
        let entry = SyncEntry {
            hash: lillux::sha256_hex(&data),
            is_blob: false,
            data,
        };
        let mut payload = ExportPayload {
            chain_root_id: "T-supplemental-size".to_owned(),
            chain_head_hash: "11".repeat(32),
            entries: Vec::new(),
            total_bytes: 0,
        };
        let error = append_admitted_supplemental_entry(&mut payload, entry, &limits).unwrap_err();
        assert!(error.to_string().contains("per-entry bytes"));
        assert!(!error.to_string().contains("not valid JSON"));
    }
}
