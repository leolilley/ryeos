//! Candidate-only content assembly using the existing project CAS contract.
//!
//! A complete content closure is not a trusted writer-exclusion certificate,
//! an evaluation, or permission to publish. The owning completion path must
//! independently verify those claims and root the result before releasing its
//! CAS mutation guard. No archive extraction, guest pathname or URL is accepted.

use std::collections::BTreeSet;

use super::*;
use crate::objects::{ProjectFile, ProjectSnapshot, ProjectSnapshotPolicy, ProjectTree};
use crate::project_materialization::VerifiedProjectSnapshotClosure;
use crate::{
    CasMutationGuard, DurableCasUploadStage, DurableExternalCandidateReceipt, PinnedStateAuthority,
};

const MAX_TRANSFER_MEMBERS: usize = 100_000;
const MAX_SINGLE_MEMBER_BYTES: u64 = 32 * 1024 * 1024;

/// Descriptor closure validation intentionally checks blob presence/size only.
/// Import authority must also consume and verify reused receiver-CAS content.
/// Verify each distinct blob once, with bounded memory, logical tree bytes and
/// cooperative elapsed time. This does not claim to interrupt blocked kernel I/O.
fn verify_closure_blobs(
    cas: &lillux::CasStore,
    closures: &[&VerifiedProjectSnapshotClosure],
) -> Result<()> {
    use sha2::{Digest as _, Sha256};
    use std::io::Read as _;
    let deadline = lillux::time::MonotonicDeadline::after(lillux::time::Duration::from_secs(60));
    let mut verified = BTreeSet::new();
    let mut buffer = [0_u8; 64 * 1024];
    for closure in closures {
        let mut total = 0_u64;
        for entry in closure.tree().files().values() {
            ensure!(!deadline.has_elapsed(), "import blob verification expired");
            total = total
                .checked_add(entry.size)
                .context("import tree size overflow")?;
            ensure!(
                total <= MAX_CANDIDATE_CONTENT_BYTES,
                "import tree exceeds byte bound"
            );
            if !verified.insert(entry.blob_hash.clone()) {
                continue;
            }
            let (mut file, size) = cas
                .open_blob(&entry.blob_hash)?
                .context("import lost referenced blob")?;
            ensure!(size == entry.size, "import blob size changed");
            let mut consumed = 0_u64;
            let mut digest = Sha256::new();
            loop {
                ensure!(!deadline.has_elapsed(), "import blob verification expired");
                let count = file.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                consumed = consumed
                    .checked_add(count as u64)
                    .context("import blob size overflow")?;
                ensure!(consumed <= size, "import blob grew during verification");
                digest.update(&buffer[..count]);
            }
            ensure!(
                !deadline.has_elapsed()
                    && consumed == size
                    && format!("{:x}", digest.finalize()) == entry.blob_hash,
                "import blob content failed verification"
            );
        }
    }
    Ok(())
}

struct PartialMember {
    kind: ExportContentKind,
    hash: String,
    bytes: Vec<u8>,
}

/// Finite assembler underneath the durable frame-application owner. Only
/// newly claimed frames may be passed here. If its owning process dies during
/// an application, recovery must reconcile/quarantine the exact obligation;
/// constructing a fresh assembler is not permission to replay claimed input.
pub struct CandidateExportAssembler<'a> {
    authority: &'a PinnedStateAuthority,
    guard: &'a CasMutationGuard,
    binding: ExecutionChannelBinding,
    completion_request_digest: String,
    partial: Option<PartialMember>,
    received: BTreeSet<(ExportContentKind, String)>,
    bytes: u64,
    sealed: bool,
    failed: bool,
}

pub struct ImportedCandidateContent {
    closure: VerifiedProjectSnapshotClosure,
    output_capture_hash: Option<String>,
    output_objects: BTreeSet<String>,
    output_blobs: BTreeSet<String>,
    channel_binding_digest: String,
    completion_request_digest: String,
    /// Authenticated supervisor claim; not yet independently qualified.
    claimed_writer_exclusion_evidence_hash: String,
}

/// Descriptor-pinned, independently validated source for one candidate export.
///
/// Construction proves the exact candidate closure and writer-exclusion
/// observation already exist beneath the guest's pinned CAS authority. The
/// source emits only content-addressed project objects/blobs and never accepts
/// a pathname, archive, candidate-authored manifest or peer-supplied member
/// list. Signing and durable transcript ownership remain with the supervisor.
pub struct CandidateExportSource<'a> {
    authority: &'a PinnedStateAuthority,
    guard: &'a CasMutationGuard,
    binding: ExecutionChannelBinding,
    imported: ImportedCandidateContent,
    objects: BTreeSet<String>,
    blobs: BTreeSet<String>,
}

impl<'a> CandidateExportSource<'a> {
    pub fn new(
        authority: &'a PinnedStateAuthority,
        guard: &'a CasMutationGuard,
        binding: ExecutionChannelBinding,
        snapshot_hash: &str,
        output_capture_hash: Option<&str>,
        completion_request_digest: &str,
        writer_exclusion_evidence_hash: &str,
    ) -> Result<Self> {
        authority.ensure_guard(guard)?;
        let (imported, objects, blobs) = load_validated_candidate_coordinates(
            authority,
            guard,
            &binding,
            snapshot_hash,
            output_capture_hash,
            completion_request_digest,
            writer_exclusion_evidence_hash,
        )?;
        Ok(Self {
            authority,
            guard,
            binding,
            imported,
            objects,
            blobs,
        })
    }

    pub fn validate_retention(&self) -> Result<ValidatedCandidateRetention<'_>> {
        self.imported
            .validate_retention(self.authority, self.guard, &self.binding)
    }

    /// Emit the complete deterministic member stream. All member sizes are
    /// preflighted before the first frame is authored, and each member's exact
    /// bytes are verified before any chunk for that member leaves the guest.
    pub fn emit_chunks(
        &self,
        mut emit: impl FnMut(ExecutionChannelPayload) -> Result<()>,
    ) -> Result<()> {
        self.authority.ensure_guard(self.guard)?;
        let cas = self.authority.cas_store()?;
        let mut total = 0_u64;
        for (kind, hashes) in [
            (ExportContentKind::Object, &self.objects),
            (ExportContentKind::Blob, &self.blobs),
        ] {
            for hash in hashes {
                let (_, size) = open_member(&cas, kind, hash)?;
                ensure!(
                    size <= MAX_SINGLE_MEMBER_BYTES,
                    "candidate export member exceeds memory bound"
                );
                total = total
                    .checked_add(size)
                    .context("candidate export source byte overflow")?;
            }
        }
        ensure!(
            total <= self.binding.candidate_export_max_bytes,
            "candidate export exceeds its admitted raw-content bound"
        );

        for (kind, hashes) in [
            (ExportContentKind::Object, &self.objects),
            (ExportContentKind::Blob, &self.blobs),
        ] {
            for hash in hashes {
                let (file, size) = open_member(&cas, kind, hash)?;
                let mut bytes = Vec::with_capacity(usize::try_from(size)?);
                std::io::Read::read_to_end(
                    &mut std::io::Read::take(file, MAX_SINGLE_MEMBER_BYTES + 1),
                    &mut bytes,
                )?;
                ensure!(
                    bytes.len() as u64 == size && lillux::sha256_hex(&bytes) == *hash,
                    "candidate export source member changed content"
                );
                if kind == ExportContentKind::Object {
                    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
                    ensure!(
                        lillux::canonical_json(&value)?.as_bytes() == bytes,
                        "candidate export source object is noncanonical"
                    );
                }
                if bytes.is_empty() {
                    emit(ExecutionChannelPayload::ExportObjectChunk {
                        content_kind: kind,
                        object_hash: hash.clone(),
                        offset: 0,
                        bytes_base64: String::new(),
                        final_chunk: true,
                    })?;
                    continue;
                }
                for (index, chunk) in bytes.chunks(MAX_CHUNK_BYTES).enumerate() {
                    let offset = u64::try_from(index)?
                        .checked_mul(MAX_CHUNK_BYTES as u64)
                        .context("candidate export chunk offset overflow")?;
                    emit(ExecutionChannelPayload::ExportObjectChunk {
                        content_kind: kind,
                        object_hash: hash.clone(),
                        offset,
                        bytes_base64: STANDARD.encode(chunk),
                        final_chunk: usize::try_from(offset)? + chunk.len() == bytes.len(),
                    })?;
                }
            }
        }
        Ok(())
    }
}

fn open_member(
    cas: &lillux::CasStore,
    kind: ExportContentKind,
    hash: &str,
) -> Result<(std::fs::File, u64)> {
    match kind {
        ExportContentKind::Object => cas.open_object(hash)?,
        ExportContentKind::Blob => cas.open_blob(hash)?,
    }
    .with_context(|| format!("candidate export lost retained {kind:?} member {hash}"))
}

/// A completed receiving-store verification while that exact CAS namespace
/// remains pinned. It cannot be deserialized or constructed by a peer. The
/// application may verify outside its global lock, then commit exact roots
/// without repeating potentially large reads inside a SQLite transaction.
pub struct ValidatedCandidateRetention<'a> {
    imported: &'a ImportedCandidateContent,
    guard: &'a CasMutationGuard,
}

impl ValidatedCandidateRetention<'_> {
    pub fn content_for_store(
        &self,
        authority: &PinnedStateAuthority,
    ) -> Result<&ImportedCandidateContent> {
        authority.ensure_guard(self.guard)?;
        Ok(self.imported)
    }

    /// Install the exact candidate closure and writer-exclusion observation
    /// into the central recovery root before the validating CAS guard can be
    /// released. The resulting receipt survives process death and ordinary GC.
    pub(super) fn retain_external_candidate_occurrence(
        &self,
        authority: &PinnedStateAuthority,
        stage: &mut DurableCasUploadStage,
    ) -> Result<DurableExternalCandidateReceipt> {
        authority.ensure_guard(self.guard)?;
        let imported = self.content_for_store(authority)?;
        let (objects, blobs) = candidate_retention_roots(imported);
        stage.protect_cas_closure(
            self.guard,
            objects.iter().map(String::as_str),
            blobs.iter().map(String::as_str),
        )?;
        stage.retain_external_candidate_occurrence(self.guard, imported.snapshot_hash())
    }

    pub(super) fn retained_root_sets(
        &self,
        authority: &PinnedStateAuthority,
    ) -> Result<(BTreeSet<String>, BTreeSet<String>)> {
        authority.ensure_guard(self.guard)?;
        Ok(candidate_retention_roots(self.imported))
    }
}

fn candidate_retention_roots(
    imported: &ImportedCandidateContent,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut objects = BTreeSet::from([
        imported.closure.snapshot_hash().to_owned(),
        imported.closure.snapshot().project_tree_hash.clone(),
        imported.closure.snapshot().effective_policy_hash.clone(),
    ]);
    let mut blobs = BTreeSet::from([imported.claimed_writer_exclusion_evidence_hash().to_owned()]);
    for (path, file) in imported.closure.tree().files() {
        objects.insert(imported.closure.tree().tree().files[path].clone());
        blobs.insert(file.blob_hash.clone());
    }
    objects.extend(imported.output_objects.iter().cloned());
    blobs.extend(imported.output_blobs.iter().cloned());
    (objects, blobs)
}

impl ImportedCandidateContent {
    pub fn snapshot_hash(&self) -> &str {
        self.closure.snapshot_hash()
    }
    pub fn channel_binding_digest(&self) -> &str {
        &self.channel_binding_digest
    }
    pub fn completion_request_digest(&self) -> &str {
        &self.completion_request_digest
    }
    pub fn claimed_writer_exclusion_evidence_hash(&self) -> &str {
        &self.claimed_writer_exclusion_evidence_hash
    }
    pub fn output_capture_hash(&self) -> Option<&str> {
        self.output_capture_hash.as_deref()
    }

    /// Revalidate under the receiving store's still-held CAS guard before
    /// creating durable roots. This value is private-constructed by assembly;
    /// a peer's ExportSealed frame alone cannot create retained candidate state.
    pub fn validate_retention<'a>(
        &'a self,
        authority: &PinnedStateAuthority,
        guard: &'a CasMutationGuard,
        binding: &ExecutionChannelBinding,
    ) -> Result<ValidatedCandidateRetention<'a>> {
        authority.ensure_guard(guard)?;
        ensure!(
            self.channel_binding_digest == binding.digest()?,
            "import changed channel"
        );
        validate_retained_candidate_coordinates(
            authority,
            guard,
            binding,
            self.snapshot_hash(),
            self.output_capture_hash(),
            self.completion_request_digest(),
            self.claimed_writer_exclusion_evidence_hash(),
        )?;
        Ok(ValidatedCandidateRetention {
            imported: self,
            guard,
        })
    }
}

/// Revalidate exact durable receiver-CAS retention during supervisor reopen.
/// A retention row alone is never evidence that its bytes survived.
pub fn validate_retained_candidate_coordinates(
    authority: &PinnedStateAuthority,
    guard: &CasMutationGuard,
    binding: &ExecutionChannelBinding,
    snapshot_hash: &str,
    output_capture_hash: Option<&str>,
    completion_request_digest: &str,
    writer_exclusion_evidence_hash: &str,
) -> Result<()> {
    validated_retained_candidate_root_sets(
        authority,
        guard,
        binding,
        snapshot_hash,
        output_capture_hash,
        completion_request_digest,
        writer_exclusion_evidence_hash,
    )?;
    Ok(())
}

pub(super) fn validated_retained_candidate_root_sets(
    authority: &PinnedStateAuthority,
    guard: &CasMutationGuard,
    binding: &ExecutionChannelBinding,
    snapshot_hash: &str,
    output_capture_hash: Option<&str>,
    completion_request_digest: &str,
    writer_exclusion_evidence_hash: &str,
) -> Result<(BTreeSet<String>, BTreeSet<String>)> {
    let (_, objects, blobs) = load_validated_candidate_coordinates(
        authority,
        guard,
        binding,
        snapshot_hash,
        output_capture_hash,
        completion_request_digest,
        writer_exclusion_evidence_hash,
    )?;
    Ok((objects, blobs))
}

fn load_validated_candidate_coordinates(
    authority: &PinnedStateAuthority,
    guard: &CasMutationGuard,
    binding: &ExecutionChannelBinding,
    snapshot_hash: &str,
    output_capture_hash: Option<&str>,
    completion_request_digest: &str,
    writer_exclusion_evidence_hash: &str,
) -> Result<(ImportedCandidateContent, BTreeSet<String>, BTreeSet<String>)> {
    authority.ensure_guard(guard)?;
    let cas = authority.cas_store()?;
    let base = VerifiedProjectSnapshotClosure::load(&cas, &binding.base_snapshot_hash)?;
    let candidate = VerifiedProjectSnapshotClosure::load(&cas, snapshot_hash)?;
    verify_closure_blobs(&cas, &[&base, &candidate])?;
    ensure!(
        candidate.snapshot().parent_hashes == [binding.base_snapshot_hash.clone()]
            && candidate.snapshot().effective_policy_hash == base.snapshot().effective_policy_hash,
        "import changed base policy"
    );
    let (output_objects, output_blobs) =
        if let Some(output_capture_hash) = output_capture_hash {
            let value = crate::object_closure::load_exact_cas_object_with_cas(
                &cas,
                output_capture_hash,
                crate::objects::MAX_WORKSPACE_OUTPUT_CAPTURE_BYTES as u64,
            )?;
            let capture = crate::objects::WorkspaceOutputCapture::from_value(&value)?;
            ensure!(
                capture.base_project_snapshot_hash == binding.base_snapshot_hash
                    && capture.result_project_snapshot_hash == snapshot_hash,
                "imported workspace output capture changed its source generation"
            );
            capture.partition.validate_source_output_pair(
                base.snapshot(),
                candidate.snapshot(),
                base.tree().policy(),
            )?;
            ensure!(
                capture.partition.roots.iter().all(|root| root.storage
                    == crate::external_content::products::ProductStorage::Content),
                "external candidate output capture contains a non-transferable storage tier"
            );
            let closure = crate::object_closure::collect_object_closure_with_cas_and_limits(
                &cas,
                [output_capture_hash.to_owned()],
                crate::object_closure::ObjectClosureLimits::for_stored_content(),
            )?;
            ensure!(
                closure.is_complete() && closure.large_object_hashes.is_empty(),
                "external candidate output capture closure is incomplete or non-transferable"
            );
            (closure.object_hashes, closure.blob_hashes)
        } else {
            (BTreeSet::new(), BTreeSet::new())
        };
    let (file, size) = cas
        .open_blob(writer_exclusion_evidence_hash)?
        .context("import lost writer observation")?;
    ensure!(size <= 8192, "import observation exceeds bound");
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, 8193), &mut bytes)?;
    ensure!(
        bytes.len() <= 8192 && lillux::sha256_hex(&bytes) == writer_exclusion_evidence_hash,
        "import observation bytes changed"
    );
    let observation: NativeWriterExclusionObservation = serde_json::from_slice(&bytes)?;
    observation.validate(binding, completion_request_digest)?;
    ensure!(
        lillux::canonical_json(&serde_json::to_value(observation)?)?.as_bytes() == bytes,
        "import observation is noncanonical"
    );
    let imported = ImportedCandidateContent {
        closure: candidate,
        output_capture_hash: output_capture_hash.map(str::to_owned),
        output_objects,
        output_blobs,
        channel_binding_digest: binding.digest()?,
        completion_request_digest: completion_request_digest.to_owned(),
        claimed_writer_exclusion_evidence_hash: writer_exclusion_evidence_hash.to_owned(),
    };
    let (objects, blobs) = candidate_retention_roots(&imported);
    Ok((imported, objects, blobs))
}

impl<'a> CandidateExportAssembler<'a> {
    pub fn new(
        authority: &'a PinnedStateAuthority,
        guard: &'a CasMutationGuard,
        binding: ExecutionChannelBinding,
        quiesce: &AuthenticatedExecutionFrame,
    ) -> Result<Self> {
        authority.ensure_guard(guard)?;
        let completion_request_digest = match &quiesce.frame().payload {
            ExecutionChannelPayload::Quiesce {
                completion_request_digest,
            } if quiesce.frame().direction == ChannelDirection::OwnerToSupervisor
                && quiesce.frame().binding_digest == binding.digest()? =>
            {
                completion_request_digest.clone()
            }
            _ => bail!("candidate export requires the exact authenticated quiesce command"),
        };
        // Verify the existing base before accepting any foreign bytes.
        let cas = authority.cas_store()?;
        let base = VerifiedProjectSnapshotClosure::load(&cas, &binding.base_snapshot_hash)?;
        verify_closure_blobs(&cas, &[&base])?;
        Ok(Self {
            authority,
            guard,
            binding,
            completion_request_digest,
            partial: None,
            received: BTreeSet::new(),
            bytes: 0,
            sealed: false,
            failed: false,
        })
    }

    pub fn accept(
        &mut self,
        frame: &AuthenticatedExecutionFrame,
    ) -> Result<Option<ImportedCandidateContent>> {
        ensure!(!self.failed && !self.sealed, "candidate export is closed");
        let result = self.accept_inner(frame);
        if result.is_err() {
            self.failed = true;
            self.partial = None;
        }
        result
    }

    fn accept_inner(
        &mut self,
        frame: &AuthenticatedExecutionFrame,
    ) -> Result<Option<ImportedCandidateContent>> {
        self.authority.ensure_guard(self.guard)?;
        ensure!(
            frame.frame().binding_digest == self.binding.digest()?
                && frame.frame().direction == ChannelDirection::SupervisorToOwner,
            "candidate export changed its authenticated channel"
        );
        match &frame.frame().payload {
            ExecutionChannelPayload::ExportObjectChunk {
                content_kind,
                object_hash,
                offset,
                bytes_base64,
                final_chunk,
            } => {
                let bytes = chunk(bytes_base64, *final_chunk)?;
                self.bytes = self
                    .bytes
                    .checked_add(bytes.len() as u64)
                    .context("candidate export byte overflow")?;
                ensure!(
                    self.bytes <= self.binding.candidate_export_max_bytes,
                    "candidate export exceeds admitted raw-content bound"
                );
                ensure!(
                    !self
                        .received
                        .contains(&(*content_kind, object_hash.clone())),
                    "candidate export repeated a completed member"
                );
                if self.partial.is_none() {
                    ensure!(
                        *offset == 0 && self.received.len() < MAX_TRANSFER_MEMBERS,
                        "candidate export starts at nonzero offset or exceeds member budget"
                    );
                    self.partial = Some(PartialMember {
                        kind: *content_kind,
                        hash: object_hash.clone(),
                        bytes: Vec::new(),
                    });
                }
                let member = self
                    .partial
                    .as_mut()
                    .context("candidate export member missing")?;
                ensure!(
                    member.kind == *content_kind
                        && member.hash == *object_hash
                        && *offset == member.bytes.len() as u64,
                    "candidate export interleaved, repeated or skipped bytes"
                );
                ensure!(
                    offset
                        .checked_add(bytes.len() as u64)
                        .is_some_and(|n| n <= MAX_SINGLE_MEMBER_BYTES),
                    "candidate export member exceeds memory bound"
                );
                member.bytes.extend_from_slice(&bytes);
                if *final_chunk {
                    let member = self
                        .partial
                        .take()
                        .context("candidate export lost member")?;
                    ensure!(
                        lillux::sha256_hex(&member.bytes) == member.hash,
                        "candidate export content hash mismatch"
                    );
                    let cas = self.authority.cas_store()?;
                    let stored = match member.kind {
                        ExportContentKind::Blob => cas.store_blob(&member.bytes)?,
                        ExportContentKind::Object => {
                            let value: serde_json::Value = serde_json::from_slice(&member.bytes)?;
                            ensure!(
                                lillux::canonical_json(&value)?.as_bytes() == member.bytes,
                                "candidate export object is noncanonical"
                            );
                            validate_imported_object(&value)?;
                            cas.store_object(&value)?
                        }
                    };
                    ensure!(
                        stored == member.hash,
                        "candidate export CAS identity changed"
                    );
                    self.received.insert((member.kind, member.hash));
                }
                Ok(None)
            }
            ExecutionChannelPayload::ExportSealed {
                candidate_snapshot_hash,
                candidate_output_capture_hash,
                completion_request_digest,
                writer_exclusion_evidence_hash,
            } => {
                ensure!(
                    self.partial.is_none(),
                    "candidate export sealed with incomplete member"
                );
                ensure!(
                    completion_request_digest == &self.completion_request_digest,
                    "candidate export changed its completion request"
                );
                let cas = self.authority.cas_store()?;
                let (evidence_file, evidence_size) = cas
                    .open_blob(writer_exclusion_evidence_hash)?
                    .context("candidate export lacks writer-exclusion observation")?;
                ensure!(
                    evidence_size <= 8192,
                    "writer-exclusion observation exceeds bound"
                );
                let mut evidence_bytes = Vec::new();
                std::io::Read::read_to_end(
                    &mut std::io::Read::take(evidence_file, 8193),
                    &mut evidence_bytes,
                )?;
                ensure!(
                    evidence_bytes.len() <= 8192
                        && lillux::sha256_hex(&evidence_bytes) == *writer_exclusion_evidence_hash,
                    "writer-exclusion observation changed during read"
                );
                let observation: NativeWriterExclusionObservation =
                    serde_json::from_slice(&evidence_bytes)?;
                observation.validate(&self.binding, completion_request_digest)?;
                ensure!(
                    lillux::canonical_json(&serde_json::to_value(&observation)?)?.as_bytes()
                        == evidence_bytes,
                    "writer-exclusion observation is not canonical"
                );
                let (imported, objects, blobs) = load_validated_candidate_coordinates(
                    self.authority,
                    self.guard,
                    &self.binding,
                    candidate_snapshot_hash,
                    candidate_output_capture_hash.as_deref(),
                    completion_request_digest,
                    writer_exclusion_evidence_hash,
                )?;
                let mut allowed = objects
                    .into_iter()
                    .map(|hash| (ExportContentKind::Object, hash))
                    .chain(
                        blobs
                            .into_iter()
                            .map(|hash| (ExportContentKind::Blob, hash)),
                    )
                    .collect::<BTreeSet<_>>();
                allowed.insert((
                    ExportContentKind::Blob,
                    writer_exclusion_evidence_hash.clone(),
                ));
                ensure!(
                    self.received.is_subset(&allowed),
                    "candidate export includes content outside its declared closure"
                );
                self.sealed = true;
                Ok(Some(imported))
            }
            _ => bail!("candidate content assembler received a non-export frame"),
        }
    }
}

/// The one decode every object a candidate export carries goes through
/// before it is stored. A project snapshot is read by
/// [`ProjectSnapshot::from_value`], which refuses a head of the superseded
/// layout typed.
fn validate_imported_object(value: &serde_json::Value) -> Result<()> {
    match value.get("kind").and_then(serde_json::Value::as_str) {
        Some("project_file") => {
            ProjectFile::from_value(value)?;
        }
        Some("project_tree") => {
            ProjectTree::from_value(value)?;
        }
        Some("project_snapshot_policy") => {
            ProjectSnapshotPolicy::from_value(value)?;
        }
        Some("project_snapshot") => {
            ProjectSnapshot::from_value(value)?;
        }
        Some(crate::objects::WORKSPACE_OUTPUT_CAPTURE_KIND) => {
            crate::objects::WorkspaceOutputCapture::from_value(value)?;
        }
        Some(crate::objects::EXTERNAL_CONTENT_MANIFEST_KIND) => {
            crate::objects::ExternalContentManifestObject::from_value(value)?;
        }
        _ => bail!("candidate export cannot import non-project authority objects"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn authenticated(
        binding: &ExecutionChannelBinding,
        key: &Ed25519SigningKey,
        direction: ChannelDirection,
        payload: ExecutionChannelPayload,
    ) -> AuthenticatedExecutionFrame {
        let frame = ExecutionFrame {
            schema: 1,
            binding_digest: binding.digest().unwrap(),
            direction,
            sequence: 1,
            previous_frame_digest: None,
            acknowledged_peer_sequence: 0,
            payload,
        };
        let signed = SignedExecutionFrame::sign(frame, binding, key).unwrap();
        let wire = lillux::canonical_json(&serde_json::to_value(signed).unwrap()).unwrap();
        SignedExecutionFrame::decode_and_verify(wire.as_bytes(), binding, 50).unwrap()
    }

    fn base(cas: &lillux::CasStore) -> (String, ProjectSnapshot) {
        let policy = ProjectSnapshotPolicy::new(
            crate::project_sync::ProjectSyncScope::FullProject,
            vec![],
            vec![],
            Default::default(),
        )
        .unwrap();
        let file = ProjectFile {
            blob_hash: cas.store_blob(b"reused-base-content").unwrap(),
            size: b"reused-base-content".len() as u64,
            normalized_mode: ProjectFile::REGULAR_MODE,
        };
        let tree = ProjectTree {
            files: [(
                "input.txt".to_owned(),
                cas.store_object(&file.to_value()).unwrap(),
            )]
            .into_iter()
            .collect(),
        };
        let snapshot = ProjectSnapshot {
            project_tree_hash: cas.store_object(&tree.to_value()).unwrap(),
            effective_policy_hash: cas.store_object(&policy.to_value()).unwrap(),
            parent_hashes: vec![],
            created_at: "2026-09-19T00:00:00Z".into(),
            message: None,
            source: "external-export-test".into(),
            restored_from: None,
        };
        (cas.store_object(&snapshot.to_value()).unwrap(), snapshot)
    }

    #[test]
    fn external_export_imports_existing_project_contract_without_publication() {
        let root = tempfile::tempdir().unwrap();
        // Store initialization acquires a CAS mutation guard internally.
        // Prepare the independent store before holding the importing guard;
        // never relax the non-reentrant production ownership rule for a test.
        // A node holds one State at a time: the foreign store is established,
        // its pinned authority (roots only, no SQL) kept, and it closes before
        // the importing State opens.
        let foreign_root = tempfile::tempdir().unwrap();
        let foreign_authority = {
            let foreign_db = crate::test_support::TestState::open(
                foreign_root.path(),
                Arc::new(crate::TrustStore::new()),
            )
            .unwrap();
            let authority = foreign_db.pinned_authority().unwrap();
            foreign_db.close().unwrap();
            authority
        };
        let db =
            crate::test_support::TestState::open(root.path(), Arc::new(crate::TrustStore::new()))
                .unwrap();
        let authority = db.pinned_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let cas = authority.cas_store().unwrap();
        let (base_hash, mut candidate) = base(&cas);
        let (mut binding, owner, supervisor) = super::super::tests::binding();
        binding.base_snapshot_hash = base_hash.clone();
        candidate.parent_hashes = vec![base_hash.clone()];
        let large_blob = vec![0x5a; MAX_CHUNK_BYTES + 17];
        let large_blob_hash = cas.store_blob(&large_blob).unwrap();
        let empty_blob_hash = cas.store_blob(&[]).unwrap();
        let large_file = ProjectFile {
            blob_hash: large_blob_hash.clone(),
            size: large_blob.len() as u64,
            normalized_mode: ProjectFile::REGULAR_MODE,
        };
        let empty_file = ProjectFile {
            blob_hash: empty_blob_hash.clone(),
            size: 0,
            normalized_mode: ProjectFile::REGULAR_MODE,
        };
        let candidate_tree = ProjectTree {
            files: [
                (
                    "large.bin".to_owned(),
                    cas.store_object(&large_file.to_value()).unwrap(),
                ),
                (
                    "empty.bin".to_owned(),
                    cas.store_object(&empty_file.to_value()).unwrap(),
                ),
            ]
            .into_iter()
            .collect(),
        };
        candidate.project_tree_hash = cas.store_object(&candidate_tree.to_value()).unwrap();
        let candidate_bytes = lillux::canonical_json(&candidate.to_value()).unwrap();
        let candidate_hash = lillux::sha256_hex(candidate_bytes.as_bytes());
        let output_blob = b"remote-only-output";
        let output_blob_hash = cas.store_blob(output_blob).unwrap();
        let output_manifest = crate::objects::ExternalContentManifestObject {
            schema: crate::objects::EXTERNAL_CONTENT_TREE_SCHEMA.into(),
            kind: crate::objects::EXTERNAL_CONTENT_MANIFEST_KIND.into(),
            entries: vec![crate::objects::ExternalContentManifestEntry {
                path: "artifact.txt".into(),
                kind: crate::objects::ExternalContentManifestEntryKind::File,
                mode: Some(ProjectFile::REGULAR_MODE),
                blob_hash: Some(output_blob_hash.clone()),
                size: Some(output_blob.len() as u64),
                target: None,
            }],
            entry_count: 1,
            total_bytes: output_blob.len() as u64,
        };
        output_manifest.validate().unwrap();
        let output_manifest_hash = cas
            .store_object(&serde_json::to_value(&output_manifest).unwrap())
            .unwrap();
        let policy = ProjectSnapshotPolicy::from_value(
            &cas.get_object(&candidate.effective_policy_hash)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        let bounds = crate::external_content::products::ProductBounds {
            maximum_entries: 8,
            maximum_depth: 4,
            maximum_file_bytes: 1024,
            maximum_total_bytes: 4096,
        };
        let mut output_partition = crate::objects::WorkspaceOutputPartition {
            schema: crate::objects::WORKSPACE_OUTPUT_PARTITION_SCHEMA.into(),
            recipe_binding: "remote_products".into(),
            recipe_ref: "config:fixtures/remote-products".into(),
            recipe_raw_content_digest: "d".repeat(64),
            declarations_hash: "e".repeat(64),
            project_snapshot_policy_hash: candidate.effective_policy_hash.clone(),
            roots: vec![crate::objects::WorkspaceOutputRoot {
                name: "artifact".into(),
                path: "products/artifact".into(),
                storage: crate::external_content::products::ProductStorage::Content,
                declared_bounds: bounds.clone(),
                effective_bounds: bounds,
                effective_blob_file_bytes: 32 * 1024 * 1024,
                effective_manifest_bytes: 1024 * 1024,
            }],
            products: Vec::new(),
            partition_identity: String::new(),
            capture_policy_digest: String::new(),
        };
        output_partition.capture_policy_digest = output_partition
            .derived_capture_policy_digest(&policy)
            .unwrap();
        output_partition.partition_identity =
            output_partition.derived_partition_identity().unwrap();
        output_partition.validate().unwrap();
        let output_capture = crate::objects::WorkspaceOutputCapture {
            schema: crate::objects::WORKSPACE_OUTPUT_CAPTURE_SCHEMA.into(),
            kind: crate::objects::WORKSPACE_OUTPUT_CAPTURE_KIND.into(),
            producer_chain_root_id: "T-root".into(),
            producer_thread_id: "T-remote".into(),
            admitted_launch_capsule_hash: "f".repeat(64),
            base_project_snapshot_hash: base_hash.clone(),
            result_project_snapshot_hash: candidate_hash.clone(),
            partition: output_partition,
            outputs: std::collections::BTreeMap::from([(
                "artifact".into(),
                crate::objects::WorkspaceOutputCaptureState::Captured {
                    manifest_kind: crate::objects::EXTERNAL_CONTENT_MANIFEST_KIND.into(),
                    manifest_hash: output_manifest_hash.clone(),
                },
            )]),
        };
        output_capture.validate().unwrap();
        let output_capture_hash = cas
            .store_object(&output_capture.to_value().unwrap())
            .unwrap();
        let completion = "9".repeat(64);
        let quiesce = authenticated(
            &binding,
            &owner,
            ChannelDirection::OwnerToSupervisor,
            ExecutionChannelPayload::Quiesce {
                completion_request_digest: completion.clone(),
            },
        );
        let mut assembler =
            CandidateExportAssembler::new(&authority, &guard, binding.clone(), &quiesce).unwrap();
        let data = authenticated(
            &binding,
            &supervisor,
            ChannelDirection::SupervisorToOwner,
            ExecutionChannelPayload::ExportObjectChunk {
                content_kind: ExportContentKind::Object,
                object_hash: candidate_hash.clone(),
                offset: 0,
                bytes_base64: STANDARD.encode(candidate_bytes),
                final_chunk: true,
            },
        );
        assert!(assembler.accept(&data).unwrap().is_none());
        let evidence = NativeWriterExclusionObservation {
            schema: 1,
            binding_digest: binding.digest().unwrap(),
            base_snapshot_hash: binding.base_snapshot_hash.clone(),
            completion_request_digest: completion.clone(),
            mechanism: NativeWriterExclusionMechanism::NamespaceInitReaped,
            exit: NativeNamespaceExit::Signal(9),
        };
        let evidence_bytes =
            lillux::canonical_json(&serde_json::to_value(evidence).unwrap()).unwrap();
        let evidence_hash = lillux::sha256_hex(evidence_bytes.as_bytes());
        let data = authenticated(
            &binding,
            &supervisor,
            ChannelDirection::SupervisorToOwner,
            ExecutionChannelPayload::ExportObjectChunk {
                content_kind: ExportContentKind::Blob,
                object_hash: evidence_hash.clone(),
                offset: 0,
                bytes_base64: STANDARD.encode(evidence_bytes),
                final_chunk: true,
            },
        );
        assert!(assembler.accept(&data).unwrap().is_none());
        let sealed = authenticated(
            &binding,
            &supervisor,
            ChannelDirection::SupervisorToOwner,
            ExecutionChannelPayload::ExportSealed {
                candidate_snapshot_hash: candidate_hash.clone(),
                candidate_output_capture_hash: Some(output_capture_hash.clone()),
                completion_request_digest: completion.clone(),
                writer_exclusion_evidence_hash: evidence_hash,
            },
        );
        let imported = assembler.accept(&sealed).unwrap().unwrap();
        assert_eq!(imported.snapshot_hash(), candidate_hash);
        assert_eq!(
            imported.output_capture_hash(),
            Some(output_capture_hash.as_str())
        );
        assert!(assembler.accept(&sealed).is_err());

        // A real external supervisor and controller do not share a CAS. Seed
        // only the independently admitted base B in a second store, emit the
        // candidate closure from the guest source, and prove that the receiver
        // reconstructs C without consulting the guest namespace.
        let source = CandidateExportSource::new(
            &authority,
            &guard,
            binding.clone(),
            imported.snapshot_hash(),
            imported.output_capture_hash(),
            imported.completion_request_digest(),
            imported.claimed_writer_exclusion_evidence_hash(),
        )
        .unwrap();
        let mut transferred = Vec::new();
        source
            .emit_chunks(|payload| {
                transferred.push(payload);
                Ok(())
            })
            .unwrap();
        let large_chunks = transferred
            .iter()
            .filter_map(|payload| match payload {
                ExecutionChannelPayload::ExportObjectChunk {
                    content_kind: ExportContentKind::Blob,
                    object_hash,
                    offset,
                    bytes_base64,
                    final_chunk,
                } if object_hash == &large_blob_hash => Some((
                    *offset,
                    STANDARD.decode(bytes_base64).unwrap(),
                    *final_chunk,
                )),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(large_chunks.len(), 2);
        assert_eq!(large_chunks[0].0, 0);
        assert_eq!(large_chunks[0].1.len(), MAX_CHUNK_BYTES);
        assert!(!large_chunks[0].2);
        assert_eq!(large_chunks[1].0, MAX_CHUNK_BYTES as u64);
        assert_eq!(large_chunks[1].1.len(), 17);
        assert!(large_chunks[1].2);
        assert_eq!(
            large_chunks
                .iter()
                .flat_map(|(_, bytes, _)| bytes.iter().copied())
                .collect::<Vec<_>>(),
            large_blob
        );
        assert!(transferred.iter().any(|payload| matches!(
            payload,
            ExecutionChannelPayload::ExportObjectChunk {
                content_kind: ExportContentKind::Blob,
                object_hash,
                offset: 0,
                bytes_base64,
                final_chunk: true,
            } if object_hash == &empty_blob_hash && bytes_base64.is_empty()
        )));

        let mut limited_binding = binding.clone();
        limited_binding.candidate_export_max_bytes = 1;
        let limited_evidence = NativeWriterExclusionObservation {
            schema: 1,
            binding_digest: limited_binding.digest().unwrap(),
            base_snapshot_hash: limited_binding.base_snapshot_hash.clone(),
            completion_request_digest: completion.clone(),
            mechanism: NativeWriterExclusionMechanism::NamespaceInitReaped,
            exit: NativeNamespaceExit::Signal(9),
        };
        let limited_evidence_bytes =
            lillux::canonical_json(&serde_json::to_value(limited_evidence).unwrap()).unwrap();
        let limited_evidence_hash = cas.store_blob(limited_evidence_bytes.as_bytes()).unwrap();
        let limited_source = CandidateExportSource::new(
            &authority,
            &guard,
            limited_binding,
            imported.snapshot_hash(),
            imported.output_capture_hash(),
            &completion,
            &limited_evidence_hash,
        )
        .unwrap();
        let mut emitted = 0_u64;
        assert!(
            limited_source
                .emit_chunks(|_| {
                    emitted += 1;
                    Ok(())
                })
                .is_err()
        );
        assert_eq!(emitted, 0, "raw export budget must fail before first frame");
        drop(limited_source);
        drop(source);
        drop(assembler);
        drop(guard);

        let foreign_guard = foreign_authority.acquire_shared_guard().unwrap();
        let foreign_cas = foreign_authority.cas_store().unwrap();
        let (foreign_base_hash, _) = base(&foreign_cas);
        assert_eq!(foreign_base_hash, binding.base_snapshot_hash);
        let mut remote = CandidateExportAssembler::new(
            &foreign_authority,
            &foreign_guard,
            binding.clone(),
            &quiesce,
        )
        .unwrap();
        for payload in transferred {
            let frame = authenticated(
                &binding,
                &supervisor,
                ChannelDirection::SupervisorToOwner,
                payload,
            );
            assert!(remote.accept(&frame).unwrap().is_none());
        }
        let remote_imported = remote.accept(&sealed).unwrap().unwrap();
        assert_eq!(remote_imported.snapshot_hash(), imported.snapshot_hash());
        assert_eq!(
            remote_imported.output_capture_hash(),
            imported.output_capture_hash()
        );
        assert_eq!(
            foreign_cas.get_blob(&output_blob_hash).unwrap().unwrap(),
            output_blob
        );
        remote_imported
            .validate_retention(&foreign_authority, &foreign_guard, &binding)
            .unwrap();
        drop(foreign_guard);

        let guard = authority.acquire_shared_guard().unwrap();
        let retained = imported
            .validate_retention(&authority, &guard, &binding)
            .unwrap();
        assert_eq!(
            retained
                .content_for_store(&authority)
                .unwrap()
                .snapshot_hash(),
            candidate_hash
        );
        assert!(retained.content_for_store(&foreign_authority).is_err());
        let mut other_binding = binding.clone();
        other_binding.channel_nonce = "8".repeat(64);
        assert!(
            imported
                .validate_retention(&authority, &guard, &other_binding)
                .is_err()
        );
        let retention_owner = "7".repeat(64);
        let occurrence_digest = "8".repeat(64);
        let publication_key = crate::DurableCasPublicationKey::external_candidate_occurrence(
            &binding.digest().unwrap(),
            &occurrence_digest,
        )
        .unwrap();
        let mut stage = authority
            .require_recovery()
            .unwrap()
            .begin_durable_cas_upload_admitted(
                &guard,
                &retention_owner,
                "external-candidate-capture",
                &publication_key,
                None,
            )
            .unwrap();
        let receipt = retained
            .retain_external_candidate_occurrence(&authority, &mut stage)
            .unwrap();
        let staging_id = receipt.staging_id().to_owned();
        let unused = cas.store_blob(b"unretained-transfer-fragment").unwrap();
        drop(guard);
        // Exercise the production GC root traversal, not a test-only supplied
        // AdditionalCasRoots list. The retained receipt survives while an
        // unrelated blob is collected.
        let exclusive = authority.acquire_exclusive_guard(false).unwrap();
        crate::gc::run_gc_with_pinned_authority(
            &authority,
            &exclusive,
            None,
            &crate::gc::GcParams::default(),
            &crate::gc::AdditionalCasRoots::default(),
        )
        .unwrap();
        drop(exclusive);
        assert!(cas.open_blob(&unused).unwrap().is_none());
        drop(db);
        let reopened =
            crate::test_support::TestState::open(root.path(), Arc::new(crate::TrustStore::new()))
                .unwrap();
        let reopened_authority = reopened.pinned_authority().unwrap();
        let reopened_guard = reopened_authority.acquire_shared_guard().unwrap();
        imported
            .validate_retention(&reopened_authority, &reopened_guard, &binding)
            .unwrap();

        // A new import can reuse existing CAS members without retransmitting
        // them. Same-size cache corruption must not turn a descriptor-only
        // closure into authoritative imported content at any entry boundary.
        let mut reused = CandidateExportAssembler::new(
            &reopened_authority,
            &reopened_guard,
            binding.clone(),
            &quiesce,
        )
        .unwrap();
        let reused_hash = lillux::sha256_hex(b"reused-base-content");
        let blob_path = cas
            .root()
            .join("blobs")
            .join(&reused_hash[..2])
            .join(&reused_hash[2..4])
            .join(&reused_hash);
        std::fs::write(blob_path, b"corrupt-base-bytes!").unwrap();
        // Deliberately the same size: descriptor validation still succeeds.
        assert_eq!(b"corrupt-base-bytes!".len(), b"reused-base-content".len());
        VerifiedProjectSnapshotClosure::load(&cas, imported.snapshot_hash()).unwrap();
        assert!(
            reused
                .accept(&sealed)
                .err()
                .expect("corrupt reused candidate must be refused")
                .to_string()
                .contains("blob content")
        );
        assert!(
            imported
                .validate_retention(&reopened_authority, &reopened_guard, &binding)
                .err()
                .expect("corrupt reused content must not gain retention authority")
                .to_string()
                .contains("blob content")
        );
        assert!(
            CandidateExportAssembler::new(
                &reopened_authority,
                &reopened_guard,
                binding.clone(),
                &quiesce,
            )
            .is_err()
        );
        drop(reopened_guard);
        let exclusive = reopened_authority.acquire_exclusive_guard(false).unwrap();
        let stage = reopened_authority
            .require_recovery()
            .unwrap()
            .open_durable_cas_upload_admitted(&exclusive, &staging_id, &retention_owner)
            .unwrap();
        stage
            .dispose_external_candidate_occurrence(&exclusive, &receipt)
            .unwrap();
        crate::gc::run_gc_with_pinned_authority(
            &reopened_authority,
            &exclusive,
            None,
            &crate::gc::GcParams::default(),
            &crate::gc::AdditionalCasRoots::default(),
        )
        .unwrap();
        assert!(
            reopened_authority
                .cas_store()
                .unwrap()
                .get_object(imported.snapshot_hash())
                .unwrap()
                .is_none(),
            "explicit disposition must permit later candidate collection"
        );
    }

    #[test]
    fn external_export_rejects_authority_objects_and_stays_failed() {
        let root = tempfile::tempdir().unwrap();
        let db =
            crate::test_support::TestState::open(root.path(), Arc::new(crate::TrustStore::new()))
                .unwrap();
        let authority = db.pinned_authority().unwrap();
        let guard = authority.acquire_shared_guard().unwrap();
        let (base_hash, _) = base(&authority.cas_store().unwrap());
        let (mut binding, owner, supervisor) = super::super::tests::binding();
        binding.base_snapshot_hash = base_hash;
        let quiesce = authenticated(
            &binding,
            &owner,
            ChannelDirection::OwnerToSupervisor,
            ExecutionChannelPayload::Quiesce {
                completion_request_digest: "9".repeat(64),
            },
        );
        let mut assembler =
            CandidateExportAssembler::new(&authority, &guard, binding.clone(), &quiesce).unwrap();
        let bytes = br#"{"kind":"thread_snapshot"}"#;
        let data = authenticated(
            &binding,
            &supervisor,
            ChannelDirection::SupervisorToOwner,
            ExecutionChannelPayload::ExportObjectChunk {
                content_kind: ExportContentKind::Object,
                object_hash: lillux::sha256_hex(bytes),
                offset: 0,
                bytes_base64: STANDARD.encode(bytes),
                final_chunk: true,
            },
        );
        assert!(assembler.accept(&data).is_err());
        assert!(assembler.accept(&data).is_err());
    }

    /// The transfer reader refuses a project snapshot head of the superseded
    /// layout typed, before anything is stored.
    #[test]
    fn a_candidate_export_refuses_a_superseded_layout_head() {
        let mut superseded = ProjectSnapshot {
            project_tree_hash: "a".repeat(64),
            effective_policy_hash: "b".repeat(64),
            parent_hashes: vec![],
            created_at: "2026-11-30T00:00:00Z".into(),
            message: None,
            source: "external-export-test".into(),
            restored_from: None,
        }
        .to_value();
        validate_imported_object(&superseded).unwrap();
        superseded["schema"] = serde_json::Value::from(ProjectSnapshot::SUPERSEDED_LAYOUT_SCHEMA);
        let error = validate_imported_object(&superseded).unwrap_err();
        assert!(
            error
                .downcast_ref::<crate::objects::ProjectSnapshotLayoutSuperseded>()
                .is_some(),
            "{error:#}"
        );
    }
}
