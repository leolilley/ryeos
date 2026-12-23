//! Delivery to a running node: the checks a daemon makes before it queues a
//! signed request for the next startup.
//!
//! A submitted request is verified exactly as the startup applier verifies
//! it: node, signature, signer's grant, exact scope, delegation, time window,
//! shape, replay, the ledger head, every pinned fact and every input. It is
//! then queued in the same inbox the applier reads, under the same names, so
//! the applier checks it again against whatever the node is by then. Nothing
//! is applied here: the handlers need a stopped node.
//!
//! A running node is stricter than a starting one in one respect: a request
//! pinned to any ledger head but the current one is refused, not held, since
//! nothing it could wait for will happen before it is applied.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result};
use ryeos_node_runtime::identity::NodeIdentity;
use serde_json::{Value, json};

use super::apply::{Ledger, check_pins};
use super::contract::{Refusal, RefusalReason, SignedRequest};
use super::envelope::Envelope;
use super::facts::{FACT_LEDGER_HEAD, measure};
use super::store::{Read, Store};
use super::table::lookup;

/// How many receipts the status report lists.
const STATUS_RECEIPTS: usize = 16;

/// The daemon's means of stopping itself so the next startup applies what is
/// queued. It is a plain operator stop: an orderly exit with no restart
/// inhibition, which the node's supervisor answers by starting the next
/// incarnation. The composition root supplies it; this crate does not know
/// how the process is shut down.
pub struct StopForOfflineOperation(Box<dyn Fn() + Send + Sync>);

impl StopForOfflineOperation {
    pub fn new(stop: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Box::new(stop))
    }

    pub fn request(&self) {
        (self.0)();
    }
}

/// Why a submission was not queued.
#[derive(Debug)]
pub enum DeliveryError {
    /// The request failed a check; nothing was written.
    Refused(Refusal),
    /// The node could not read or write its own state.
    Failed(anyhow::Error),
}

impl From<Refusal> for DeliveryError {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

/// What was queued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// The request's identity: the digest of its canonical body.
    pub request_digest: String,
    pub operation: String,
    /// The ledger head the node was at, which the request is pinned to.
    pub ledger_head: String,
    /// The same request was already in the inbox; nothing was written.
    pub already_queued: bool,
}

/// Verify a submitted request and queue it with its inputs.
///
/// `submitted_by` is the fingerprint of the key that authenticated the
/// delivery. It must be the request's signer: a delivery cannot launder
/// another key's request through its own authority.
///
/// `arrived_local` is whether the delivery reached this node on its own
/// machine: the operator socket, or the command writing the inbox itself.
/// The delivery's writer says so; it is recorded beside the queued request
/// and is never read from the signed request.
pub fn accept(
    app_root: &Path,
    node: &NodeIdentity,
    submitted_by: &str,
    request: &SignedRequest,
    inputs: &BTreeMap<String, Vec<u8>>,
    now_secs: u64,
    arrived_local: bool,
) -> Result<Accepted, DeliveryError> {
    accept_with(
        app_root,
        node,
        submitted_by,
        request,
        inputs,
        now_secs,
        arrived_local,
        &|_, _| Ok(()),
    )
}

/// [`accept`] with one step before anything is queued: `before_queue` is given
/// the judged request and its digest, and a refusal from it answers the
/// delivery with nothing queued. It runs only for a request the envelope, the
/// ledger and the pins have already admitted, so work that touches the network
/// is never done for a caller that was not allowed to ask.
#[allow(clippy::too_many_arguments)]
pub fn accept_with(
    app_root: &Path,
    node: &NodeIdentity,
    submitted_by: &str,
    request: &SignedRequest,
    inputs: &BTreeMap<String, Vec<u8>>,
    now_secs: u64,
    arrived_local: bool,
    before_queue: &dyn Fn(&SignedRequest, &str) -> Result<(), Refusal>,
) -> Result<Accepted, DeliveryError> {
    let bytes = request.to_bytes().map_err(|error| {
        DeliveryError::Refused(Refusal::new(RefusalReason::Malformed, format!("{error:#}")))
    })?;
    // The bytes are what the applier reads back, so they are what is checked.
    let request = SignedRequest::parse(&bytes)
        .map_err(|error| DeliveryError::Refused(Refusal::unparsed(&error)))?;
    let body = &request.body;
    if body.signer_fingerprint != submitted_by {
        return Err(Refusal::new(
            RefusalReason::UnknownSigner,
            "the request is signed by another key than the one delivering it",
        )
        .into());
    }
    let limits = super::limits::read(app_root).map_err(DeliveryError::Failed)?;
    Envelope {
        app_root,
        node,
        now: now_secs,
        enforce_clock: true,
        arrived_local,
        limits,
    }
    .check(&request)?;
    // The envelope refused a node that records no limits.
    let max_inbox = limits.map_or(usize::MAX, |limits| limits.max_inbox_requests as usize);
    let request_digest = request
        .digest()
        .map_err(|error| DeliveryError::Failed(error.context("digest the request")))?;
    let spec = lookup(&body.operation).ok_or_else(|| {
        Refusal::new(
            RefusalReason::UnknownOperation,
            format!("this node has no operation `{}`", body.operation),
        )
    })?;

    let store = Store::for_app_root(app_root);
    store
        .create_layout()
        .map_err(|error| DeliveryError::Failed(error.context("prepare the inbox")))?;
    let state = Ledger::new(&store, node)
        .load()
        .map_err(|error| DeliveryError::Failed(error.context("verify the ledger")))?;
    if state.request_digests.contains(&request_digest) {
        return Err(Refusal::new(
            RefusalReason::Replayed,
            "the request digest is already in the ledger",
        )
        .into());
    }
    let pinned = body.precondition.get(FACT_LEDGER_HEAD);
    if pinned != Some(&state.head) {
        return Err(Refusal::new(
            RefusalReason::StaleLedgerHead,
            "the request was not signed against this node's current ledger head",
        )
        .into());
    }
    check_pins(app_root, spec, body, &state.head)?;
    before_queue(&request, &request_digest)?;

    let wanted: BTreeSet<&String> = body.inputs.values().collect();
    for given in inputs.keys() {
        if !wanted.contains(given) {
            return Err(Refusal::new(
                RefusalReason::InvalidInputs,
                format!("input {given} is not one the request names"),
            )
            .into());
        }
    }
    for (slot, digest) in &body.inputs {
        let definition = spec.slot(slot).ok_or_else(|| {
            Refusal::new(
                RefusalReason::InvalidInputs,
                format!("`{}` has no input slot `{slot}`", spec.id),
            )
        })?;
        let Some(bytes) = inputs.get(digest) else {
            return Err(Refusal::new(
                RefusalReason::InputMissing,
                format!("input `{slot}` ({digest}) was not delivered"),
            )
            .into());
        };
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > definition.max_bytes {
            return Err(Refusal::new(
                RefusalReason::InputOversized,
                format!(
                    "input `{slot}` exceeds its {} byte bound",
                    definition.max_bytes
                ),
            )
            .into());
        }
        if lillux::sha256_hex(bytes) != *digest {
            return Err(Refusal::new(
                RefusalReason::InputMismatch,
                format!("input `{slot}` does not hash to the digest the request pinned"),
            )
            .into());
        }
    }

    let name = lillux::sha256_hex(&bytes);
    let accepted = Accepted {
        request_digest,
        operation: body.operation.clone(),
        ledger_head: state.head.clone(),
        already_queued: false,
    };
    match store.read_request(&name) {
        Ok(Read::Missing) => {}
        Ok(Read::Bytes(queued)) if queued == bytes => {
            return Ok(Accepted {
                already_queued: true,
                ..accepted
            });
        }
        Ok(Read::Bytes(_) | Read::TooLarge) => {
            return Err(DeliveryError::Failed(anyhow::anyhow!(
                "the inbox holds another document under the name {name}"
            )));
        }
        Err(error) => return Err(DeliveryError::Failed(error.context("read the inbox"))),
    }
    let queued = store
        .list_inbox(Some(max_inbox))
        .map_err(|error| DeliveryError::Failed(error.context("list the inbox")))?;
    if queued.overflow || queued.requests.len() >= max_inbox {
        return Err(Refusal::new(
            RefusalReason::InboxFull,
            format!("the inbox already holds {max_inbox} requests"),
        )
        .into());
    }
    queue_with_cleanup(&store, inputs, || {
        if arrived_local {
            store.record_local_arrival(&name)?;
        }
        store.queue_request(&name, &bytes)
    })
    .map_err(DeliveryError::Failed)?;
    Ok(accepted)
}

/// [`accept`] for a request the node's own operator signed, queued into the
/// inbox of the node on this machine, running or not. The operator's key is
/// the delivering key: a delivery cannot name another.
pub fn accept_local(
    app_root: &Path,
    request: &SignedRequest,
    inputs: &BTreeMap<String, Vec<u8>>,
) -> Result<Accepted, DeliveryError> {
    let node = local_node(app_root).map_err(DeliveryError::Failed)?;
    accept(
        app_root,
        &node,
        &request.body.signer_fingerprint,
        request,
        inputs,
        lillux::time::unix_secs_now(),
        // The command writes the node's own inbox on this machine.
        true,
    )
}

fn local_node(app_root: &Path) -> Result<NodeIdentity> {
    super::apply::node_identity(app_root)
        .map_err(|error| anyhow::anyhow!("{error}"))?
        .context("the node has no identity; it is not initialized")
}

/// [`facts_report`] for a node read from its volume, running or not.
pub fn local_facts_report(app_root: &Path, signer: Option<&str>) -> Result<Value> {
    facts_report(app_root, &local_node(app_root)?, signer)
}

/// [`signer_report`] for a node read from its volume, running or not.
pub fn local_signer_report(app_root: &Path, fingerprint: &str) -> Result<Value> {
    Ok(signer_report(app_root, &local_node(app_root)?, fingerprint))
}

/// [`status_report`] for a node read from its volume, running or not.
pub fn local_status_report(app_root: &Path) -> Result<Value> {
    status_report(app_root, &local_node(app_root)?)
}

/// Queue the inputs, then the request. When the request cannot be queued the
/// inputs written for it are removed again (those that were already in the
/// inbox belong to another request and stay), so a failed delivery leaves
/// nothing behind. A clean-up failure is named in the error.
fn queue_with_cleanup(
    store: &Store,
    inputs: &BTreeMap<String, Vec<u8>>,
    queue_request: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let mut written = Vec::new();
    let outcome = (|| {
        for (digest, bytes) in inputs {
            let present = store.inbox_dir().join(format!("{digest}.input")).exists();
            store.queue_input(digest, bytes)?;
            if !present {
                written.push(digest.clone());
            }
        }
        queue_request()
    })();
    let Err(error) = outcome else {
        return Ok(());
    };
    let mut leftovers = Vec::new();
    for digest in &written {
        if let Err(remove) = store.remove_input(digest) {
            leftovers.push(format!("{digest}: {remove:#}"));
        }
    }
    if leftovers.is_empty() {
        Err(error.context("queue the request"))
    } else {
        Err(error.context(format!(
            "queue the request; inputs left in the inbox: {}",
            leftovers.join("; ")
        )))
    }
}

/// The node's offline-operation facts and ledger tip, for the operator who
/// signs against them. With `signer`, the report also says under what
/// authority that key signs on this node ([`signer_report`]).
pub fn facts_report(app_root: &Path, node: &NodeIdentity, signer: Option<&str>) -> Result<Value> {
    let store = Store::for_app_root(app_root);
    let state = Ledger::new(&store, node)
        .load()
        .context("verify the offline-operation ledger")?;
    let mut report = json!({
        "node_fingerprint": node.fingerprint(),
        "facts": measure(app_root, &state.head),
        "ledger_head": state.head,
        "ledger_sequence": state.last_sequence,
    });
    // The limits the signer reads; a node that records none reports none, and
    // the signer refuses.
    if let Some(limits) = super::limits::read(app_root)? {
        report["offline_limits"] = serde_json::to_value(limits)?;
    }
    if let Some(fingerprint) = signer {
        report["signer"] = signer_report(app_root, node, fingerprint);
    }
    Ok(report)
}

/// The closed codes of `signer.grant_error_code`: lowercase letters, digits
/// and `_` only, never message text, since a non-operator reads them.
pub const GRANT_ERROR_CODE_GRANT_UNVERIFIABLE: &str = "grant_unverifiable";

/// Under what authority the key `fingerprint` signs a request for this node,
/// as the startup applier will judge it: the local operator, whose authority
/// is the key on the volume and who names no grant, or a grant, whose current
/// digest and origin site a request must name. A key with neither, or whose
/// grant cannot be verified, gets a null `grant_digest` and, when there is
/// one, the reason in `grant_error`. Read afresh for every report, so a grant
/// replaced since is reported as it now stands.
pub fn signer_report(app_root: &Path, node: &NodeIdentity, fingerprint: &str) -> Value {
    // `grant_error_code` is the closed form a non-operator may read; the
    // free-text `grant_error` stays operator-only.
    let ungranted = |code: Option<&str>, error: Option<String>| {
        json!({
            "fingerprint": fingerprint,
            "grant_digest": Value::Null,
            "grant_error": error,
            "grant_error_code": code,
        })
    };
    let directory = super::envelope::authorized_keys_dir(app_root);
    match ryeos_node_runtime::identity::load_verified_authorized_key(fingerprint, &directory, node)
    {
        Ok(Some(grant)) => json!({
            "fingerprint": fingerprint,
            "principal_class": grant.principal_class.as_str(),
            "grant_digest": grant.source_file_hash,
            "origin_site_id": grant.configured_origin_site_id,
        }),
        Ok(None) => ungranted(None, None),
        Err(error) => ungranted(
            Some(GRANT_ERROR_CODE_GRANT_UNVERIFIABLE),
            Some(format!("{error:#}")),
        ),
    }
}

/// The ledger tip, what waits in the inbox, the newest receipts and the
/// refusals on record. Never input bytes.
pub fn status_report(app_root: &Path, node: &NodeIdentity) -> Result<Value> {
    let store = Store::for_app_root(app_root);
    let ledger = Ledger::new(&store, node);
    let state = ledger
        .load()
        .context("verify the offline-operation ledger")?;
    let mut queued = Vec::new();
    let max_inbox = super::limits::read(app_root)?.map(|limits| limits.max_inbox_requests as usize);
    for name in store.list_inbox(max_inbox)?.requests {
        let Ok(Read::Bytes(bytes)) = store.read_request(&name) else {
            continue;
        };
        let Ok(request) = SignedRequest::parse(&bytes) else {
            continue;
        };
        queued.push(json!({
            "request_digest": request.digest()?,
            "operation": request.body.operation,
            "signer_fingerprint": request.body.signer_fingerprint,
            "not_after": request.body.not_after,
        }));
    }
    let receipts: Vec<Value> = ledger
        .recent(&state, STATUS_RECEIPTS)?
        .iter()
        .map(|receipt| {
            let result = &receipt.body.result;
            let mut item = json!({
                "sequence": receipt.body.sequence,
                "request_digest": receipt.body.request_digest,
                "operation": receipt.body.request.body.operation,
                "recorded_at": receipt.body.recorded_at,
                // An operation may record a refusal as its result: the request
                // was consumed and nothing was done. The outcome and its closed
                // code are the first things a reader of the status needs. A
                // plan stopped part-way carries its code on the refused stage.
                "outcome": result.get("outcome").and_then(Value::as_str),
                "code": result
                    .get("code")
                    .or_else(|| result.pointer("/refused/code"))
                    .and_then(Value::as_str),
            });
            // A plan stopped part-way: which stage stopped it, what is
            // installed, and what is still staged.
            if let (Some(object), Some(stopped_at)) = (
                item.as_object_mut(),
                result.pointer("/refused/name").and_then(Value::as_str),
            ) {
                object.insert("stopped_at".to_owned(), json!(stopped_at));
                for field in ["applied", "still_staged"] {
                    if let Some(names) = result.get(field) {
                        object.insert(field.to_owned(), names.clone());
                    }
                }
            }
            item
        })
        .collect();
    let refusals: Vec<Value> = store
        .refusals()?
        .iter()
        .map(|refusal| {
            json!({
                "request_digest": refusal.body.request_digest,
                "reason": refusal.body.reason.code(),
                "occurrences": refusal.body.occurrences,
                "last_seen": refusal.body.last_seen,
            })
        })
        .collect();
    Ok(json!({
        "node_fingerprint": node.fingerprint(),
        "ledger_head": state.head,
        "ledger_sequence": state.last_sequence,
        "queued": queued,
        "receipts": receipts,
        "refusals": refusals,
    }))
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use lillux::crypto::Ed25519SigningKey;
    use ryeos_engine::roots::RuntimeRoot;
    use ryeos_node_runtime::identity::{WildcardPolicy, reconcile_authorized_key_toml_scopes};

    use super::*;
    use crate::offline_operation::contract::{REQUEST_SCHEMA, RequestBody};
    use crate::offline_operation::envelope::authorized_keys_dir;
    use crate::offline_operation::facts::MANDATORY_FACTS;
    use crate::offline_operation::read_facts;

    const SITE: &str = "site:origin-a";
    const RESTART_SCOPE: &str = "ryeos.offline.node.allow-restart";

    struct Fixture {
        root: tempfile::TempDir,
        node: NodeIdentity,
        operator: Ed25519SigningKey,
    }

    fn fixture() -> Fixture {
        crate::offline_operation::limits::test_limits::set(Some(
            crate::offline_operation::limits::test_limits::FIXTURE,
        ));
        let root = tempfile::tempdir().unwrap();
        let runtime = RuntimeRoot::new(root.path().to_path_buf());
        let node = NodeIdentity::create(&runtime.node_signing_key_path()).unwrap();
        let operator =
            lillux::crypto::create_signing_key(&runtime.operator_signing_key_path()).unwrap();
        node.write_public_identity(&ryeos_engine::trust::node_public_identity_path(root.path()))
            .unwrap();
        ryeos_node_runtime::operator_identity::test_support::write_operator_records_for_key(
            root.path(),
            node.signing_key(),
            &operator,
        );
        std::fs::create_dir_all(runtime.state()).unwrap();
        // The operator holds the grant genesis gives a first holder.
        let directory = crate::offline_operation::envelope::authorized_keys_dir(root.path());
        std::fs::create_dir_all(&directory).unwrap();
        crate::init::genesis::write_genesis_grant(
            &directory,
            &operator.public_key(),
            &crate::init::genesis::first_holder_content(
                &ryeos_node_runtime::operator_identity::test_support::holder_identity(
                    root.path(),
                    &operator.public_key(),
                ),
                "full",
                None,
            ),
            Some(ryeos_node_runtime::condition::KeyCustody::NodeVolumeFile),
            &ryeos_node_runtime::grant_body::test_identity(),
            node.signing_key(),
            "2026-01-01T00:00:00Z",
            None,
        )
        .unwrap();
        Fixture {
            root,
            node,
            operator,
        }
    }

    fn fingerprint(key: &Ed25519SigningKey) -> String {
        lillux::signature::compute_fingerprint(&key.public_key())
    }

    fn stamp(offset_secs: i64) -> String {
        lillux::time::iso8601_from_unix_secs(
            lillux::time::unix_secs_now()
                .checked_add_signed(offset_secs)
                .unwrap(),
        )
    }

    impl Fixture {
        fn path(&self) -> &Path {
            self.root.path()
        }

        fn body(&self) -> RequestBody {
            let facts = read_facts(self.path()).unwrap();
            let spec = lookup("node.allow-restart").unwrap();
            RequestBody {
                schema: REQUEST_SCHEMA.to_owned(),
                node_fingerprint: self.node.fingerprint().to_owned(),
                signer_fingerprint: fingerprint(&self.operator),
                signer_grant_digest: Some(lillux::sha256_hex(
                    &std::fs::read(
                        authorized_keys_dir(self.path())
                            .join(format!("{}.toml", fingerprint(&self.operator))),
                    )
                    .unwrap(),
                )),
                signer_origin_site_id: None,
                operation: "node.allow-restart".to_owned(),
                arguments: json!({}),
                inputs: BTreeMap::new(),
                expected_result: BTreeMap::new(),
                precondition: MANDATORY_FACTS
                    .iter()
                    .chain(spec.preconditions)
                    .map(|fact| ((*fact).to_owned(), facts[*fact].clone()))
                    .collect(),
                issued_at: stamp(-30),
                not_after: stamp(3600),
            }
        }

        fn signed(&self, body: RequestBody) -> SignedRequest {
            SignedRequest::sign(body, &self.operator).unwrap()
        }

        fn submit(&self, request: &SignedRequest) -> Result<Accepted, DeliveryError> {
            accept(
                self.path(),
                &self.node,
                &request.body.signer_fingerprint,
                request,
                &BTreeMap::new(),
                lillux::time::unix_secs_now(),
                true,
            )
        }

        fn grant(
            &self,
            key: &Ed25519SigningKey,
            scopes: &[&str],
            wildcard: WildcardPolicy,
        ) -> String {
            let fp = fingerprint(key);
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes());
            let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
            let directory = authorized_keys_dir(self.path());
            reconcile_authorized_key_toml_scopes(
                &directory,
                &fp,
                &encoded,
                &ryeos_node_runtime::identity::GrantContent::for_tests("remote operator", &scopes),
                "2026-01-01T00:00:00Z",
                &ryeos_node_runtime::identity::GrantTerms::for_tests(),
                &self.node,
                wildcard,
                false,
                Some(SITE),
                true,
            )
            .unwrap();
            lillux::sha256_hex(&std::fs::read(directory.join(format!("{fp}.toml"))).unwrap())
        }

        fn inbox(&self) -> Vec<String> {
            let mut names: Vec<String> =
                std::fs::read_dir(Store::for_app_root(self.path()).inbox_dir())
                    .map(|entries| {
                        entries
                            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                            .collect()
                    })
                    .unwrap_or_default();
            names.sort();
            names
        }
    }

    fn refused(result: Result<Accepted, DeliveryError>) -> RefusalReason {
        match result {
            Err(DeliveryError::Refused(refusal)) => refusal.reason,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    fn machine_only_operation() -> &'static crate::offline_operation::table::OperationSpec {
        crate::offline_operation::table::operations()
            .iter()
            .find(|spec| spec.local_socket_only)
            .expect("the table has an operation that needs the machine")
    }

    fn signed_for_machine_only(fx: &Fixture) -> SignedRequest {
        let mut body = fx.body();
        body.operation = machine_only_operation().id.to_owned();
        fx.signed(body)
    }

    /// What the envelope answers one request, as the refusal's reason, or
    /// `None` when it passed the checks this table is about: a refusal for
    /// the request's own shape or the node's facts is not one of them.
    fn judged(
        fx: &Fixture,
        key: &Ed25519SigningKey,
        grant: String,
        site: Option<&str>,
        operation: &str,
        arrived_local: bool,
    ) -> Option<(RefusalReason, String)> {
        let mut body = fx.body();
        body.operation = operation.to_owned();
        body.signer_fingerprint = fingerprint(key);
        body.signer_grant_digest = Some(grant);
        body.signer_origin_site_id = site.map(str::to_owned);
        let request = SignedRequest::sign(body, key).unwrap();
        match accept(
            fx.path(),
            &fx.node,
            &request.body.signer_fingerprint,
            &request,
            &BTreeMap::new(),
            lillux::time::unix_secs_now(),
            arrived_local,
        ) {
            Err(DeliveryError::Refused(refusal)) => Some((refusal.reason, refusal.detail)),
            _ => None,
        }
    }

    /// Every offline operation, judged by its exact capability alone: the
    /// capability is a named entry, a wildcard and the full role do not meet
    /// it, and an operation that must be asked for on the node's own machine
    /// carries that condition on its entry, so the same capability granted
    /// without the condition works from a remote site.
    #[test]
    fn every_offline_operation_is_judged_by_its_exact_capability_and_its_arrival_condition() {
        let fx = fixture();
        for spec in crate::offline_operation::table::operations() {
            let scope = spec.scope();

            // No entry naming it: refused, naming the capability.
            let other = lillux::crypto::generate_signing_key();
            let other_scope = crate::offline_operation::table::operations()
                .iter()
                .map(|candidate| candidate.scope())
                .find(|candidate| *candidate != scope)
                .unwrap();
            let grant = fx.grant(&other, &[other_scope.as_str()], WildcardPolicy::Reject);
            let (reason, detail) = judged(&fx, &other, grant, Some(SITE), spec.id, false)
                .unwrap_or_else(|| panic!("{}: a key with no entry for it was admitted", spec.id));
            assert_eq!(reason, RefusalReason::ScopeNotGranted, "{}", spec.id);
            assert!(detail.contains(&scope), "{}: {detail}", spec.id);

            // A wildcard on the machine meets no exact entry.
            let wildcard = lillux::crypto::generate_signing_key();
            reconcile_authorized_key_toml_scopes(
                &authorized_keys_dir(fx.path()),
                &fingerprint(&wildcard),
                &base64::engine::general_purpose::STANDARD
                    .encode(wildcard.public_key().raw_bytes()),
                &ryeos_node_runtime::identity::GrantContent::for_tests(
                    "local wildcard",
                    &["*".to_owned()],
                ),
                "2026-01-01T00:00:00Z",
                &ryeos_node_runtime::identity::GrantTerms::for_tests(),
                &fx.node,
                WildcardPolicy::AllowBootstrap,
                false,
                None,
                true,
            )
            .unwrap();
            let digest = lillux::sha256_hex(
                &std::fs::read(
                    authorized_keys_dir(fx.path()).join(format!("{}.toml", fingerprint(&wildcard))),
                )
                .unwrap(),
            );
            let (reason, _) = judged(&fx, &wildcard, digest, None, spec.id, true)
                .unwrap_or_else(|| panic!("{}: a wildcard holder was admitted", spec.id));
            assert_eq!(reason, RefusalReason::ScopeNotGranted, "{}", spec.id);

            // The node's genesis entry for it: the arrival condition is
            // there exactly when the operation asks for it.
            let operator_digest = fx.body().signer_grant_digest.unwrap();
            let over_http = judged(
                &fx,
                &fx.operator,
                operator_digest.clone(),
                None,
                spec.id,
                false,
            );
            let on_machine = judged(&fx, &fx.operator, operator_digest, None, spec.id, true);
            assert_eq!(
                matches!(over_http, Some((RefusalReason::ConditionUnmet, _))),
                spec.local_socket_only,
                "{}: {over_http:?}",
                spec.id
            );
            assert!(
                !matches!(
                    on_machine,
                    Some((
                        RefusalReason::ConditionUnmet | RefusalReason::ScopeNotGranted,
                        _
                    ))
                ),
                "{}: {on_machine:?}",
                spec.id
            );

            // The same capability granted as an exact entry without the
            // condition works from a remote site.
            let remote = lillux::crypto::generate_signing_key();
            let grant = fx.grant(&remote, &[scope.as_str()], WildcardPolicy::Reject);
            let remote_result = judged(&fx, &remote, grant, Some(SITE), spec.id, false);
            assert!(
                !matches!(
                    remote_result,
                    Some((
                        RefusalReason::ConditionUnmet | RefusalReason::ScopeNotGranted,
                        _
                    ))
                ),
                "{}: {remote_result:?}",
                spec.id
            );
        }
    }

    #[test]
    fn a_genesis_grant_signs_a_machine_only_operation_only_for_a_local_arrival() {
        let fx = fixture();
        let request = signed_for_machine_only(&fx);
        let over_http = accept(
            fx.path(),
            &fx.node,
            &request.body.signer_fingerprint,
            &request,
            &BTreeMap::new(),
            lillux::time::unix_secs_now(),
            false,
        );
        let detail = match over_http {
            Err(DeliveryError::Refused(refusal)) => {
                assert_eq!(refusal.reason, RefusalReason::ConditionUnmet);
                refusal.detail
            }
            other => panic!("expected a refusal, got {other:?}"),
        };
        assert!(detail.contains("local_socket"), "{detail}");
        let over_socket = accept(
            fx.path(),
            &fx.node,
            &request.body.signer_fingerprint,
            &request,
            &BTreeMap::new(),
            lillux::time::unix_secs_now(),
            true,
        );
        if let Err(DeliveryError::Refused(refusal)) = over_socket {
            assert_ne!(
                refusal.reason,
                RefusalReason::ConditionUnmet,
                "the socket arrival meets the condition: {}",
                refusal.detail
            );
        }
    }

    #[test]
    fn an_exact_entry_without_the_condition_admits_a_remote_request() {
        let fx = fixture();
        let operation = machine_only_operation();
        let key = lillux::crypto::generate_signing_key();
        let scope = operation.scope();
        let grant = fx.grant(&key, &[scope.as_str()], WildcardPolicy::Reject);
        let mut body = fx.body();
        body.operation = operation.id.to_owned();
        body.signer_fingerprint = fingerprint(&key);
        body.signer_grant_digest = Some(grant);
        body.signer_origin_site_id = Some(SITE.to_owned());
        let request = SignedRequest::sign(body, &key).unwrap();
        let result = accept(
            fx.path(),
            &fx.node,
            &request.body.signer_fingerprint,
            &request,
            &BTreeMap::new(),
            lillux::time::unix_secs_now(),
            false,
        );
        if let Err(DeliveryError::Refused(refusal)) = result {
            assert_ne!(
                refusal.reason,
                RefusalReason::ConditionUnmet,
                "{}",
                refusal.detail
            );
            assert_ne!(
                refusal.reason,
                RefusalReason::ScopeNotGranted,
                "{}",
                refusal.detail
            );
        }
    }

    #[test]
    fn a_wildcard_holder_without_the_exact_entry_is_refused_a_machine_only_operation() {
        let fx = fixture();
        let operation = machine_only_operation();
        let key = lillux::crypto::generate_signing_key();
        // A signer on this machine holding `*` and no exact entry.
        reconcile_authorized_key_toml_scopes(
            &authorized_keys_dir(fx.path()),
            &fingerprint(&key),
            &base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes()),
            &ryeos_node_runtime::identity::GrantContent::for_tests(
                "local wildcard",
                &["*".to_owned()],
            ),
            "2026-01-01T00:00:00Z",
            &ryeos_node_runtime::identity::GrantTerms::for_tests(),
            &fx.node,
            WildcardPolicy::AllowBootstrap,
            false,
            None,
            true,
        )
        .unwrap();
        let mut body = fx.body();
        body.operation = operation.id.to_owned();
        body.signer_fingerprint = fingerprint(&key);
        body.signer_grant_digest = Some(lillux::sha256_hex(
            &std::fs::read(
                authorized_keys_dir(fx.path()).join(format!("{}.toml", fingerprint(&key))),
            )
            .unwrap(),
        ));
        let request = SignedRequest::sign(body, &key).unwrap();
        let result = accept(
            fx.path(),
            &fx.node,
            &request.body.signer_fingerprint,
            &request,
            &BTreeMap::new(),
            lillux::time::unix_secs_now(),
            true,
        );
        assert_eq!(refused(result), RefusalReason::ScopeNotGranted);
    }

    #[test]
    fn only_a_local_delivery_leaves_a_local_arrival_record() {
        let fx = fixture();
        let request = fx.signed(fx.body());
        let name = lillux::sha256_hex(&request.to_bytes().unwrap());
        fx.submit(&request).unwrap();
        let store = Store::for_app_root(fx.path());
        assert!(store.arrived_local(&name));
        store.remove_request(&name).unwrap();
        assert!(!store.arrived_local(&name), "removed with its request");
        let network = fx.signed(fx.body());
        let network_name = lillux::sha256_hex(&network.to_bytes().unwrap());
        accept(
            fx.path(),
            &fx.node,
            &network.body.signer_fingerprint,
            &network,
            &BTreeMap::new(),
            lillux::time::unix_secs_now(),
            false,
        )
        .unwrap();
        assert!(!store.arrived_local(&network_name));
    }

    #[test]
    fn a_valid_request_is_queued_for_the_next_startup() {
        let fx = fixture();
        let request = fx.signed(fx.body());
        let accepted = fx.submit(&request).unwrap();
        assert_eq!(accepted.request_digest, request.digest().unwrap());
        assert_eq!(accepted.operation, "node.allow-restart");
        assert!(!accepted.already_queued);
        let name = format!("{}.json", lillux::sha256_hex(&request.to_bytes().unwrap()));
        assert_eq!(fx.inbox(), [name]);
        // The startup applier takes it from there.
        let report = crate::offline_operation::apply_pending_offline_operations(
            fx.path(),
            &crate::offline_operation::BareHost,
        )
        .unwrap();
        assert_eq!(report.applied.len(), 1, "{:?}", report.refused);
        assert!(fx.inbox().is_empty());
    }

    #[test]
    fn submitting_twice_queues_once() {
        let fx = fixture();
        let request = fx.signed(fx.body());
        fx.submit(&request).unwrap();
        let again = fx.submit(&request).unwrap();
        assert!(again.already_queued);
        assert_eq!(fx.inbox().len(), 1);
    }

    #[test]
    fn a_refusal_before_queueing_queues_nothing_and_runs_only_for_a_judged_request() {
        let fx = fixture();
        let request = fx.signed(fx.body());
        let called = std::cell::Cell::new(0);
        let refuse = |_: &SignedRequest, digest: &str| {
            called.set(called.get() + 1);
            assert_eq!(digest.len(), 64);
            Err(Refusal::new(
                RefusalReason::PreconditionFailed,
                "the set could not be staged",
            ))
        };
        let outcome = accept_with(
            fx.path(),
            &fx.node,
            &request.body.signer_fingerprint,
            &request,
            &BTreeMap::new(),
            lillux::time::unix_secs_now(),
            true,
            &refuse,
        );
        assert_eq!(refused(outcome), RefusalReason::PreconditionFailed);
        assert_eq!(called.get(), 1);
        assert!(fx.inbox().is_empty(), "nothing was queued");

        // A forged request is refused by the envelope before the step runs.
        let mut forged = fx.signed(fx.body());
        forged.body.arguments = json!({ "tampered": true });
        let outcome = accept_with(
            fx.path(),
            &fx.node,
            &forged.body.signer_fingerprint,
            &forged,
            &BTreeMap::new(),
            lillux::time::unix_secs_now(),
            true,
            &refuse,
        );
        assert_eq!(refused(outcome), RefusalReason::BadSignature);
        assert_eq!(
            called.get(),
            1,
            "the step never ran for an unjudged request"
        );
    }

    /// The submit-time step of `node.bundle-set.update` reaches the network, so
    /// it must never run for a signer without the exact scope, nor for one
    /// that holds it without the local-socket condition arriving remotely.
    #[test]
    fn the_update_step_never_runs_for_a_signer_without_the_scope_or_off_the_local_socket() {
        let fx = fixture();
        let called = std::cell::Cell::new(0);
        let spy = |_: &SignedRequest, _: &str| {
            called.set(called.get() + 1);
            Ok(())
        };
        let deliver = |key: &Ed25519SigningKey, grant: String, site: Option<&str>, local: bool| {
            let mut body = fx.body();
            body.operation = "node.bundle-set.update".to_owned();
            body.signer_fingerprint = fingerprint(key);
            body.signer_grant_digest = Some(grant);
            body.signer_origin_site_id = site.map(str::to_owned);
            let request = SignedRequest::sign(body, key).unwrap();
            accept_with(
                fx.path(),
                &fx.node,
                &request.body.signer_fingerprint,
                &request,
                &BTreeMap::new(),
                lillux::time::unix_secs_now(),
                local,
                &spy,
            )
        };
        // A validly signed request from a key whose grant lacks the scope.
        let other = lillux::crypto::generate_signing_key();
        let grant = fx.grant(
            &other,
            &["ryeos.offline.node.allow-restart"],
            WildcardPolicy::Reject,
        );
        assert_eq!(
            refused(deliver(&other, grant, Some(SITE), false)),
            RefusalReason::ScopeNotGranted
        );
        // The same scope granted without the local-socket condition and
        // delivered from another machine is not enough either.
        let holder = lillux::crypto::generate_signing_key();
        let grant = fx.grant(
            &holder,
            &["ryeos.offline.node.bundle-set.update"],
            WildcardPolicy::Reject,
        );
        let outcome = deliver(&holder, grant, Some(SITE), false);
        let reason = refused(outcome);
        assert_eq!(reason, RefusalReason::NotDelegable, "off the local socket");
        assert_eq!(called.get(), 0, "the step never ran");
        assert!(fx.inbox().is_empty());
    }

    #[test]
    fn a_forged_signature_is_refused_and_nothing_is_queued() {
        let fx = fixture();
        let mut request = fx.signed(fx.body());
        request.body.arguments = json!({ "tampered": true });
        assert_eq!(refused(fx.submit(&request)), RefusalReason::BadSignature);
        assert!(fx.inbox().is_empty());
    }

    #[test]
    fn a_request_naming_no_grant_is_refused_at_submit_with_its_own_reason() {
        let fx = fixture();
        let mut body = fx.body();
        body.signer_grant_digest = None;
        assert_eq!(
            refused(fx.submit(&fx.signed(body))),
            RefusalReason::GrantMissing
        );
        assert!(fx.inbox().is_empty());
    }

    #[test]
    fn a_request_for_another_node_is_refused() {
        let fx = fixture();
        let mut body = fx.body();
        body.node_fingerprint = "c".repeat(64);
        assert_eq!(
            refused(fx.submit(&fx.signed(body))),
            RefusalReason::WrongNode
        );
        assert!(fx.inbox().is_empty());
    }

    #[test]
    fn a_request_signed_against_another_ledger_head_is_refused() {
        let fx = fixture();
        let mut body = fx.body();
        body.precondition
            .insert("ledger_head".to_owned(), "d".repeat(64));
        assert_eq!(
            refused(fx.submit(&fx.signed(body))),
            RefusalReason::StaleLedgerHead
        );
        assert!(fx.inbox().is_empty());
    }

    #[test]
    fn a_request_behind_an_applied_one_is_stale_and_an_applied_one_is_a_replay() {
        let fx = fixture();
        let stale = fx.signed(fx.body());
        let first = fx.signed({
            let mut body = fx.body();
            body.issued_at = stamp(-20);
            body
        });
        fx.submit(&first).unwrap();
        crate::offline_operation::apply_pending_offline_operations(
            fx.path(),
            &crate::offline_operation::BareHost,
        )
        .unwrap();
        assert_eq!(refused(fx.submit(&stale)), RefusalReason::StaleLedgerHead);
        // Resubmitting the applied request is a replay.
        assert_eq!(refused(fx.submit(&first)), RefusalReason::Replayed);
    }

    #[test]
    fn an_expired_request_is_refused() {
        let fx = fixture();
        let mut body = fx.body();
        body.issued_at = stamp(-10800);
        body.not_after = stamp(-7200);
        assert_eq!(refused(fx.submit(&fx.signed(body))), RefusalReason::Expired);
    }

    #[test]
    fn a_changed_fact_is_refused() {
        let fx = fixture();
        let mut body = fx.body();
        body.precondition
            .insert("init_completion".to_owned(), "e".repeat(64));
        assert_eq!(
            refused(fx.submit(&fx.signed(body))),
            RefusalReason::PreconditionFailed
        );
    }

    #[test]
    fn wildcard_grants_never_satisfy_an_offline_scope() {
        // A remote operator's grant is written with exact scopes only, so no
        // wildcard grant exists for the route to match against: the refusal
        // sits at the grant writer, before any request is delivered.
        let fx = fixture();
        for scopes in [vec!["*"], vec!["ryeos.*"]] {
            let key = lillux::crypto::generate_signing_key();
            let fp = fingerprint(&key);
            let encoded =
                base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes());
            let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
            let directory = authorized_keys_dir(fx.path());
            let error = reconcile_authorized_key_toml_scopes(
                &directory,
                &fp,
                &encoded,
                &ryeos_node_runtime::identity::GrantContent::for_tests("remote operator", &scopes),
                "2026-01-01T00:00:00Z",
                &ryeos_node_runtime::identity::GrantTerms::for_tests(),
                &fx.node,
                WildcardPolicy::AllowBootstrap,
                false,
                Some(SITE),
                true,
            )
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("remote grants require exact, non-wildcard scopes"),
                "{scopes:?}: {error:#}"
            );
            assert!(!directory.join(format!("{fp}.toml")).exists(), "{scopes:?}");
            // A remote body must name a grant digest to parse at all; with a
            // well-formed one the route reaches the signer lookup and finds
            // no grant.
            let mut body = fx.body();
            body.signer_fingerprint = fp;
            body.signer_grant_digest = Some("0".repeat(64));
            body.signer_origin_site_id = Some(SITE.to_owned());
            let request = SignedRequest::sign(body, &key).unwrap();
            assert_eq!(
                refused(fx.submit(&request)),
                RefusalReason::UnknownSigner,
                "{scopes:?}"
            );
        }
        assert!(fx.inbox().is_empty());
    }

    #[test]
    fn a_remote_principal_with_the_exact_scope_is_queued() {
        let fx = fixture();
        let key = lillux::crypto::generate_signing_key();
        let grant = fx.grant(&key, &[RESTART_SCOPE], WildcardPolicy::Reject);
        let mut body = fx.body();
        body.signer_fingerprint = fingerprint(&key);
        body.signer_grant_digest = Some(grant);
        body.signer_origin_site_id = Some(SITE.to_owned());
        let request = SignedRequest::sign(body, &key).unwrap();
        fx.submit(&request).unwrap();
        assert_eq!(fx.inbox().len(), 1);
    }

    #[test]
    fn a_delivery_cannot_carry_another_keys_request() {
        let fx = fixture();
        let request = fx.signed(fx.body());
        let result = accept(
            fx.path(),
            &fx.node,
            &"f".repeat(64),
            &request,
            &BTreeMap::new(),
            lillux::time::unix_secs_now(),
            true,
        );
        assert_eq!(refused(result), RefusalReason::UnknownSigner);
    }

    #[test]
    fn an_input_the_request_does_not_name_is_refused() {
        let fx = fixture();
        let request = fx.signed(fx.body());
        let stray = b"stray".to_vec();
        let result = accept(
            fx.path(),
            &fx.node,
            &request.body.signer_fingerprint,
            &request,
            &BTreeMap::from([(lillux::sha256_hex(&stray), stray)]),
            lillux::time::unix_secs_now(),
            true,
        );
        assert_eq!(refused(result), RefusalReason::InvalidInputs);
        assert!(fx.inbox().is_empty());
    }

    #[test]
    fn a_request_that_cannot_be_queued_takes_its_inputs_back() {
        let fx = fixture();
        let store = Store::for_app_root(fx.path());
        store.create_layout().unwrap();
        let kept = b"already queued for another request".to_vec();
        let kept_digest = lillux::sha256_hex(&kept);
        store.queue_input(&kept_digest, &kept).unwrap();
        let fresh = b"written for this delivery".to_vec();
        let inputs = BTreeMap::from([
            (kept_digest.clone(), kept),
            (lillux::sha256_hex(&fresh), fresh),
        ]);
        let result = queue_with_cleanup(&store, &inputs, || anyhow::bail!("disk full"));
        assert!(format!("{:#}", result.unwrap_err()).contains("disk full"));
        assert_eq!(fx.inbox(), [format!("{kept_digest}.input")]);
        // With nothing else queued, a refused delivery leaves an empty inbox.
        store.remove_input(&kept_digest).unwrap();
        let alone = BTreeMap::from([(lillux::sha256_hex(b"x"), b"x".to_vec())]);
        assert!(queue_with_cleanup(&store, &alone, || anyhow::bail!("no")).is_err());
        assert!(fx.inbox().is_empty());
    }

    #[test]
    fn a_full_inbox_refuses_further_requests() {
        let fx = fixture();
        let store = Store::for_app_root(fx.path());
        store.create_layout().unwrap();
        for index in 0..crate::offline_operation::limits::test_limits::FIXTURE.max_inbox_requests {
            std::fs::write(store.inbox_dir().join(format!("{index:064x}.json")), b"{}").unwrap();
        }
        let request = fx.signed(fx.body());
        assert_eq!(refused(fx.submit(&request)), RefusalReason::InboxFull);
    }

    #[test]
    fn the_inbox_bound_is_the_recorded_limit() {
        use crate::offline_operation::limits::test_limits;
        let fx = fixture();
        test_limits::set(Some(ryeos_node_runtime::offline_limits::OfflineLimits {
            max_inbox_requests: 2,
            ..test_limits::FIXTURE
        }));
        let store = Store::for_app_root(fx.path());
        store.create_layout().unwrap();
        for index in 0..2 {
            std::fs::write(store.inbox_dir().join(format!("{index:064x}.json")), b"{}").unwrap();
        }
        let request = fx.signed(fx.body());
        assert_eq!(refused(fx.submit(&request)), RefusalReason::InboxFull);
    }

    #[test]
    fn a_request_over_the_recorded_maximum_lifetime_is_refused_at_delivery() {
        use crate::offline_operation::limits::test_limits;
        let fx = fixture();
        test_limits::set(Some(ryeos_node_runtime::offline_limits::OfflineLimits {
            max_request_lifetime_secs: 600,
            default_request_lifetime_secs: 300,
            ..test_limits::FIXTURE
        }));
        let request = fx.signed(fx.body());
        assert_eq!(refused(fx.submit(&request)), RefusalReason::InvalidLifetime);
    }

    #[test]
    fn a_node_that_records_no_limits_refuses_every_request_typed() {
        use crate::offline_operation::limits::test_limits;
        let fx = fixture();
        test_limits::set(None);
        let request = fx.signed(fx.body());
        let reason = refused(fx.submit(&request));
        assert_eq!(reason, RefusalReason::OfflineLimitsUnconfigured);
        assert_eq!(reason.code(), "offline_limits_unconfigured");
        assert!(fx.inbox().is_empty());
    }

    #[test]
    fn the_facts_report_carries_the_recorded_limits_and_omits_them_when_none() {
        use crate::offline_operation::limits::{self, test_limits};
        let fx = fixture();
        let report = facts_report(fx.path(), &fx.node, None).unwrap();
        assert_eq!(limits::from_report(&report).unwrap(), test_limits::FIXTURE);
        test_limits::set(None);
        let report = facts_report(fx.path(), &fx.node, None).unwrap();
        assert!(limits::from_report(&report).is_err());
    }

    #[test]
    fn the_status_report_lists_what_waits_and_what_was_applied() {
        let fx = fixture();
        let request = fx.signed(fx.body());
        fx.submit(&request).unwrap();
        let waiting = status_report(fx.path(), &fx.node).unwrap();
        assert_eq!(waiting["queued"].as_array().unwrap().len(), 1);
        crate::offline_operation::apply_pending_offline_operations(
            fx.path(),
            &crate::offline_operation::BareHost,
        )
        .unwrap();
        let done = status_report(fx.path(), &fx.node).unwrap();
        assert!(done["queued"].as_array().unwrap().is_empty());
        assert_eq!(done["receipts"].as_array().unwrap().len(), 1);
        assert_eq!(done["ledger_sequence"], 1);
        let facts = facts_report(fx.path(), &fx.node, None).unwrap();
        assert_eq!(facts["ledger_head"], done["ledger_head"]);
        assert!(facts.get("signer").is_none());
    }

    #[test]
    fn facts_name_the_authority_the_signing_key_holds() {
        let fx = fixture();
        let operator = fingerprint(&fx.operator);
        let local = facts_report(fx.path(), &fx.node, Some(&operator)).unwrap();
        assert_eq!(local["signer"]["fingerprint"], operator.as_str());
        assert!(local["signer"].get("local_operator").is_none());
        assert_eq!(local["signer"]["principal_class"], "local_client");
        assert!(local["signer"]["grant_digest"].is_string());

        let key = lillux::crypto::generate_signing_key();
        let grant = fx.grant(&key, &[RESTART_SCOPE], WildcardPolicy::Reject);
        let remote = signer_report(fx.path(), &fx.node, &fingerprint(&key));
        assert!(remote.get("local_operator").is_none());
        assert_eq!(remote["grant_digest"], grant.as_str());
        assert_eq!(remote["origin_site_id"], SITE);
        assert_eq!(remote["principal_class"], "remote_principal");

        let stranger = fingerprint(&lillux::crypto::generate_signing_key());
        let ungranted = signer_report(fx.path(), &fx.node, &stranger);
        assert_eq!(ungranted["fingerprint"], stranger.as_str());
        assert!(ungranted["grant_digest"].is_null());
    }

    #[test]
    fn the_grant_error_codes_are_closed_identifiers() {
        let code = GRANT_ERROR_CODE_GRANT_UNVERIFIABLE;
        assert!(
            !code.is_empty()
                && code
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'),
            "{code}"
        );
    }
}
