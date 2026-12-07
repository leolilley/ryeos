//! The signed `node.bundle-set.update` operation's arguments, and the
//! evidence that lets a node-signed deployment authorization stand on the
//! operator request it names.
//!
//! A node-signed authorization is never authority alone. It is accepted only
//! with the operator-signed request it names, found either in flight (the
//! request being applied) or in the ledger (a receipt carries the signed
//! request it was applied under), and only when that request:
//! - re-verifies from its own bytes under the operator's key, signed by the
//!   local operator;
//! - is this operation;
//! - names the exact coordinate the selection carries; and
//! - has not authorized another selection (a receipt records exactly one
//!   selection hash).

use anyhow::{Context, Result, bail, ensure};
use lillux::crypto::VerifyingKey;
use ryeos_app::bundle_publication::consumer::OperatorRequestEvidence;
use ryeos_bundle_publication_contract::NodeBundleSelection;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::contract::{SignedReceipt, SignedRequest, is_digest};

/// The operation's id in the offline table.
pub const OPERATION_ID: &str = "node.bundle-set.update";

/// The exact catalog coordinate a signed update names. There is no channel
/// form: a signed request is deterministic, so the operator names the
/// coordinate itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExactCoordinate {
    pub catalog_publication_attestation_hash: String,
    pub catalog_publication_hash: String,
    pub catalog_snapshot_hash: String,
    pub set_attestation_hash: String,
    pub set_hash: String,
}

/// Whether a signed update may roll the catalog back. `Allowed` is accepted
/// only from the local operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogRollback {
    Refused,
    Allowed,
}

/// The arguments of `node.bundle-set.update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSetUpdateArguments {
    /// Name from the node's signed operator remote configuration, never a URL.
    pub catalog_remote: String,
    pub catalog_namespace: String,
    pub coordinate: ExactCoordinate,
    /// The digest of the `ryeos.bundle-set/v1` document the node would hold
    /// after the apply, compared before any copy.
    pub expected_bundle_set: String,
    /// Whether the coordinate may sit below the node's catalog high-water. The
    /// head rolled back to is exactly
    /// `coordinate.catalog_publication_attestation_hash`; applying never lowers
    /// the stored high-water. Always stated, never defaulted; who may sign
    /// `"allowed"` is judged by the signer class (the local operator only).
    pub catalog_rollback: CatalogRollback,
}

impl BundleSetUpdateArguments {
    pub fn validate(&self) -> Result<()> {
        for (label, value) in [
            (
                "catalog publication attestation",
                &self.coordinate.catalog_publication_attestation_hash,
            ),
            (
                "catalog publication",
                &self.coordinate.catalog_publication_hash,
            ),
            ("catalog snapshot", &self.coordinate.catalog_snapshot_hash),
            ("set attestation", &self.coordinate.set_attestation_hash),
            ("set", &self.coordinate.set_hash),
            ("expected bundle set", &self.expected_bundle_set),
        ] {
            ensure!(
                is_digest(value),
                "`{label}` is not a lowercase SHA-256 digest"
            );
        }
        ensure!(
            !self.catalog_remote.is_empty()
                && !self.catalog_remote.contains("://")
                && !self.catalog_remote.contains('/'),
            "`catalog_remote` is a configured remote's name, never a URL"
        );
        ensure!(
            !self.catalog_namespace.is_empty(),
            "`catalog_namespace` is empty"
        );
        Ok(())
    }
}

/// Where a receipt is found by its request digest. The ledger implements it.
///
/// An implementation returns only receipts whose node signature (and ledger
/// chain position) it has verified, never an unverified file: for a delegate
/// the request's own signature cannot be re-checked on read, so the
/// node-signed receipt is the evidence.
pub trait ReceiptSource: Send + Sync {
    fn receipt(&self, request_digest: &str) -> Result<Option<SignedReceipt>>;
}

/// The class of signer the envelope admitted a request under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerClass {
    /// The node's own operator key, with no grant.
    Operator,
    /// A remote principal admitted by an exact scope grant and the node's
    /// signed policy delegation.
    Delegate { grant_digest: String },
}

impl SignerClass {
    /// The class a request was admitted under, read from the request itself.
    pub fn of(request: &SignedRequest, operator_fingerprint: &str) -> Result<Self> {
        let body = &request.body;
        match (
            &body.signer_grant_digest,
            body.signer_fingerprint == operator_fingerprint,
        ) {
            (None, true) => Ok(Self::Operator),
            (Some(grant), _) => Ok(Self::Delegate {
                grant_digest: grant.clone(),
            }),
            (None, false) => bail!("a signer with no grant who is not the operator was admitted"),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Delegate { .. } => "delegate",
        }
    }
}

/// A `catalog_rollback: "allowed"` request from a delegate.
pub const ROLLBACK_NOT_DELEGABLE: &str = "catalog_rollback_not_delegable";

/// A refusal with a stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRefusal {
    pub code: &'static str,
    pub detail: String,
}

impl std::fmt::Display for EvidenceRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

impl std::error::Error for EvidenceRefusal {}

/// What a receipt's `result` records for this operation, beside whatever the
/// handler adds: the one selection the request authorized, the class of signer
/// admitted, and the rollback applied. Free-form result fields, no format.
pub fn receipt_result(
    selection: &NodeBundleSelection,
    class: &SignerClass,
    rollback: CatalogRollback,
) -> Result<Value> {
    Ok(receipt_result_for_hash(
        &selection_hash(selection)?,
        class,
        rollback,
    ))
}

/// [`receipt_result`] from the selection's hash, for a handler that holds the
/// prepared update's hash and not the selection document.
pub fn receipt_result_for_hash(
    selection_hash: &str,
    class: &SignerClass,
    rollback: CatalogRollback,
) -> Value {
    let mut result = serde_json::json!({
        "selection_hash": selection_hash,
        "signer_class": class.name(),
        "catalog_rollback": rollback,
    });
    if let SignerClass::Delegate { grant_digest } = class {
        result["grant_digest"] = Value::String(grant_digest.clone());
    }
    result
}

/// Judges that `request` is an admitted `node.bundle-set.update` whose
/// coordinate is the selection's, and returns the class it was admitted under
/// with its arguments. A request signed by the operator is re-verified from its
/// original bytes; a delegate's admission is the evidence (today's grants are
/// never re-read). `"allowed"` rollback is accepted only from the operator.
fn check_request(
    request: &SignedRequest,
    request_digest: &str,
    operator_fingerprint: &str,
    operator_key: &VerifyingKey,
    selection: &NodeBundleSelection,
) -> Result<(SignerClass, BundleSetUpdateArguments)> {
    ensure!(
        request.digest()? == request_digest,
        "the stored request does not hash to the digest the selection names"
    );
    ensure!(
        request.body.operation == OPERATION_ID,
        "the authorizing request is a `{}` request, not `{OPERATION_ID}`",
        request.body.operation
    );
    let class = SignerClass::of(request, operator_fingerprint)?;
    if class == SignerClass::Operator {
        request.verify_signature(operator_key)?;
    }
    let arguments: BundleSetUpdateArguments =
        serde_json::from_value(request.body.arguments.clone())
            .context("the authorizing request's arguments are not a bundle-set update")?;
    arguments.validate()?;
    if arguments.catalog_rollback == CatalogRollback::Allowed && class != SignerClass::Operator {
        return Err(EvidenceRefusal {
            code: ROLLBACK_NOT_DELEGABLE,
            detail: "only the local operator may allow a catalog rollback".to_owned(),
        }
        .into());
    }
    ensure!(
        arguments.coordinate.set_hash == selection.bundle_set_hash
            && Some(arguments.coordinate.set_attestation_hash.as_str())
                == selection.curated_set_attestation_hash.as_deref(),
        "the authorizing request names a different set than the selection"
    );
    Ok((class, arguments))
}

/// The canonical hash of a selection, as the authorization's subject.
pub fn selection_hash(selection: &NodeBundleSelection) -> Result<String> {
    Ok(lillux::cas::sha256_hex(
        lillux::canonical_json(&selection.to_value()?)?.as_bytes(),
    ))
}

/// Evidence for the handler applying the request right now: the authorization
/// is created inside the apply, so the request is in flight, not yet a receipt,
/// and the envelope has just admitted it.
pub struct InFlightEvidence<'a> {
    pub request: &'a SignedRequest,
    pub operator_fingerprint: &'a str,
    pub operator_key: &'a VerifyingKey,
}

impl OperatorRequestEvidence for InFlightEvidence<'_> {
    fn confirm(&self, request_digest: &str, selection: &NodeBundleSelection) -> Result<()> {
        check_request(
            self.request,
            request_digest,
            self.operator_fingerprint,
            self.operator_key,
            selection,
        )
        .map(|_| ())
    }
}

/// Evidence for every later reader: the node-signed receipt that records the
/// request is the admission record. It must exist, must record this selection
/// and no other, and must record the signer class and the rollback the request
/// carries.
pub struct LedgerEvidence<'a> {
    pub receipts: &'a dyn ReceiptSource,
    pub operator_fingerprint: &'a str,
    pub operator_key: &'a VerifyingKey,
}

impl OperatorRequestEvidence for LedgerEvidence<'_> {
    fn confirm(&self, request_digest: &str, selection: &NodeBundleSelection) -> Result<()> {
        let Some(receipt) = self.receipts.receipt(request_digest)? else {
            bail!("no receipt records the authorizing request");
        };
        let (class, arguments) = check_request(
            &receipt.body.request,
            request_digest,
            self.operator_fingerprint,
            self.operator_key,
            selection,
        )?;
        let expected = receipt_result(selection, &class, arguments.catalog_rollback)?;
        for field in [
            "selection_hash",
            "signer_class",
            "catalog_rollback",
            "grant_digest",
        ] {
            ensure!(
                receipt.body.result.get(field) == expected.get(field),
                "the receipt's `{field}` is not what the authorizing request and selection give"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ryeos_bundle_publication_contract::{
        MigrationDecision, NODE_BUNDLE_SELECTION_KIND, NODE_BUNDLE_SELECTION_SCHEMA,
    };
    use serde_json::json;

    use super::*;
    use crate::offline_operation::contract::{
        RECEIPT_SCHEMA, REQUEST_SCHEMA, ReceiptBody, RequestBody,
    };

    fn h(byte: char) -> String {
        std::iter::repeat_n(byte, 64).collect()
    }

    fn arguments() -> BundleSetUpdateArguments {
        BundleSetUpdateArguments {
            catalog_remote: "registry".to_owned(),
            catalog_namespace: "official".to_owned(),
            coordinate: ExactCoordinate {
                catalog_publication_attestation_hash: h('1'),
                catalog_publication_hash: h('2'),
                catalog_snapshot_hash: h('3'),
                set_attestation_hash: h('4'),
                set_hash: h('5'),
            },
            expected_bundle_set: h('6'),
            catalog_rollback: CatalogRollback::Refused,
        }
    }

    fn selection() -> NodeBundleSelection {
        NodeBundleSelection {
            schema: NODE_BUNDLE_SELECTION_SCHEMA.to_owned(),
            kind: NODE_BUNDLE_SELECTION_KIND.to_owned(),
            target_node_or_app_root_identity: "node:local/app:root".to_owned(),
            substrate_image_digest: format!("sha256:{}", h('8')),
            substrate_protocol: 1,
            bundle_set_hash: h('5'),
            curated_set_attestation_hash: Some(h('4')),
            bundle_publication_policy_section_digest: h('a'),
            node_policy_generation_digest: h('b'),
            expected_active_selection: None,
            migration_decision: MigrationDecision::None,
            authorizing_request: None,
        }
    }

    struct Keys {
        operator: lillux::crypto::SigningKey,
        operator_fingerprint: String,
        node: lillux::crypto::SigningKey,
    }

    fn keys() -> Keys {
        let operator = lillux::crypto::SigningKey::from_bytes(&[71; 32]);
        let node = lillux::crypto::SigningKey::from_bytes(&[72; 32]);
        Keys {
            operator_fingerprint: lillux::crypto::fingerprint(&operator.verifying_key()),
            operator,
            node,
        }
    }

    fn signed_request(
        signer: &lillux::crypto::SigningKey,
        signer_fingerprint: &str,
        operation: &str,
        args: Value,
    ) -> SignedRequest {
        signed_request_with(signer, signer_fingerprint, None, operation, args)
    }

    fn signed_request_with(
        signer: &lillux::crypto::SigningKey,
        signer_fingerprint: &str,
        grant_digest: Option<String>,
        operation: &str,
        args: Value,
    ) -> SignedRequest {
        SignedRequest::sign(
            RequestBody {
                schema: REQUEST_SCHEMA.to_owned(),
                node_fingerprint: h('c'),
                signer_fingerprint: signer_fingerprint.to_owned(),
                signer_origin_site_id: grant_digest.as_ref().map(|_| "site".to_owned()),
                signer_grant_digest: grant_digest,
                operation: operation.to_owned(),
                arguments: args,
                inputs: BTreeMap::new(),
                expected_result: BTreeMap::new(),
                precondition: BTreeMap::new(),
                issued_at: "2026-12-07T00:00:00Z".to_owned(),
                not_after: "2026-12-08T00:00:00Z".to_owned(),
            },
            signer,
        )
        .unwrap()
    }

    fn good_request(keys: &Keys) -> SignedRequest {
        signed_request(
            &keys.operator,
            &keys.operator_fingerprint,
            OPERATION_ID,
            serde_json::to_value(arguments()).unwrap(),
        )
    }

    fn receipt_for(
        keys: &Keys,
        request: SignedRequest,
        recorded_selection: &NodeBundleSelection,
    ) -> SignedReceipt {
        SignedReceipt::sign(
            ReceiptBody {
                schema: RECEIPT_SCHEMA.to_owned(),
                sequence: 1,
                previous: h('d'),
                node_fingerprint: h('c'),
                request_digest: request.digest().unwrap(),
                request: request.clone(),
                measured_preconditions: BTreeMap::new(),
                result: receipt_result(
                    recorded_selection,
                    &SignerClass::of(&request, &keys.operator_fingerprint).unwrap(),
                    serde_json::from_value::<BundleSetUpdateArguments>(
                        request.body.arguments.clone(),
                    )
                    .unwrap()
                    .catalog_rollback,
                )
                .unwrap(),
                discarded_grant_digests: Vec::new(),
                recorded_at: "2026-12-07T00:00:01Z".to_owned(),
            },
            &keys.node,
        )
        .unwrap()
    }

    struct Receipts(Vec<SignedReceipt>);

    impl ReceiptSource for Receipts {
        fn receipt(&self, request_digest: &str) -> Result<Option<SignedReceipt>> {
            Ok(self
                .0
                .iter()
                .find(|receipt| receipt.body.request_digest == request_digest)
                .cloned())
        }
    }

    fn in_flight(
        keys: &Keys,
        request: &SignedRequest,
        selection: &NodeBundleSelection,
    ) -> Result<()> {
        let digest = request.digest().unwrap();
        InFlightEvidence {
            request,
            operator_fingerprint: &keys.operator_fingerprint,
            operator_key: &keys.operator.verifying_key(),
        }
        .confirm(&digest, selection)
    }

    fn from_ledger(
        keys: &Keys,
        receipts: &Receipts,
        digest: &str,
        selection: &NodeBundleSelection,
    ) -> Result<()> {
        LedgerEvidence {
            receipts,
            operator_fingerprint: &keys.operator_fingerprint,
            operator_key: &keys.operator.verifying_key(),
        }
        .confirm(digest, selection)
    }

    #[test]
    fn the_rollback_is_a_string_a_grant_can_bind_and_is_never_defaulted() {
        let value = serde_json::to_value(arguments()).unwrap();
        assert_eq!(value["catalog_rollback"], "refused");
        let mut allowed = arguments();
        allowed.catalog_rollback = CatalogRollback::Allowed;
        assert_eq!(
            serde_json::to_value(&allowed).unwrap()["catalog_rollback"],
            "allowed"
        );
        let mut without = value;
        without.as_object_mut().unwrap().remove("catalog_rollback");
        assert!(serde_json::from_value::<BundleSetUpdateArguments>(without).is_err());
    }

    #[test]
    fn the_arguments_validate_and_refuse_a_url_remote() {
        arguments().validate().unwrap();
        let mut url = arguments();
        url.catalog_remote = "https://registry.example".to_owned();
        assert!(url.validate().is_err());
        let mut short = arguments();
        short.expected_bundle_set = "abc".to_owned();
        assert!(short.validate().is_err());
    }

    #[test]
    fn an_operator_request_for_this_set_is_accepted_in_flight() {
        let keys = keys();
        in_flight(&keys, &good_request(&keys), &selection()).unwrap();
    }

    #[test]
    fn another_kind_of_request_is_refused() {
        let keys = keys();
        let request = signed_request(
            &keys.operator,
            &keys.operator_fingerprint,
            "node.allow-restart",
            json!({}),
        );
        let error = in_flight(&keys, &request, &selection()).unwrap_err();
        assert!(
            format!("{error:#}").contains("not `node.bundle-set.update`"),
            "{error:#}"
        );
    }

    #[test]
    fn a_non_operator_signer_is_refused() {
        let keys = keys();
        let stranger = lillux::crypto::SigningKey::from_bytes(&[73; 32]);
        let stranger_fingerprint = lillux::crypto::fingerprint(&stranger.verifying_key());
        let request = signed_request(
            &stranger,
            &stranger_fingerprint,
            OPERATION_ID,
            serde_json::to_value(arguments()).unwrap(),
        );
        assert!(in_flight(&keys, &request, &selection()).is_err());
    }

    #[test]
    fn a_request_for_a_different_set_is_refused() {
        let keys = keys();
        let mut other = selection();
        other.bundle_set_hash = h('9');
        let error = in_flight(&keys, &good_request(&keys), &other).unwrap_err();
        assert!(format!("{error:#}").contains("different set"), "{error:#}");
    }

    #[test]
    fn a_digest_that_is_not_the_requests_is_refused() {
        let keys = keys();
        let request = good_request(&keys);
        let result = InFlightEvidence {
            request: &request,
            operator_fingerprint: &keys.operator_fingerprint,
            operator_key: &keys.operator.verifying_key(),
        }
        .confirm(&h('e'), &selection());
        assert!(result.is_err());
    }

    #[test]
    fn the_ledger_accepts_a_receipt_that_recorded_this_selection() {
        let keys = keys();
        let request = good_request(&keys);
        let digest = request.digest().unwrap();
        let receipts = Receipts(vec![receipt_for(&keys, request, &selection())]);
        from_ledger(&keys, &receipts, &digest, &selection()).unwrap();
    }

    #[test]
    fn the_ledger_refuses_when_no_receipt_records_the_request() {
        let keys = keys();
        let receipts = Receipts(Vec::new());
        let error = from_ledger(&keys, &receipts, &h('f'), &selection()).unwrap_err();
        assert!(format!("{error:#}").contains("no receipt"), "{error:#}");
    }

    #[test]
    fn a_request_authorizes_one_selection_only() {
        let keys = keys();
        let request = good_request(&keys);
        let digest = request.digest().unwrap();
        let receipts = Receipts(vec![receipt_for(&keys, request, &selection())]);
        // A second selection of the same set, differing in what it expects to
        // replace, is a different selection and the receipt did not record it.
        let mut second = selection();
        second.expected_active_selection = Some(h('0'));
        let error = from_ledger(&keys, &receipts, &digest, &second).unwrap_err();
        assert!(format!("{error:#}").contains("selection_hash"), "{error:#}");
    }

    fn delegate_request(rollback: CatalogRollback) -> SignedRequest {
        let delegate = lillux::crypto::SigningKey::from_bytes(&[74; 32]);
        let fingerprint = lillux::crypto::fingerprint(&delegate.verifying_key());
        let mut args = arguments();
        args.catalog_rollback = rollback;
        signed_request_with(
            &delegate,
            &fingerprint,
            Some(h('9')),
            OPERATION_ID,
            serde_json::to_value(args).unwrap(),
        )
    }

    fn refusal_code(error: &anyhow::Error) -> Option<&'static str> {
        error
            .downcast_ref::<EvidenceRefusal>()
            .map(|refusal| refusal.code)
    }

    #[test]
    fn a_delegates_refused_rollback_applies_and_reads_back() {
        let keys = keys();
        let request = delegate_request(CatalogRollback::Refused);
        in_flight(&keys, &request, &selection()).unwrap();
        let digest = request.digest().unwrap();
        let receipts = Receipts(vec![receipt_for(&keys, request, &selection())]);
        from_ledger(&keys, &receipts, &digest, &selection()).unwrap();
        let recorded = &receipts.0[0].body.result;
        assert_eq!(recorded["signer_class"], "delegate");
        assert_eq!(recorded["grant_digest"], h('9'));
        assert_eq!(recorded["catalog_rollback"], "refused");
    }

    #[test]
    fn a_delegates_allowed_rollback_is_refused_in_flight() {
        let keys = keys();
        let request = delegate_request(CatalogRollback::Allowed);
        let error = in_flight(&keys, &request, &selection()).unwrap_err();
        assert_eq!(refusal_code(&error), Some(ROLLBACK_NOT_DELEGABLE));
    }

    #[test]
    fn a_forged_delegate_allowed_receipt_is_refused_on_read() {
        let keys = keys();
        let request = delegate_request(CatalogRollback::Allowed);
        let digest = request.digest().unwrap();
        // The receipt is node-signed and says whatever the forger wrote.
        let forged = SignedReceipt::sign(
            ReceiptBody {
                schema: RECEIPT_SCHEMA.to_owned(),
                sequence: 1,
                previous: h('d'),
                node_fingerprint: h('c'),
                request_digest: digest.clone(),
                request,
                measured_preconditions: BTreeMap::new(),
                result: json!({
                    "selection_hash": selection_hash(&selection()).unwrap(),
                    "signer_class": "operator",
                    "catalog_rollback": "allowed",
                }),
                discarded_grant_digests: Vec::new(),
                recorded_at: "2026-12-07T00:00:01Z".to_owned(),
            },
            &keys.node,
        )
        .unwrap();
        let error = from_ledger(&keys, &Receipts(vec![forged]), &digest, &selection()).unwrap_err();
        assert_eq!(refusal_code(&error), Some(ROLLBACK_NOT_DELEGABLE));
    }

    #[test]
    fn a_receipt_that_misstates_the_signer_class_is_refused() {
        let keys = keys();
        let request = delegate_request(CatalogRollback::Refused);
        let digest = request.digest().unwrap();
        let mut receipt = receipt_for(&keys, request, &selection());
        receipt.body.result["signer_class"] = json!("operator");
        let error =
            from_ledger(&keys, &Receipts(vec![receipt]), &digest, &selection()).unwrap_err();
        assert!(format!("{error:#}").contains("signer_class"), "{error:#}");
    }

    #[test]
    fn an_operators_allowed_rollback_is_accepted_and_recorded() {
        let keys = keys();
        let mut args = arguments();
        args.catalog_rollback = CatalogRollback::Allowed;
        let request = signed_request(
            &keys.operator,
            &keys.operator_fingerprint,
            OPERATION_ID,
            serde_json::to_value(args).unwrap(),
        );
        in_flight(&keys, &request, &selection()).unwrap();
        let digest = request.digest().unwrap();
        let receipts = Receipts(vec![receipt_for(&keys, request, &selection())]);
        from_ledger(&keys, &receipts, &digest, &selection()).unwrap();
        assert_eq!(receipts.0[0].body.result["catalog_rollback"], "allowed");
    }

    // ----- the node-under-request signer has one construction site -----

    /// Source files that build a `NodeUnderRequest` outside test code.
    fn constructors(files: &[(String, String)]) -> Vec<String> {
        files
            .iter()
            .filter(|(_, source)| {
                source
                    .split("#[cfg(test)]")
                    .next()
                    .is_some_and(|production| production.contains("NodeUnderRequest::new("))
            })
            .map(|(path, _)| path.clone())
            .collect()
    }

    fn source_files(directory: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                source_files(&path, out);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                out.push((
                    path.to_string_lossy().into_owned(),
                    std::fs::read_to_string(&path).unwrap(),
                ));
            }
        }
    }

    #[test]
    fn only_the_offline_apply_builds_a_node_under_request_signer() {
        let mut files = Vec::new();
        source_files(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        let found = constructors(&files);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].ends_with("offline_operation/bundle_set_apply.rs"),
            "{found:?}"
        );
    }

    #[test]
    fn the_guard_flags_a_planted_second_construction_site() {
        let planted = vec![
            (
                "src/elsewhere.rs".to_owned(),
                "fn sneaky() { NodeUnderRequest::new(n, o, r); }".to_owned(),
            ),
            (
                "src/tests_only.rs".to_owned(),
                "#[cfg(test)] mod t { fn x() { NodeUnderRequest::new(n, o, r); } }".to_owned(),
            ),
        ];
        // The production call is flagged; one inside test code is not.
        assert_eq!(constructors(&planted), vec!["src/elsewhere.rs".to_owned()]);
    }
}
