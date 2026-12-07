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

/// Whether a signed update may roll the catalog back. The two values are the
/// strings a grant can bind.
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
    /// the stored high-water. A string, not a boolean, because a grant binds an
    /// argument by string equality; always stated, never defaulted.
    pub catalog_rollback: CatalogRollback,
    /// The digest of the node-signed staged record, one per request digest.
    pub staged_record: String,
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
            ("staged record", &self.staged_record),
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
pub trait ReceiptSource: Send + Sync {
    fn receipt(&self, request_digest: &str) -> Result<Option<SignedReceipt>>;
}

/// Judges that `request` is an operator-signed `node.bundle-set.update` whose
/// coordinate is the selection's.
fn check_request(
    request: &SignedRequest,
    request_digest: &str,
    operator_fingerprint: &str,
    operator_key: &VerifyingKey,
    selection: &NodeBundleSelection,
) -> Result<()> {
    ensure!(
        request.digest()? == request_digest,
        "the stored request does not hash to the digest the selection names"
    );
    request.verify_signature(operator_key)?;
    ensure!(
        request.body.signer_fingerprint == operator_fingerprint
            && request.body.signer_grant_digest.is_none(),
        "the authorizing request was not signed by the local operator"
    );
    ensure!(
        request.body.operation == OPERATION_ID,
        "the authorizing request is a `{}` request, not `{OPERATION_ID}`",
        request.body.operation
    );
    let arguments: BundleSetUpdateArguments =
        serde_json::from_value(request.body.arguments.clone())
            .context("the authorizing request's arguments are not a bundle-set update")?;
    arguments.validate()?;
    ensure!(
        arguments.coordinate.set_hash == selection.bundle_set_hash
            && Some(arguments.coordinate.set_attestation_hash.as_str())
                == selection.curated_set_attestation_hash.as_deref(),
        "the authorizing request names a different set than the selection"
    );
    Ok(())
}

/// The canonical hash of a selection, as the authorization's subject.
pub fn selection_hash(selection: &NodeBundleSelection) -> Result<String> {
    Ok(lillux::cas::sha256_hex(
        lillux::canonical_json(&selection.to_value()?)?.as_bytes(),
    ))
}

/// Evidence for the handler applying the request right now: the authorization
/// is created inside the apply, so the request is in flight, not yet a receipt.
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
    }
}

/// Evidence for every later reader: the request is read from the ledger's
/// receipt, which must record this selection and no other.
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
        check_request(
            &receipt.body.request,
            request_digest,
            self.operator_fingerprint,
            self.operator_key,
            selection,
        )?;
        let recorded = receipt
            .body
            .result
            .get("selection_hash")
            .and_then(Value::as_str);
        ensure!(
            recorded == Some(selection_hash(selection)?.as_str()),
            "the authorizing request authorized a different selection"
        );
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
            staged_record: h('7'),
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
        SignedRequest::sign(
            RequestBody {
                schema: REQUEST_SCHEMA.to_owned(),
                node_fingerprint: h('c'),
                signer_fingerprint: signer_fingerprint.to_owned(),
                signer_grant_digest: None,
                signer_origin_site_id: None,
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
                request,
                measured_preconditions: BTreeMap::new(),
                result: json!({"selection_hash": selection_hash(recorded_selection).unwrap()}),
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
        assert!(
            format!("{error:#}").contains("different selection"),
            "{error:#}"
        );
    }
}
