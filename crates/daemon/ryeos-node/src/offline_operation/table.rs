//! The compiled operation table.
//!
//! Application runs before node configuration can load, and configuration may
//! be exactly what is broken, so the set of operations is compiled into the
//! binary. The handlers are the existing stopped-node cores: a closed,
//! mechanical set. Which operations a remote signer may request is policy and
//! comes from the node's signed profile; nothing here widens it.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Result, bail, ensure};
use ryeos_node_runtime::identity::{
    NodeIdentity, OFFLINE_OPERATION_SCOPE_PREFIX, OfflineConstraint,
};
use ryeos_node_runtime::state_lock::StateLock;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::bundle_apply;
use super::contract::{RequestBody, SignedRequest};
use super::facts::{
    FACT_AUTHORIZED_KEYS, FACT_BUNDLE_REGISTRATIONS, FACT_CAPACITY_ACCOUNT,
    FACT_EXTERNAL_EXECUTION, FACT_POLICY_GENERATION, FACT_PROJECT_REGISTRATIONS, FACT_REGISTRIES,
    FACT_REMOTES, FACT_RESTART_INHIBITION, FACT_RUNTIME_SNAPSHOTS, FACT_TRUST_REGISTRY,
};
use super::handlers;
use super::host::OfflineHost;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

/// One named input of an operation and the most bytes it may hold.
#[derive(Debug, Clone, Copy)]
pub struct InputSlot {
    pub name: &'static str,
    pub max_bytes: u64,
    pub required: bool,
}

/// How a handler finds that its effect was already made, when the node died
/// after the effect and before the receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rerun {
    /// The handler finds the request's digest, or a value derived from it,
    /// in state it owns and returns without acting again.
    RecognisesRecordedDigest,
    /// Acting again over an effect already made changes nothing further.
    ConvergesOverEffect,
}

/// The recovery rule of one handler. A handler without one is not
/// registered: the field is not optional, and a test refuses empty text.
#[derive(Debug, Clone, Copy)]
pub struct Recovery {
    /// Where the handler's own durable state records the request.
    pub record: &'static str,
    pub rerun: Rerun,
    /// Why the rerun is safe.
    pub why: &'static str,
}

/// What a handler is given. It carries no path into the ledger and no way to
/// read the process environment.
pub struct HandlerContext<'a> {
    pub app_root: &'a Path,
    /// Held by the application for the whole call.
    pub state_lock: &'a StateLock,
    pub request: &'a RequestBody,
    /// The request as signed: documents the node writes while applying it
    /// carry it, so a verifier can see the operator's consent.
    pub signed: &'a SignedRequest,
    pub request_digest: &'a str,
    pub inputs: &'a VerifiedInputs,
    pub host: &'a dyn OfflineHost,
    pub node: &'a NodeIdentity,
}

impl HandlerContext<'_> {
    pub fn arguments<T: DeserializeOwned>(&self) -> Result<T> {
        Ok(serde_json::from_value(self.request.arguments.clone())?)
    }

    pub fn expected(&self, fact: &str) -> Option<&str> {
        self.request.expected_result.get(fact).map(String::as_str)
    }

    /// The signer of a document this handler writes as the operator's
    /// authority: the node key under the operator-signed request being
    /// applied. Refused unless the node's own operator signed the request,
    /// because a delegated signer's grant is not the operator's consent.
    pub fn operator_authorized(&self) -> Result<crate::apply_authority::DocumentSigner<'_>> {
        let operator =
            ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(self.app_root)?;
        ensure!(
            self.request.signer_fingerprint == operator.fingerprint()
                && self.request.signer_grant_digest.is_none(),
            "operation `{}` writes a document that records the operator's consent, so it must be \
             signed by this node's own operator {}, not {}",
            self.request.operation,
            operator.fingerprint(),
            self.request.signer_fingerprint
        );
        Ok(self.sealing_signer())
    }

    /// The signer for resealing the init completion after this operation: the
    /// node key under the request when the node's operator signed it, and
    /// the node key alone when a delegated signer did.
    pub fn sealing_signer(&self) -> crate::apply_authority::DocumentSigner<'_> {
        let local_operator = self.request.signer_grant_digest.is_none()
            && ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(self.app_root)
                .is_ok_and(|operator| operator.fingerprint() == self.request.signer_fingerprint);
        if local_operator {
            crate::apply_authority::DocumentSigner::Request {
                node: self.node.signing_key(),
                request: self.signed,
            }
        } else {
            crate::apply_authority::DocumentSigner::Node(self.node.signing_key())
        }
    }

    /// The label a handler writes into the evidence it keeps, so the request
    /// can be found from the state it changed.
    pub fn command_label(&self) -> String {
        format!(
            "offline-operation {} {}",
            self.request.operation, self.request_digest
        )
    }
}

/// Input bytes, each read once from its descriptor and checked against the
/// digest the request pinned. A handler is handed these bytes and never
/// re-reads a path.
#[derive(Debug, Default)]
pub struct VerifiedInputs {
    slots: BTreeMap<String, Vec<u8>>,
}

impl VerifiedInputs {
    pub fn new(slots: BTreeMap<String, Vec<u8>>) -> Self {
        Self { slots }
    }

    pub fn get(&self, slot: &str) -> Option<&[u8]> {
        self.slots.get(slot).map(Vec::as_slice)
    }

    pub fn require(&self, slot: &str) -> Result<&[u8]> {
        self.get(slot)
            .ok_or_else(|| anyhow::anyhow!("input `{slot}` is absent"))
    }
}

/// The receipt-first shape: the receipt lists what the effect will discard,
/// and is appended before the effect runs.
pub struct Prepared {
    pub discarded_grant_digests: Vec<String>,
}

pub type EffectFn = fn(&HandlerContext<'_>) -> Result<Value>;
pub type PrepareFn = fn(&HandlerContext<'_>) -> Result<Prepared>;

#[derive(Clone, Copy)]
pub enum Handler {
    /// Make the effect, then write the receipt.
    EffectThenReceipt(EffectFn),
    /// Write the receipt, then make the effect. The effect is convergent, so
    /// a node that dies between the two completes it at its next startup.
    ReceiptThenEffect {
        prepare: PrepareFn,
        effect: EffectFn,
    },
}

pub struct OperationSpec {
    pub id: &'static str,
    /// Changes what the node trusts or runs. Granting one is equivalent to
    /// granting all, so a remote signer may request it only when the node's
    /// signed profile delegates it.
    pub authority_bearing: bool,
    /// Only the node's local operator may sign it.
    pub local_signer_only: bool,
    /// A delegated grant must carry at least one constraint for this
    /// operation's scope, or the request is refused: an unconstrained grant
    /// can never apply it.
    pub requires_grant_constraint: bool,
    /// The closed set of JSON pointers into the request's arguments that a
    /// grant constraint on this operation may bind. A constraint on any other
    /// pointer is refused at issue and at check.
    pub bindable_arguments: &'static [&'static str],
    /// The pointer of an argument that must name the request's own signer
    /// (`fp:` and the signer's fingerprint) when the request is delegated, so
    /// a grant can never be used to act on a key other than the holder's. At
    /// least one constraint for the scope must bind exactly this pointer.
    pub signer_bound_argument: Option<&'static str>,
    /// Every constraint a grant carries for this operation's scope allows
    /// exactly one use and names a `not_after`: the grant is consumed by the
    /// one request it was made for.
    pub single_use_grant: bool,
    /// A delegated request may use only a grant issued by an active key of
    /// the principal that owns the node's operator key.
    pub operator_issued_grant: bool,
    /// Applied alone in its startup: nothing is applied before it in the same
    /// startup, and nothing after.
    pub alone: bool,
    /// Applied only by the daemon's own startup, the one host that composes the
    /// node's full configuration ([`super::OfflineHost::applies_daemon_start_only`]).
    /// Any other host leaves the request queued, uncounted, for that startup.
    pub daemon_start_only: bool,
    /// Clears a fact `ryeos start` refuses on before it spawns the daemon (the
    /// restart inhibition). On a host that is not the daemon's startup, when
    /// the earliest ready request is `daemon_start_only`, the earliest ready
    /// request with this set is applied instead: otherwise the start would be
    /// refused and the daemon never run. The requests it passes pin the same
    /// ledger head, so they are refused stale and must be signed again.
    pub clears_start_gate: bool,
    pub inputs: &'static [InputSlot],
    /// Operation-specific facts the request must pin, beyond the mandatory
    /// `init_completion` and `ledger_head`.
    pub preconditions: &'static [&'static str],
    /// Facts the request may pin about the result.
    pub expected_result: &'static [&'static str],
    /// Expected-result facts the request must pin.
    pub required_expected_result: &'static [&'static str],
    /// Checks the arguments against the operation's schema, together with the
    /// inputs they depend on.
    pub validate_request: fn(&RequestBody) -> Result<()>,
    pub handler: Handler,
    pub recovery: Recovery,
}

impl OperationSpec {
    /// The exact scope a grant must name to authorize this operation.
    pub fn scope(&self) -> String {
        format!("{OFFLINE_OPERATION_SCOPE_PREFIX}{}", self.id)
    }

    pub fn slot(&self, name: &str) -> Option<&InputSlot> {
        self.inputs.iter().find(|slot| slot.name == name)
    }
}

fn arguments_of<T: DeserializeOwned>(request: &RequestBody) -> Result<()> {
    serde_json::from_value::<T>(request.arguments.clone())
        .map(|_| ())
        .map_err(|error| anyhow::anyhow!("{error}"))
}

const NO_INPUTS: &[InputSlot] = &[];
const NO_BINDABLE_ARGUMENTS: &[&str] = &[];

static OPERATIONS: &[OperationSpec] = &[
    OperationSpec {
        id: "node.reset.policy-generation",
        authority_bearing: true,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_POLICY_GENERATION],
        expected_result: &["policy_generation"],
        required_expected_result: &["policy_generation"],
        validate_request: |request| {
            let arguments: handlers::PolicyReplaceArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::reset_policy_generation),
        recovery: Recovery {
            record: "the replaced policy generation itself: its digest is the request's pinned result",
            rerun: Rerun::ConvergesOverEffect,
            why: "the replacement is one locked initialization transaction that installs the same pinned generation and reseals the completion each time it runs",
        },
    },
    OperationSpec {
        id: "node.policy-apply",
        authority_bearing: true,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[InputSlot {
            name: "policy",
            max_bytes: 256 * KIB,
            required: true,
        }],
        preconditions: &[FACT_POLICY_GENERATION],
        expected_result: &["policy_generation"],
        required_expected_result: &["policy_generation"],
        validate_request: arguments_of::<handlers::PolicyApplyArguments>,
        handler: Handler::EffectThenReceipt(handlers::policy_apply),
        recovery: Recovery {
            record: "the published policy generation: its digest is the request's pinned result",
            rerun: Rerun::ConvergesOverEffect,
            why: "publishing the same member over a generation that already carries it writes the same signed generation, and the completion is resealed",
        },
    },
    OperationSpec {
        id: "node.policy.accept-shipped",
        authority_bearing: true,
        // The acceptance is the operator's own act on their own policy
        // sections; a delegated grant cannot make it.
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_POLICY_GENERATION],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: crate::unreapplied_sections::AcceptShippedArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::policy_accept_shipped),
        recovery: Recovery {
            record: "the node-signed acceptance record, whose entry for each section carries the request's digest",
            rerun: Rerun::RecognisesRecordedDigest,
            why: "an entry is keyed by its section, so writing the same pinned digests again rewrites the same entries from the same request",
        },
    },
    OperationSpec {
        id: "node.external-execution.compose",
        authority_bearing: true,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[
            InputSlot {
                name: "settings",
                max_bytes: 256 * KIB,
                required: true,
            },
            InputSlot {
                name: "program",
                max_bytes: 256 * KIB,
                required: true,
            },
            InputSlot {
                name: "tls_roots",
                max_bytes: 256 * KIB,
                required: false,
            },
            InputSlot {
                name: "limits",
                max_bytes: 256 * KIB,
                required: false,
            },
            InputSlot {
                name: "runtime_qualification",
                max_bytes: 256 * KIB,
                required: false,
            },
            InputSlot {
                name: "runtime_content_qualification",
                max_bytes: 256 * KIB,
                required: false,
            },
        ],
        preconditions: &[FACT_EXTERNAL_EXECUTION],
        expected_result: &["settings_digest"],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::ComposeArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate(&request.inputs)
        },
        handler: Handler::EffectThenReceipt(handlers::external_compose),
        recovery: Recovery {
            record: "the installed binding's credential generation, derived from the request digest",
            rerun: Rerun::RecognisesRecordedDigest,
            why: "a binding already installed under the id with the derived generation is the effect of this request and is reported as installed",
        },
    },
    OperationSpec {
        id: "node.external-execution.qualification-session-compose",
        authority_bearing: true,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[
            InputSlot {
                name: "tls_roots",
                max_bytes: 256 * KIB,
                required: false,
            },
            InputSlot {
                name: "limits",
                max_bytes: 256 * KIB,
                required: false,
            },
        ],
        preconditions: &[FACT_EXTERNAL_EXECUTION],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::QualificationSessionComposeArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate(&request.inputs)
        },
        handler: Handler::EffectThenReceipt(handlers::qualification_session_compose),
        recovery: Recovery {
            record: "the installed binding's credential generation, derived from the request digest",
            rerun: Rerun::RecognisesRecordedDigest,
            why: "a qualification binding already installed under the id with the derived generation is the effect of this request and is reported as installed",
        },
    },
    OperationSpec {
        id: "node.external-execution.snapshot-compose",
        authority_bearing: true,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[
            InputSlot {
                name: "provider_spec",
                max_bytes: 16 * KIB,
                required: true,
            },
            InputSlot {
                name: "tls_roots",
                max_bytes: 256 * KIB,
                required: false,
            },
        ],
        preconditions: &[FACT_RUNTIME_SNAPSHOTS, FACT_EXTERNAL_EXECUTION],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::SnapshotComposeArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate(&request.inputs)
        },
        handler: Handler::EffectThenReceipt(handlers::snapshot_compose),
        recovery: Recovery {
            record: "the installed production binding's credential generation, derived from the request digest",
            rerun: Rerun::RecognisesRecordedDigest,
            why: "a production binding already installed under the id with the derived generation is the effect of this request and is reported as installed",
        },
    },
    OperationSpec {
        id: "node.external-execution.snapshot-qualification-compose",
        authority_bearing: true,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[
            InputSlot {
                name: "provider_spec",
                max_bytes: 256 * KIB,
                required: true,
            },
            InputSlot {
                name: "consumer_verifiers",
                max_bytes: 256 * KIB,
                required: false,
            },
            InputSlot {
                name: "launch_shape",
                max_bytes: 4 * KIB,
                required: true,
            },
        ],
        preconditions: &[FACT_RUNTIME_SNAPSHOTS],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::QualificationComposeArguments>,
        handler: Handler::EffectThenReceipt(handlers::snapshot_qualification_compose),
        recovery: Recovery {
            record: "the intent record the application keeps for the request; the binding itself carries no field for it",
            rerun: Rerun::ConvergesOverEffect,
            why: "the binding is a pure function of the pinned inputs and the installed production binding, so composing again publishes an equivalent document under the same id",
        },
    },
    OperationSpec {
        id: "node.external-execution.recompose",
        authority_bearing: true,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[InputSlot {
            name: "consumer_verifiers",
            max_bytes: 256 * KIB,
            required: false,
        }],
        preconditions: &[FACT_RUNTIME_SNAPSHOTS, FACT_EXTERNAL_EXECUTION],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::RecomposeArguments>,
        handler: Handler::EffectThenReceipt(handlers::recompose),
        recovery: Recovery {
            record: "the installed bindings themselves: a recomposed binding pins exactly what is installed",
            rerun: Rerun::ConvergesOverEffect,
            why: "a re-pin that changes no pinned identity publishes nothing, so a rerun re-pins only the bindings an interrupted run had not yet published and carries every other fact and the credential generation unchanged",
        },
    },
    OperationSpec {
        id: "node.external-execution.retire",
        authority_bearing: true,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_RUNTIME_SNAPSHOTS, FACT_EXTERNAL_EXECUTION],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::RetireArguments>,
        handler: Handler::EffectThenReceipt(handlers::retire),
        recovery: Recovery {
            record: "the installed binding tree: the binding file is absent once it is retired",
            rerun: Rerun::ConvergesOverEffect,
            why: "the request pins the binding tree it was signed against, so a rerun after the file is gone is refused on the changed fact before the handler runs, and a rerun before the removal removes the same file; nothing else is touched",
        },
    },
    OperationSpec {
        id: "node.bundle-release.abandon-record",
        // Local operator only: it releases CAS roots a release run holds, so
        // no delegation can cover it.
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: handlers::validate_abandon_release_record,
        handler: Handler::EffectThenReceipt(handlers::abandon_release_record),
        recovery: Recovery {
            record: "the abandoned bundle-release records directory, which keeps the moved record under its own name",
            rerun: Rerun::ConvergesOverEffect,
            why: "a rerun after the move finds the record already kept in the abandoned directory and reports it without moving anything; a rerun before the move moves the same record",
        },
    },
    OperationSpec {
        id: "node.capacity.reissue",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_CAPACITY_ACCOUNT],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::CapacityArguments>,
        handler: Handler::EffectThenReceipt(handlers::capacity_reissue),
        recovery: Recovery {
            record: "the capacity evidence log, whose command field names the request; the anchor names the signed document by digest",
            rerun: Rerun::RecognisesRecordedDigest,
            why: "a published anchor is recognised by its document digest and only repaired, never renewed again",
        },
    },
    OperationSpec {
        id: "node.capacity.repair-account",
        // Local operator only, like re-issuance: the table requires a
        // local-signer-only operation to be authority-bearing. The repair
        // grants nothing new (the sound anchor already admitted the image it
        // writes), but it overwrites the node's capacity record, so only the
        // node's own operator may request it and no delegation can cover it.
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_CAPACITY_ACCOUNT],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::CapacityArguments>,
        handler: Handler::EffectThenReceipt(handlers::capacity_repair_account),
        recovery: Recovery {
            record: "the capacity repair evidence log, keyed by the anchor digest and the torn account digest it mended; the command field names the request",
            rerun: Rerun::ConvergesOverEffect,
            why: "the evidence line is appended before the account is written and recognised by the torn bytes it names, and an account already holding the anchor's image is left alone",
        },
    },
    OperationSpec {
        id: "node.capacity.reanchor",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_CAPACITY_ACCOUNT],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::CapacityArguments>,
        handler: Handler::EffectThenReceipt(handlers::capacity_reanchor),
        recovery: Recovery {
            record: "the capacity re-anchor evidence log, whose command field names the request; the binding names the signed document by digest",
            rerun: Rerun::RecognisesRecordedDigest,
            why: "a binding that already names this place reports the move as applied and only owes the evidence line",
        },
    },
    OperationSpec {
        id: "node.allow-restart",
        authority_bearing: false,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: true,
        inputs: NO_INPUTS,
        preconditions: &[FACT_RESTART_INHIBITION],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::EmptyArguments>,
        handler: Handler::EffectThenReceipt(handlers::allow_restart),
        recovery: Recovery {
            record: "the restart clear log, whose command field names the request",
            rerun: Rerun::ConvergesOverEffect,
            why: "an inhibition already cleared leaves nothing to clear",
        },
    },
    OperationSpec {
        id: "node.reset.execution-history",
        authority_bearing: false,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::ExecutionHistoryResetArguments>,
        handler: Handler::EffectThenReceipt(handlers::reset_execution_history),
        recovery: Recovery {
            record: "the reset's own operation record, which settles an interrupted attempt at its next run",
            rerun: Rerun::ConvergesOverEffect,
            why: "a reset over a history already retired retires nothing further, and an interrupted attempt is settled and resumed by the reset itself",
        },
    },
    OperationSpec {
        id: "node.reset.execution-history-scratch",
        authority_bearing: false,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::EmptyArguments>,
        handler: Handler::EffectThenReceipt(handlers::reset_execution_history_scratch),
        recovery: Recovery {
            record: "none needed: the scratch it clears is the only state it touches",
            rerun: Rerun::ConvergesOverEffect,
            why: "a second run finds nothing left to remove",
        },
    },
    OperationSpec {
        id: "node.reset.accounting-ledger",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: crate::accounting_reset::ResetArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::reset_accounting),
        recovery: Recovery {
            record: "the accounting.resets record in runtime state, whose body names the request digest",
            rerun: Rerun::RecognisesRecordedDigest,
            why: "a request whose record is already written finishes the removal and reports the recorded facts without writing a second record",
        },
    },
    OperationSpec {
        id: "node.reset.replay-indexes",
        authority_bearing: false,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::EmptyArguments>,
        handler: Handler::EffectThenReceipt(handlers::reset_replay_indexes),
        recovery: Recovery {
            record: "the replay-index epoch stored with the indexes",
            rerun: Rerun::ConvergesOverEffect,
            why: "an epoch already current leaves the indexes unchanged",
        },
    },
    OperationSpec {
        id: "node.reset.external-content-bindings",
        authority_bearing: false,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::EmptyArguments>,
        handler: Handler::EffectThenReceipt(handlers::reset_external_content_bindings),
        recovery: Recovery {
            record: "the binding epoch file the cutover publishes",
            rerun: Rerun::ConvergesOverEffect,
            why: "every step of the cutover is idempotent, and a second run retires no further heads",
        },
    },
    OperationSpec {
        id: "node.large-objects.purge-quarantine",
        authority_bearing: false,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::EmptyArguments>,
        handler: Handler::EffectThenReceipt(handlers::purge_quarantined_large_objects),
        recovery: Recovery {
            record: "none needed: the quarantine it empties is the only state it touches",
            rerun: Rerun::ConvergesOverEffect,
            why: "a second run finds nothing left in quarantine to remove",
        },
    },
    OperationSpec {
        id: "node.authorize-client",
        authority_bearing: true,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_AUTHORIZED_KEYS],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::AuthorizeClientArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::authorize_client),
        recovery: Recovery {
            record: "the node-signed grant itself, keyed by the public key's fingerprint",
            rerun: Rerun::ConvergesOverEffect,
            why: "reconciling the same scopes, class and origin over a grant that already carries them writes an equivalent grant; a merge is a union and adds nothing the second time",
        },
    },
    OperationSpec {
        id: "node.remote.pin",
        authority_bearing: true,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[InputSlot {
            name: "descriptor",
            max_bytes: 64 * KIB,
            required: true,
        }],
        preconditions: &[FACT_REMOTES],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::RemotePinArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::remote_pin),
        recovery: Recovery {
            record: "the remotes file entry under the pinned name",
            rerun: Rerun::ConvergesOverEffect,
            why: "pinning the same descriptor under the same name writes the same entry over itself",
        },
    },
    OperationSpec {
        id: "node.registry.pin",
        authority_bearing: true,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[],
        preconditions: &[FACT_REGISTRIES],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::RegistryPinArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::registry_pin),
        recovery: Recovery {
            record: "the registry pin record under the pinned name",
            rerun: Rerun::ConvergesOverEffect,
            why: "pinning the same url and key under the same name writes the same record over itself",
        },
    },
    OperationSpec {
        id: "node.registry.unpin",
        authority_bearing: true,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[],
        preconditions: &[FACT_REGISTRIES],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::RegistryUnpinArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::registry_unpin),
        recovery: Recovery {
            record: "the absence of the registry pin record under the name",
            rerun: Rerun::ConvergesOverEffect,
            why: "removing a record that is already gone leaves the same absence",
        },
    },
    OperationSpec {
        id: "node.bundle.replace",
        authority_bearing: true,
        local_signer_only: false,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: true,
        clears_start_gate: false,
        inputs: &[InputSlot {
            name: "archive",
            max_bytes: 2 * MIB,
            required: true,
        }],
        preconditions: &[FACT_BUNDLE_REGISTRATIONS],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::BundleReplaceArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::bundle_replace),
        recovery: Recovery {
            record: "the bundle transaction journal, which the next mutation of the name reconciles first",
            rerun: Rerun::ConvergesOverEffect,
            why: "an interrupted replacement is finished or rolled back by its journal, and replacing a bundle with the same archive again installs the same tree and registration",
        },
    },
    OperationSpec {
        id: "node.bundle.apply-staged",
        authority_bearing: true,
        // Only the node's own operator key may sign it. Without a grant that
        // names the exact stage, any key holding the scope could activate any
        // staged digest, so the delegated form is not offered.
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: true,
        clears_start_gate: false,
        // The bytes come from the node's own staging area, never from the
        // request: an input slot would be a second byte source to verify.
        inputs: NO_INPUTS,
        preconditions: &[FACT_BUNDLE_REGISTRATIONS],
        // The expected bundle set is a signed argument the handler compares
        // before copying anything, so a refused result never claims a state.
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: bundle_apply::BundleApplyStagedArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(bundle_apply::bundle_apply_staged),
        recovery: Recovery {
            record: "the node-signed refusal marker in the stage directory for a refused apply, or the installed bundle whose tree digest equals the request's staged digest for a completed install",
            rerun: Rerun::ConvergesOverEffect,
            why: "a rerun that finds a marker naming this request returns its refusal, one that finds an interrupted install finishes or undoes it through the bundle journal and reseals only a tree equal to the stage, one that finds the installed tree equal to the stage reseals and removes the stage, and one that finds none of these installs again",
        },
    },
    OperationSpec {
        id: "node.bundle.apply-staged-plan",
        authority_bearing: true,
        // Only the node's own operator key may sign it, for the reason
        // `node.bundle.apply-staged` is: without a grant that names the exact
        // stages, any key holding the scope could activate any staged bundle.
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: true,
        clears_start_gate: false,
        // The bytes come from the node's own staging area, never from the
        // request: an input slot would be a second byte source to verify.
        inputs: NO_INPUTS,
        preconditions: &[FACT_BUNDLE_REGISTRATIONS],
        // The expected bundle set is a signed argument the handler compares
        // before copying anything, so a refused result never claims a state.
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: bundle_apply::BundleApplyStagedPlanArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(bundle_apply::bundle_apply_staged_plan),
        recovery: Recovery {
            record: "the installed bundles whose tree digests equal the plan's staged digests, and the stages still present for the rest",
            rerun: Rerun::ConvergesOverEffect,
            why: "a rerun checks every stage that is still present against the plan before installing any, counts a stage that is gone as applied only when the installed bundle of that name has the plan's tree digest, and installs the rest in order, each finishing or undoing an interrupted install through the bundle journal and resealing only a tree equal to its stage",
        },
    },
    OperationSpec {
        id: "node.bundle-state.export",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::BundleStateExportArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::bundle_state_export),
        recovery: Recovery {
            record: "the archive at the output path, which the export creates exclusively",
            rerun: Rerun::ConvergesOverEffect,
            why: "a rerun that finds a verified archive of the same bundle at the output path, signed by this node, reports it instead of writing again; the node's state is only read",
        },
    },
    OperationSpec {
        id: "node.bundle-state.import",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[InputSlot {
            name: "archive",
            max_bytes: 128 * MIB,
            required: true,
        }],
        preconditions: &[FACT_BUNDLE_REGISTRATIONS, FACT_TRUST_REGISTRY],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::BundleStateImportArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::bundle_state_import),
        recovery: Recovery {
            record: "the namespaces the archive installed, which hold exactly the archive's bytes",
            rerun: Rerun::ConvergesOverEffect,
            why: "a namespace already holding exactly the archive's bytes is reported unchanged, and an interrupted write is finished by naming the namespace under --replace-namespace",
        },
    },
    OperationSpec {
        id: "node.bundle-state.remove",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::BundleStateRemoveArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::ReceiptThenEffect {
            prepare: handlers::bundle_state_remove_prepare,
            effect: handlers::bundle_state_remove_effect,
        },
        recovery: Recovery {
            record: "the ledger receipt, appended before the delete and listing the digest of the directory listing it covers",
            rerun: Rerun::ConvergesOverEffect,
            why: "removing what is already gone removes nothing further, and the intent record says the receipt exists",
        },
    },
    OperationSpec {
        id: "node.reset.authorization",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: true,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_AUTHORIZED_KEYS],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::EmptyArguments>,
        handler: Handler::ReceiptThenEffect {
            prepare: handlers::authorization_reset_prepare,
            effect: handlers::authorization_reset_effect,
        },
        recovery: Recovery {
            record: "the ledger receipt, appended before the swap and listing every discarded grant digest",
            rerun: Rerun::ConvergesOverEffect,
            why: "the swap installs one local-operator grant over whatever is there, so a swap already made is made again to the same effect; the intent record says the receipt exists",
        },
    },
    OperationSpec {
        id: "node.authorization.revoke",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_AUTHORIZED_KEYS],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::AuthorizationRevokeArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::ReceiptThenEffect {
            prepare: handlers::authorization_revoke_prepare,
            effect: handlers::authorization_revoke_effect,
        },
        recovery: Recovery {
            record: "the ledger receipt, appended before the effect and listing every revoked grant digest, and the node-signed tombstones the effect writes",
            rerun: Rerun::ConvergesOverEffect,
            why: "a tombstone is written before its grant file is removed and an existing tombstone is kept, so a rerun finishes any removal an interruption left and confirms the rest; an unknown fingerprint is refused with a typed error before any receipt",
        },
    },
    OperationSpec {
        id: "node.credentials.backup",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::CredentialBackupArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::credential_backup),
        recovery: Recovery {
            record: "the backup at the output path, which the operation creates exclusively",
            rerun: Rerun::ConvergesOverEffect,
            why: "a rerun that finds a backup at the output path signed by this node and sealed to the same recovery recipient reports it instead of writing again; the node's credentials are only read",
        },
    },
    OperationSpec {
        id: "node.trust.pin",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[InputSlot {
            name: "signer",
            max_bytes: 16 * KIB,
            required: true,
        }],
        preconditions: &[FACT_TRUST_REGISTRY],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::TrustPinArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::trust_pin),
        recovery: Recovery {
            record: "the key event whose request digest is the request's",
            rerun: Rerun::RecognisesRecordedDigest,
            why: "an event carrying this request's digest means the pin was made; a rerun writes only a record that event names but the volume lacks",
        },
    },
    OperationSpec {
        id: "node.trust.scope",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_TRUST_REGISTRY],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::TrustScopeArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::trust_scope_change),
        recovery: Recovery {
            record: "the key event whose request digest is the request's",
            rerun: Rerun::RecognisesRecordedDigest,
            why: "an event carrying this request's digest means the scope was changed; a rerun writes only a record that event names but the volume lacks",
        },
    },
    OperationSpec {
        id: "node.trust.retire",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_TRUST_REGISTRY],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::TrustFingerprintArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::trust_retire),
        recovery: Recovery {
            record: "the key event whose request digest is the request's",
            rerun: Rerun::RecognisesRecordedDigest,
            why: "an event carrying this request's digest means the signer was retired; a rerun writes only a record that event names but the volume lacks",
        },
    },
    OperationSpec {
        id: "node.trust.revoke",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_TRUST_REGISTRY],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::TrustFingerprintArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::trust_revoke),
        recovery: Recovery {
            record: "the key event whose request digest is the request's",
            rerun: Rerun::RecognisesRecordedDigest,
            why: "an event carrying this request's digest means the signer was revoked; a rerun writes only a record that event names but the volume lacks",
        },
    },
    OperationSpec {
        id: "node.trust.succeed",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[InputSlot {
            name: "succession",
            max_bytes: 16 * KIB,
            required: true,
        }],
        preconditions: &[FACT_TRUST_REGISTRY],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::TrustSucceedArguments>,
        handler: Handler::EffectThenReceipt(handlers::trust_succeed),
        recovery: Recovery {
            record: "the key events whose request digest is the request's, one per record the succession changes",
            rerun: Rerun::RecognisesRecordedDigest,
            why: "events carrying this request's digest mean those records were changed; a rerun writes only records that events name but the volume lacks and the events still missing",
        },
    },
    OperationSpec {
        id: "node.operator.rotate",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: true,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[
            InputSlot {
                name: "succession",
                max_bytes: 16 * KIB,
                required: true,
            },
            // The new operator's genesis, signed by the new key in the
            // operator's process: the node records it and never holds the key.
            InputSlot {
                name: "genesis",
                max_bytes: 64 * KIB,
                required: true,
            },
        ],
        preconditions: &[FACT_TRUST_REGISTRY, FACT_AUTHORIZED_KEYS],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::EmptyArguments>,
        handler: Handler::EffectThenReceipt(handlers::operator_rotate),
        recovery: Recovery {
            record: "the key event whose request digest is the request's, and the operator key at its canonical path",
            rerun: Rerun::ConvergesOverEffect,
            why: "the succession event is recognised by the request digest, the genesis, grant and completion are rewritten to the same new key, and the new key is installed last, so a request that stopped earlier finishes and one that stopped after installing it finds the new key in place",
        },
    },
    OperationSpec {
        id: "node.authoring.rotate",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[InputSlot {
            name: "succession",
            max_bytes: 16 * KIB,
            required: true,
        }],
        preconditions: &[FACT_TRUST_REGISTRY],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: arguments_of::<handlers::EmptyArguments>,
        handler: Handler::EffectThenReceipt(handlers::authoring_rotate),
        recovery: Recovery {
            record: "the key event whose request digest is the request's, and the authoring key at its canonical path",
            rerun: Rerun::ConvergesOverEffect,
            why: "the succession event is recognised by the request digest and the new key is installed last, so a request that stopped earlier finishes and one that stopped after installing it finds the new key in place",
        },
    },
    OperationSpec {
        id: "node.project.register",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_PROJECT_REGISTRATIONS, FACT_TRUST_REGISTRY],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::ProjectRegistrationArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::project_register),
        recovery: Recovery {
            record: "the owner's registration record under the project name",
            rerun: Rerun::ConvergesOverEffect,
            why: "registering a path the record already lists rewrites nothing",
        },
    },
    OperationSpec {
        id: "node.project.unregister",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_PROJECT_REGISTRATIONS, FACT_TRUST_REGISTRY],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::ProjectRegistrationArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::project_unregister),
        recovery: Recovery {
            record: "the owner's registration record under the project name",
            rerun: Rerun::ConvergesOverEffect,
            why: "unregistering a path the record no longer lists, or a record already removed, changes nothing",
        },
    },
    OperationSpec {
        id: "node.key.link",
        authority_bearing: true,
        local_signer_only: false,
        requires_grant_constraint: true,
        bindable_arguments: &["/link/body/key"],
        signer_bound_argument: Some("/link/body/key"),
        single_use_grant: true,
        operator_issued_grant: true,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_TRUST_REGISTRY],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::KeyLinkArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::key_link),
        recovery: Recovery {
            record: "the node-signed link document named by its id under the node's trust links directory",
            rerun: Rerun::ConvergesOverEffect,
            why: "pinning a link that is already pinned rewrites the same document, and the id is the digest of the body both keys signed",
        },
    },
    OperationSpec {
        id: "node.key.unlink",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_TRUST_REGISTRY],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::KeyUnlinkArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::key_unlink),
        recovery: Recovery {
            record: "the node-signed tombstone named by the link id under the links revoked directory",
            rerun: Rerun::ConvergesOverEffect,
            why: "a link that already has a tombstone is reported and not rewritten, so a request that stopped part way finishes the rest",
        },
    },
    OperationSpec {
        id: "node.principal.pin",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: &[InputSlot {
            name: "record",
            max_bytes: MIB,
            required: true,
        }],
        preconditions: &[FACT_TRUST_REGISTRY],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::PrincipalPinArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::principal_pin),
        recovery: Recovery {
            record: "the node-signed pin whose body carries the request's digest, beside the principal's record file",
            rerun: Rerun::RecognisesRecordedDigest,
            why: "pinning the same record again, or one that extends it, rewrites the record file and the pin from the same request, so a rerun after an interruption converges on the pin the first run began",
        },
    },
    OperationSpec {
        id: "node.principal.unpin",
        authority_bearing: true,
        local_signer_only: true,
        requires_grant_constraint: false,
        bindable_arguments: NO_BINDABLE_ARGUMENTS,
        signer_bound_argument: None,
        single_use_grant: false,
        operator_issued_grant: false,
        alone: false,
        daemon_start_only: false,
        clears_start_gate: false,
        inputs: NO_INPUTS,
        preconditions: &[FACT_TRUST_REGISTRY],
        expected_result: &[],
        required_expected_result: &[],
        validate_request: |request| {
            let arguments: handlers::PrincipalUnpinArguments =
                serde_json::from_value(request.arguments.clone())?;
            arguments.validate()
        },
        handler: Handler::EffectThenReceipt(handlers::principal_unpin),
        recovery: Recovery {
            record: "the node-signed tombstone named by the pin id under the principal pins revoked directory",
            rerun: Rerun::ConvergesOverEffect,
            why: "a tombstone is keyed by the pin id, so writing it again rewrites the same file; once it stands the pin is no longer in force and the principal is reported unknown",
        },
    },
];

/// Every operation this binary can apply.
pub fn operations() -> &'static [OperationSpec] {
    OPERATIONS
}

pub fn lookup(id: &str) -> Option<&'static OperationSpec> {
    OPERATIONS.iter().find(|spec| spec.id == id)
}

/// A grant that names a scope whose operation requires a constraint must
/// carry one for it: otherwise every use of the grant is refused.
pub fn validate_scopes_carry_required_constraints(
    scopes: &[String],
    constraints: &[OfflineConstraint],
) -> Result<()> {
    for spec in operations()
        .iter()
        .filter(|spec| spec.requires_grant_constraint)
    {
        let scope = spec.scope();
        if scopes.contains(&scope) {
            ensure!(
                constraints
                    .iter()
                    .any(|constraint| constraint.scope == scope),
                "the grant names `{scope}`, which takes only a grant with a constraint for it"
            );
        }
    }
    Ok(())
}

/// Check the constraints of a grant about to be issued against this table:
/// each names a known operation's scope, and binds only a pointer that
/// operation lets a grant bind. The grant writer checks the constraints'
/// shape; the table, which only this crate sees, decides what may be bound.
/// `ceiling` is the latest `not_after` a single-use constraint may carry, read
/// by the caller from the node's signed `authorization` policy; `None` means
/// the policy states none, and a single-use grant is then refused.
pub fn validate_grant_constraints(
    constraints: &[OfflineConstraint],
    ceiling: Option<u64>,
) -> Result<()> {
    for constraint in constraints {
        let Some(spec) = operations()
            .iter()
            .find(|spec| spec.scope() == constraint.scope)
        else {
            bail!(
                "offline constraint scope `{}` names no operation of this node",
                constraint.scope
            );
        };
        ensure!(
            spec.bindable_arguments
                .contains(&constraint.argument.as_str()),
            "operation `{}` does not let a grant bind `{}`",
            spec.id,
            constraint.argument
        );
        ensure!(
            constraint.max_uses > 0,
            "offline constraint on `{}` allows no use at all",
            spec.id
        );
        if spec.single_use_grant {
            ensure!(
                constraint.max_uses == 1,
                "operation `{}` takes only a single-use grant, and the constraint on `{}` allows {} uses",
                spec.id,
                constraint.argument,
                constraint.max_uses
            );
            let Some(not_after) = constraint.not_after else {
                bail!(
                    "operation `{}` takes only a grant whose constraint on `{}` names a `not_after`",
                    spec.id,
                    constraint.argument
                );
            };
            match ceiling {
                None => bail!(
                    "grant_ceiling_unavailable: operation `{}` takes only a single-use grant that ends within the node's ceiling, and this node carries none yet",
                    spec.id
                ),
                Some(ceiling) => ensure!(
                    not_after <= ceiling,
                    "operation `{}` takes only a grant that ends by {ceiling}, and the constraint on `{}` ends at {not_after}",
                    spec.id,
                    constraint.argument
                ),
            }
        }
    }
    for spec in operations()
        .iter()
        .filter(|spec| spec.requires_grant_constraint)
    {
        let scope = spec.scope();
        let mut for_scope = constraints
            .iter()
            .filter(|constraint| constraint.scope == scope)
            .peekable();
        if let (Some(pointer), true) = (spec.signer_bound_argument, for_scope.peek().is_some()) {
            ensure!(
                for_scope.any(|constraint| constraint.argument == pointer),
                "operation `{}` takes only a grant with a constraint binding `{pointer}`, the argument that names the signer's own key",
                spec.id
            );
        }
    }
    Ok(())
}

/// Checks that hold for the table itself; run by a test and before the first
/// request is applied, so a malformed table cannot apply anything.
pub fn validate_table() -> Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for spec in OPERATIONS {
        ensure!(
            seen.insert(spec.id),
            "operation `{}` is listed twice",
            spec.id
        );
        if let Some(pointer) = spec.signer_bound_argument {
            ensure!(
                spec.requires_grant_constraint && spec.bindable_arguments.contains(&pointer),
                "operation `{}` binds the signer at `{pointer}`, which it must require and list as bindable",
                spec.id
            );
        }
        ensure!(
            !(spec.single_use_grant || spec.operator_issued_grant)
                || spec.requires_grant_constraint,
            "operation `{}` restricts its grants without requiring a constraint",
            spec.id
        );
        ensure!(
            !spec.id.is_empty()
                && spec.id.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == b'.'
                    || b == b'-'),
            "operation id `{}` is not a plain dotted name",
            spec.id
        );
        ensure!(
            !spec.recovery.record.trim().is_empty() && !spec.recovery.why.trim().is_empty(),
            "operation `{}` has no recovery rule",
            spec.id
        );
        for required in spec.required_expected_result {
            ensure!(
                spec.expected_result.contains(required),
                "operation `{}` requires result fact `{required}` it does not allow",
                spec.id
            );
        }
        for fact in spec.preconditions {
            ensure!(
                super::facts::ALL_FACTS.contains(fact),
                "operation `{}` pins unknown fact `{fact}`",
                spec.id
            );
        }
        for pointer in spec.bindable_arguments {
            ensure!(
                ryeos_node_runtime::identity::is_valid_json_pointer(pointer),
                "operation `{}` lists bindable argument `{pointer}`, which is not a JSON pointer",
                spec.id
            );
        }
        ensure!(
            !spec.requires_grant_constraint || !spec.bindable_arguments.is_empty(),
            "operation `{}` requires a grant constraint but lets a grant bind nothing",
            spec.id
        );
        if spec.local_signer_only && !spec.authority_bearing {
            bail!(
                "operation `{}` is local-signer-only without being authority-bearing",
                spec.id
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_well_formed() {
        validate_table().unwrap();
    }

    fn constraint(scope: &str, argument: &str) -> OfflineConstraint {
        OfflineConstraint {
            scope: scope.to_owned(),
            argument: argument.to_owned(),
            equals: "fp:x".to_owned(),
            max_uses: 1,
            not_after: Some(2_000_000_000),
        }
    }

    #[test]
    fn a_key_link_grant_is_single_use_and_expiring() {
        let link = "ryeos.offline.node.key.link";
        let mut many = constraint(link, "/link/body/key");
        many.max_uses = 2;
        assert!(validate_grant_constraints(&[many], None).is_err());
        let mut forever = constraint(link, "/link/body/key");
        forever.not_after = None;
        assert!(validate_grant_constraints(&[forever], None).is_err());
        let mut none = constraint(link, "/link/body/key");
        none.max_uses = 0;
        assert!(validate_grant_constraints(&[none], None).is_err());
    }

    #[test]
    fn a_single_use_grant_is_refused_without_a_ceiling_and_beyond_one() {
        let link = "ryeos.offline.node.key.link";
        let one = constraint(link, "/link/body/key");
        // With no ceiling in the policy the node refuses to issue what no use admits.
        let refused = validate_grant_constraints(std::slice::from_ref(&one), None).unwrap_err();
        assert!(refused.to_string().starts_with("grant_ceiling_unavailable"));
        // With a ceiling, a not_after at or under it passes and one past it fails.
        validate_grant_constraints(std::slice::from_ref(&one), Some(2_000_000_000)).unwrap();
        let err = validate_grant_constraints(&[one], Some(1_999_999_999)).unwrap_err();
        assert!(err.to_string().contains("ends by"));
    }

    #[test]
    fn a_grant_naming_a_constrained_scope_must_carry_its_constraint() {
        let link = "ryeos.offline.node.key.link".to_owned();
        let scopes = [link.clone()];
        assert!(validate_scopes_carry_required_constraints(&scopes, &[]).is_err());
        validate_scopes_carry_required_constraints(&scopes, &[constraint(&link, "/link/body/key")])
            .unwrap();
        // A scope that needs no constraint is unaffected.
        validate_scopes_carry_required_constraints(
            &["ryeos.offline.node.allow-restart".to_owned()],
            &[],
        )
        .unwrap();
    }

    #[test]
    fn a_grant_may_bind_only_a_pointer_the_operation_lists() {
        let link = "ryeos.offline.node.key.link";
        let within = |constraints: &[OfflineConstraint]| {
            validate_grant_constraints(constraints, Some(3_000_000_000))
        };
        within(&[constraint(link, "/link/body/key")]).unwrap();
        assert!(within(&[constraint(link, "/link/body/principal")]).is_err());
        assert!(within(&[constraint(link, "/link")]).is_err());
        assert!(
            validate_grant_constraints(
                &[constraint("ryeos.offline.node.allow-restart", "/anything")],
                None
            )
            .is_err()
        );
        assert!(
            validate_grant_constraints(&[constraint("ryeos.offline.node.nope", "/x")], None)
                .is_err()
        );
    }

    #[test]
    fn only_key_link_requires_a_grant_constraint() {
        let required: Vec<_> = operations()
            .iter()
            .filter(|spec| spec.requires_grant_constraint)
            .map(|spec| spec.id)
            .collect();
        assert_eq!(required, ["node.key.link"]);
    }

    #[test]
    fn the_first_cut_operations_are_registered() {
        for id in [
            "node.reset.policy-generation",
            "node.policy-apply",
            "node.policy.accept-shipped",
            "node.external-execution.compose",
            "node.external-execution.qualification-session-compose",
            "node.external-execution.snapshot-compose",
            "node.external-execution.snapshot-qualification-compose",
            "node.external-execution.recompose",
            "node.external-execution.retire",
            "node.capacity.reissue",
            "node.capacity.repair-account",
            "node.capacity.reanchor",
            "node.allow-restart",
            "node.reset.execution-history",
            "node.reset.execution-history-scratch",
            "node.reset.accounting-ledger",
            "node.reset.replay-indexes",
            "node.reset.external-content-bindings",
            "node.large-objects.purge-quarantine",
            "node.authorize-client",
            "node.remote.pin",
            "node.registry.pin",
            "node.registry.unpin",
            "node.bundle.replace",
            "node.bundle.apply-staged",
            "node.bundle.apply-staged-plan",
            "node.bundle-state.export",
            "node.bundle-state.import",
            "node.bundle-state.remove",
            "node.reset.authorization",
            "node.authorization.revoke",
            "node.credentials.backup",
            "node.trust.pin",
            "node.trust.scope",
            "node.trust.retire",
            "node.trust.revoke",
            "node.trust.succeed",
            "node.operator.rotate",
            "node.authoring.rotate",
            "node.project.register",
            "node.project.unregister",
            "node.key.link",
            "node.key.unlink",
            "node.principal.pin",
            "node.principal.unpin",
            "node.bundle-release.abandon-record",
        ] {
            assert!(lookup(id).is_some(), "{id}");
        }
        assert_eq!(operations().len(), 46);
    }

    #[test]
    fn scopes_are_exact_and_carry_the_offline_prefix() {
        for spec in operations() {
            let scope = spec.scope();
            assert!(scope.starts_with("ryeos.offline."), "{scope}");
            assert!(!scope.contains('*'), "{scope}");
            assert!(
                scope.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == b'.'
                    || b == b'-'),
                "{scope} is not a canonical scope spelling"
            );
        }
    }

    #[test]
    fn only_authority_bearing_operations_are_flagged_so() {
        let flagged: Vec<&str> = operations()
            .iter()
            .filter(|spec| spec.authority_bearing)
            .map(|spec| spec.id)
            .collect();
        assert_eq!(
            flagged,
            [
                "node.reset.policy-generation",
                "node.policy-apply",
                "node.policy.accept-shipped",
                "node.external-execution.compose",
                "node.external-execution.qualification-session-compose",
                "node.external-execution.snapshot-compose",
                "node.external-execution.snapshot-qualification-compose",
                "node.external-execution.recompose",
                "node.external-execution.retire",
                "node.bundle-release.abandon-record",
                "node.capacity.reissue",
                "node.capacity.repair-account",
                "node.capacity.reanchor",
                "node.reset.accounting-ledger",
                "node.authorize-client",
                "node.remote.pin",
                "node.registry.pin",
                "node.registry.unpin",
                "node.bundle.replace",
                "node.bundle.apply-staged",
                "node.bundle.apply-staged-plan",
                "node.bundle-state.export",
                "node.bundle-state.import",
                "node.bundle-state.remove",
                "node.reset.authorization",
                "node.authorization.revoke",
                "node.credentials.backup",
                "node.trust.pin",
                "node.trust.scope",
                "node.trust.retire",
                "node.trust.revoke",
                "node.trust.succeed",
                "node.operator.rotate",
                "node.authoring.rotate",
                "node.project.register",
                "node.project.unregister",
                "node.key.link",
                "node.key.unlink",
                "node.principal.pin",
                "node.principal.unpin",
            ]
        );
    }

    #[test]
    fn trust_operations_are_local_signer_only_and_authority_bearing() {
        for id in [
            "node.trust.pin",
            "node.trust.scope",
            "node.trust.retire",
            "node.trust.revoke",
            "node.trust.succeed",
        ] {
            let spec = lookup(id).unwrap();
            assert!(spec.local_signer_only && spec.authority_bearing, "{id}");
            assert!(spec.preconditions.contains(&FACT_TRUST_REGISTRY), "{id}");
        }
    }

    #[test]
    fn accepting_a_shipped_section_is_local_signer_only_and_authority_bearing() {
        let spec = lookup("node.policy.accept-shipped").unwrap();
        assert!(spec.local_signer_only && spec.authority_bearing);
        assert!(!spec.requires_grant_constraint);
        assert!(!spec.daemon_start_only);
        assert!(spec.preconditions.contains(&FACT_POLICY_GENERATION));
        assert!(!spec.id.contains("upgrade"));
    }

    #[test]
    fn principal_pin_operations_are_local_signer_only_and_authority_bearing() {
        for id in ["node.principal.pin", "node.principal.unpin"] {
            let spec = lookup(id).unwrap();
            assert!(spec.local_signer_only && spec.authority_bearing, "{id}");
            assert!(!spec.requires_grant_constraint, "{id}");
            assert!(spec.preconditions.contains(&FACT_TRUST_REGISTRY), "{id}");
        }
        assert!(
            lookup("node.principal.pin")
                .unwrap()
                .slot("record")
                .is_some_and(|slot| slot.required)
        );
    }

    #[test]
    fn key_rotations_are_local_signer_only_and_the_operator_one_is_alone() {
        for id in ["node.operator.rotate", "node.authoring.rotate"] {
            let spec = lookup(id).unwrap();
            assert!(spec.local_signer_only && spec.authority_bearing, "{id}");
            assert!(spec.slot("succession").is_some_and(|s| s.required), "{id}");
            assert!(spec.preconditions.contains(&FACT_TRUST_REGISTRY), "{id}");
        }
        assert!(lookup("node.operator.rotate").unwrap().alone);
        assert!(
            lookup("node.operator.rotate")
                .unwrap()
                .preconditions
                .contains(&FACT_AUTHORIZED_KEYS)
        );
    }

    /// Unlinking stays with the node's local operator. Linking is delegable
    /// only through a grant bound to the one key it links, which must be the
    /// grant holder's own.
    #[test]
    fn only_key_unlink_is_local_signer_only_and_key_link_binds_the_signer() {
        let unlink = lookup("node.key.unlink").unwrap();
        assert!(unlink.local_signer_only && unlink.authority_bearing);
        assert!(unlink.preconditions.contains(&FACT_TRUST_REGISTRY));
        let link = lookup("node.key.link").unwrap();
        assert!(!link.local_signer_only && link.authority_bearing);
        assert!(link.requires_grant_constraint);
        assert!(link.single_use_grant && link.operator_issued_grant);
        assert_eq!(link.signer_bound_argument, Some("/link/body/key"));
        assert!(link.bindable_arguments.contains(&"/link/body/key"));
        assert!(link.preconditions.contains(&FACT_TRUST_REGISTRY));
        for spec in operations().iter().filter(|spec| spec.id != link.id) {
            assert!(spec.signer_bound_argument.is_none(), "{}", spec.id);
            assert!(
                !spec.single_use_grant && !spec.operator_issued_grant,
                "{}",
                spec.id
            );
        }
    }

    #[test]
    fn the_registry_operations_bear_authority_like_a_remote_pin_and_pin_the_registries_fact() {
        let remote = lookup("node.remote.pin").unwrap();
        for id in ["node.registry.pin", "node.registry.unpin"] {
            let spec = lookup(id).unwrap();
            assert!(spec.authority_bearing, "{id}");
            assert_eq!(spec.local_signer_only, remote.local_signer_only, "{id}");
            assert!(!spec.daemon_start_only && !spec.alone, "{id}");
            assert_eq!(spec.preconditions, [FACT_REGISTRIES], "{id}");
            assert!(spec.inputs.is_empty(), "{id}");
        }
    }

    #[test]
    fn the_authorization_reset_is_local_only_and_alone() {
        let spec = lookup("node.reset.authorization").unwrap();
        assert!(spec.local_signer_only && spec.alone && spec.authority_bearing);
        assert!(operations().iter().filter(|s| s.local_signer_only).count() == 25);
    }

    #[test]
    fn apply_staged_is_authority_bearing_local_only_with_no_inputs() {
        let spec = lookup("node.bundle.apply-staged").unwrap();
        assert!(spec.authority_bearing && spec.local_signer_only && !spec.alone);
        assert!(spec.inputs.is_empty());
        assert_eq!(spec.preconditions, &[FACT_BUNDLE_REGISTRATIONS]);
        assert!(spec.expected_result.is_empty() && spec.required_expected_result.is_empty());
        assert_eq!(spec.scope(), "ryeos.offline.node.bundle.apply-staged");
        assert_eq!(spec.recovery.rerun, Rerun::ConvergesOverEffect);
    }

    #[test]
    fn apply_staged_request_validation_checks_name_and_digests() {
        let spec = lookup("node.bundle.apply-staged").unwrap();
        let body = |arguments: serde_json::Value| RequestBody {
            schema: String::new(),
            node_fingerprint: String::new(),
            signer_fingerprint: String::new(),
            signer_grant_digest: None,
            signer_origin_site_id: None,
            operation: spec.id.to_owned(),
            arguments,
            inputs: BTreeMap::new(),
            expected_result: BTreeMap::new(),
            precondition: BTreeMap::new(),
            issued_at: String::new(),
            not_after: String::new(),
        };
        let good = serde_json::json!({
            "name": "site",
            "staged_digest": "a".repeat(64),
            "expected_bundle_set": "b".repeat(64),
        });
        (spec.validate_request)(&body(good.clone())).unwrap();
        let mut bad_name = good.clone();
        bad_name["name"] = serde_json::json!("Site/../x");
        assert!((spec.validate_request)(&body(bad_name)).is_err());
        let mut bad_digest = good.clone();
        bad_digest["staged_digest"] = serde_json::json!("sha256:abc");
        assert!((spec.validate_request)(&body(bad_digest)).is_err());
        let mut no_expectation = good.clone();
        no_expectation
            .as_object_mut()
            .unwrap()
            .remove("expected_bundle_set");
        assert!((spec.validate_request)(&body(no_expectation)).is_err());
        let mut extra = good;
        extra["install_from"] = serde_json::json!("/tmp/x");
        assert!((spec.validate_request)(&body(extra)).is_err());
    }

    #[test]
    fn every_handler_has_a_recovery_rule() {
        for spec in operations() {
            assert!(!spec.recovery.record.trim().is_empty(), "{}", spec.id);
            assert!(!spec.recovery.why.trim().is_empty(), "{}", spec.id);
        }
    }
}
