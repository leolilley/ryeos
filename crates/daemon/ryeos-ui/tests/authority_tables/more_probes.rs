//! The gate table's probes of the membership judgement, the public policy
//! and the seat's local-operator check: per planted shape where the callee
//! reads the caller, and per case where it judges something else.

use std::collections::BTreeMap;

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::membership_judgement::{self as membership, MembershipJudgementError};
use ryeos_app::state::AppState;

/// The callees probed once per shape here, in table order.
pub const PER_SHAPE: [&str; 6] = [
    "AuthorizationPolicy::Public",
    "membership_judgement::judge_membership",
    "membership_judgement::member_class_and_ceiling",
    "membership_judgement::admit_member_launch",
    "membership_judgement::admit_member_launch_inputs",
    "seat_auth::require_local_operator_seat",
];

/// The callees probed per case here, in table order.
pub const PER_CASE: [&str; 2] = [
    "membership_judgement::refuse_member_launch_capability",
    "membership_judgement::admit_member_callback_start",
];

pub fn setup_of(callee: &str) -> Option<&'static str> {
    Some(match callee {
        "AuthorizationPolicy::Public" => "policy: public, over the caller's scopes",
        "membership_judgement::judge_membership" => {
            "grant: the caller's own, read as request authentication reads it; not_judged when \
             membership does not judge the grant, admit when it places it in a class"
        }
        "membership_judgement::member_class_and_ceiling" => {
            "grant: the caller's own; not_judged when no class is reported, admit when one is"
        }
        "membership_judgement::admit_member_launch" => {
            "acting key: the caller's; nothing sealed; capability: the probe capability; \
             not_judged when membership does not judge the key"
        }
        "membership_judgement::admit_member_launch_inputs" => {
            "inputs: built for a launch acting for the caller, with the caller's context and the \
             probe capability; not_judged when membership does not judge the key"
        }
        "seat_auth::require_local_operator_seat" => {
            "seat caller: the signed caller (a browser seat's case is the operator seat the \
             compiled UI binding names, which a signed request cannot present)"
        }
        "membership_judgement::refuse_member_launch_capability" => {
            "cases: whether the running class enforces a member's tools, and whether the \
             member's scopes hold a launch capability"
        }
        "membership_judgement::admit_member_callback_start" => {
            "cases: the thread a running job names; the key it acts for is then judged as \
             admit_member_launch_inputs judges it"
        }
        _ => return None,
    })
}

fn judgement<T>(result: Result<Option<T>, MembershipJudgementError>) -> String {
    match result {
        Ok(Some(_)) => "admit".to_owned(),
        Ok(None) => "not_judged".to_owned(),
        Err(MembershipJudgementError::Refused(refusal)) => format!("refuse:{}", refusal.code()),
        Err(MembershipJudgementError::Unavailable(_)) => "refuse:unavailable".to_owned(),
    }
}

/// One shape's answers from every per-shape callee, keyed by callee.
pub fn per_shape(
    state: &AppState,
    context: &HandlerContext,
    probe_cap: &str,
) -> BTreeMap<&'static str, String> {
    use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
    let bare = context
        .fingerprint
        .strip_prefix("fp:")
        .unwrap_or(&context.fingerprint);
    let grant = ryeos_node_runtime::identity::load_verified_authorized_key_unjudged(
        bare,
        &state.config.authorized_keys_dir,
        &state.identity,
    );
    let (judged, reported) = match &grant {
        Ok(Some(grant)) => (
            judgement(
                membership::judge_membership(state, grant, bare, grant.gate_scopes())
                    .map(|(class, _)| class),
            ),
            if membership::member_class_and_ceiling(state, grant).is_some() {
                "admit".to_owned()
            } else {
                "not_judged".to_owned()
            },
        ),
        Ok(None) => ("no_grant".to_owned(), "no_grant".to_owned()),
        Err(_) => ("grant_unreadable".to_owned(), "grant_unreadable".to_owned()),
    };
    let capabilities = [probe_cap.to_owned()];
    let inputs = membership::MemberLaunchInputs::for_launch(
        &context.fingerprint,
        Some(context),
        None,
        &capabilities,
    );
    let seat = ryeos_ui::seat_auth::SeatCaller::Direct {
        principal_id: context.fingerprint.clone(),
        every_owner: false,
    };
    let seat_cell = match ryeos_ui::seat_auth::require_local_operator_seat(&seat, context, state) {
        Ok(()) => "admit".to_owned(),
        Err(ryeos_app::handler_error::HandlerError::Structured { code, .. }) => {
            format!("refuse:{code}")
        }
        Err(_) => "refuse:untyped".to_owned(),
    };
    BTreeMap::from([
        (
            PER_SHAPE[0],
            match Authorizer::new().authorize(&context.scopes, &AuthorizationPolicy::Public) {
                Ok(_) => "admit".to_owned(),
                Err(_) => "refuse:untyped".to_owned(),
            },
        ),
        (PER_SHAPE[1], judged),
        (PER_SHAPE[2], reported),
        (
            PER_SHAPE[3],
            judgement(membership::admit_member_launch(
                state,
                &context.fingerprint,
                None,
                &capabilities,
            )),
        ),
        (
            PER_SHAPE[4],
            judgement(membership::admit_member_launch_inputs(state, &inputs)),
        ),
        (PER_SHAPE[5], seat_cell),
    ])
}

/// Every per-case callee's cases, keyed by callee.
pub fn per_case(state: &AppState) -> BTreeMap<&'static str, BTreeMap<String, String>> {
    let launch = ["ryeos.execute.tool.gate-table/probe".to_owned()];
    let plain = ["ryeos.fetch.item.gate-table/probe".to_owned()];
    let refused = |result: Result<(), membership::MembershipRefusal>| match result {
        Ok(()) => "admit".to_owned(),
        Err(refusal) => format!("refuse:{}", refusal.code()),
    };
    BTreeMap::from([
        (
            PER_CASE[0],
            BTreeMap::from([
                (
                    "enforcing_class_launch_scope".to_owned(),
                    refused(membership::refuse_member_launch_capability(
                        true, "probe", &launch,
                    )),
                ),
                (
                    "other_class_launch_scope".to_owned(),
                    refused(membership::refuse_member_launch_capability(
                        false, "probe", &launch,
                    )),
                ),
                (
                    "other_class_no_launch_scope".to_owned(),
                    refused(membership::refuse_member_launch_capability(
                        false, "probe", &plain,
                    )),
                ),
            ]),
        ),
        (
            PER_CASE[1],
            BTreeMap::from([(
                "thread_not_recorded".to_owned(),
                judgement(membership::admit_member_callback_start(
                    state,
                    "T-gate-table-probe",
                    &plain,
                )),
            )]),
        ),
    ])
}
