//! The gate table's probes of the public policy and the seat's
//! local-operator check, per planted shape: each callee reads the caller.

use std::collections::BTreeMap;

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;

/// The callees probed once per shape here, in table order.
pub const PER_SHAPE: [&str; 2] = [
    "AuthorizationPolicy::Public",
    "seat_auth::require_local_operator_seat",
];

/// The callees probed per case here, in table order.
pub const PER_CASE: [&str; 0] = [];

pub fn setup_of(callee: &str) -> Option<&'static str> {
    Some(match callee {
        "AuthorizationPolicy::Public" => "policy: public, over the caller's scopes",
        "seat_auth::require_local_operator_seat" => {
            "seat caller: the signed caller (a browser seat's case is the operator seat the \
             compiled UI binding names, which a signed request cannot present)"
        }
        _ => return None,
    })
}

/// One shape's answers from every per-shape callee, keyed by callee.
pub fn per_shape(state: &AppState, context: &HandlerContext) -> BTreeMap<&'static str, String> {
    use ryeos_runtime::authorizer::{AuthorizationPolicy, Authorizer};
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
        (PER_SHAPE[1], seat_cell),
    ])
}

/// Every per-case callee's cases, keyed by callee.
pub fn per_case() -> BTreeMap<&'static str, BTreeMap<String, String>> {
    BTreeMap::new()
}
