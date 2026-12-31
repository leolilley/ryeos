//! The gate table's probe of the seat's local-operator check, per planted
//! shape: the callee reads the caller.

use std::collections::BTreeMap;

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::state::AppState;

/// The callees probed once per shape here, in table order.
pub const PER_SHAPE: [&str; 1] = ["seat_auth::require_local_operator_seat"];

/// The callees probed per case here, in table order.
pub const PER_CASE: [&str; 0] = [];

pub fn setup_of(callee: &str) -> Option<&'static str> {
    Some(match callee {
        "seat_auth::require_local_operator_seat" => {
            "seat caller: the signed caller (a browser seat's case is the operator seat the \
             compiled UI binding names, which a signed request cannot present)"
        }
        _ => return None,
    })
}

/// One shape's answers from every per-shape callee, keyed by callee.
pub fn per_shape(state: &AppState, context: &HandlerContext) -> BTreeMap<&'static str, String> {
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
    BTreeMap::from([(PER_SHAPE[0], seat_cell)])
}

/// Every per-case callee's cases, keyed by callee.
pub fn per_case() -> BTreeMap<&'static str, BTreeMap<String, String>> {
    BTreeMap::new()
}
