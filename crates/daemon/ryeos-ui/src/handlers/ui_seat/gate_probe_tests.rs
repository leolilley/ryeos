//! The authority gate table's probe of the seat ingress check: a completed
//! read of one browser session's seat decides whether a holder of that
//! session may act through the seat's current producer. Each case is a
//! session and producer presented to one read; the answers must equal the
//! check's `today` cells in the gate table.

use std::collections::BTreeMap;

use super::*;

const GATE_TABLE: &str = "crates/daemon/ryeos-ui/tests/authority_gate_table.yaml";
const CALLEE: &str = "CompletedSeatIngressRead::admit_ingress";

fn recorded() -> BTreeMap<String, String> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(GATE_TABLE);
    let text = std::fs::read_to_string(&path).unwrap();
    let table: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
    table["probes"]
        .as_sequence()
        .into_iter()
        .flatten()
        .find(|probe| probe["callee"].as_str() == Some(CALLEE))
        .map(|probe| serde_yaml::from_value(probe["today"].clone()).unwrap())
        .unwrap_or_default()
}

fn cell<T>(result: Result<T>) -> String {
    match result {
        Ok(_) => "admit".to_owned(),
        Err(error) => {
            let code = match ryeos_app::handler_error::extract_handler_error(&error) {
                Some(HandlerError::Structured { code, .. }) => code.clone(),
                Some(HandlerError::NotFound) => "not_found".to_owned(),
                Some(HandlerError::Forbidden(_)) => "forbidden".to_owned(),
                Some(HandlerError::BadRequest(_)) => "bad_request".to_owned(),
                Some(HandlerError::Conflict(_)) => "conflict".to_owned(),
                Some(HandlerError::Internal(_)) => "internal".to_owned(),
                None => "untyped".to_owned(),
            };
            format!("refuse:{code}")
        }
    }
}

#[tokio::test]
async fn the_seat_ingress_check_answers_as_the_gate_table_records() {
    ryeos_engine::skip_without_live_bundles!();
    let (_tmp, _owner, state) = crate::test_support::build_test_state_with_live_bundles();
    let (session_id, _, producer, _) = crate::test_support::live_shipped_presentation(&state).await;
    let (other_id, _, other_producer, _) =
        crate::test_support::live_shipped_presentation(&state).await;
    let state = Arc::new(state);
    let ui = get_ui_state(&state).expect("UiState set");
    let session = ui.browser_sessions.get_session(&session_id).unwrap();
    let other = ui.browser_sessions.get_session(&other_id).unwrap();
    let read = read_completed_seat_ingress(state.clone(), &session, &producer)
        .await
        .expect("read the seat");
    let mut stale = producer.clone();
    stale.producer_incarnation = "0".repeat(64);
    let live = BTreeMap::from([
        (
            "own_session_current_producer".to_owned(),
            cell(read.admit_ingress(&state, &session, &producer)),
        ),
        (
            "other_session_presents_the_read".to_owned(),
            cell(read.admit_ingress(&state, &other, &producer)),
        ),
        (
            "other_seats_producer".to_owned(),
            cell(read.admit_ingress(&state, &session, &other_producer)),
        ),
        (
            "stale_producer_incarnation".to_owned(),
            cell(read.admit_ingress(&state, &session, &stale)),
        ),
        (
            "other_session_reads_this_seat".to_owned(),
            cell(read_completed_seat_ingress(state.clone(), &other, &producer).await),
        ),
    ]);
    assert_eq!(
        recorded(),
        live,
        "the gate table's cells for {CALLEE} differ; live cells:\n{}",
        serde_yaml::to_string(&live).unwrap()
    );
}
