//! `external-content/bind-selected` answers a product selection list that is
//! empty, longer than the bound or whose inputs are larger than the bound
//! with one typed 4xx, never a 500 `internal`: the caller's input is refused
//! before any staging or binding is looked up.

use ryeosd::test_support as common;

use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use common::DaemonHarness;
use serde_json::{Value, json};

const SERVICE: &str = "service:external-content/bind-selected";
const CODE: &str = "product_selection_batch_refused";
const OWNER: &str = "fp:0000000000000000000000000000000000000000000000000000000000000000";
const HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn selection(declaration_id: String) -> Value {
    json!({
        "declaration_id": declaration_id,
        "witness_hash": HASH,
        "witness_source": { "kind": "local_capture" },
        "qualification_hash": null,
        "remote_testimony": null,
    })
}

async fn bind_selected(h: &DaemonHarness, selections: Vec<Value>) -> Result<(u16, Value)> {
    let parameters = json!({
        "staging_id": "staging-not-looked-up",
        "request_digest": HASH,
        "manifest_hash": HASH,
        "consumer_ref": "tool:test/product-reader",
        "consumer_kind": "installed_bundle",
        "product_selections": selections,
        "product_owner_principal": OWNER,
    });
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(120),
        h.post_execute(SERVICE, ".", parameters),
    )
    .await
    .context("bind-selected timed out")??;
    Ok((status.as_u16(), body))
}

fn code_of(body: &Value) -> Option<&str> {
    body.get("code")
        .or_else(|| body.pointer("/error/code"))
        .or_else(|| body.pointer("/result/code"))
        .and_then(Value::as_str)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_longer_or_larger_selection_list_is_refused_with_its_own_code() -> Result<()> {
    let (h, _fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {}).await?;
    let ids = |count: usize, width: usize| -> Vec<Value> {
        (0..count)
            .map(|index| selection(format!("{index:0width$}")))
            .collect()
    };
    for (what, selections) in [
        ("an empty list", Vec::new()),
        ("a list longer than the bound", ids(33, 4)),
        ("inputs larger than the bound", ids(32, 700)),
    ] {
        let (status, body) = bind_selected(&h, selections).await?;
        ensure!(
            (400..500).contains(&status) && code_of(&body) == Some(CODE),
            "{what}: expected a 4xx carrying {CODE}, got {status}: {body}"
        );
    }
    Ok(())
}
