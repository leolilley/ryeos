//! A project's own Surface, view set and views, pushed to a node that has the
//! UI bundle and applied to its live project, compile there under the node's
//! own project-authored bounds.
//!
//! The pushed items are signed by the project's operator. A seat bound to the
//! applied project opens the Surface through the presentation's open-surface
//! operation, and the held descriptor shows that the receiver compiled the
//! travelled items under its own bounds: both views are trusted project
//! items, the view whose read source is listed keeps it, and the view whose
//! source lies outside the receiver's list of read services keeps none.

use crate::project_apply;
use crate::project_push;
use crate::ui_live_rebind_e2e::{
    COMPLETED, PREPARED, Seat, claim_producer, cookie_post, descriptor_of, locate, mint_session,
    session_current, write_signed,
};
use ryeosd::test_support as common;

use common::DaemonHarness;
use reqwest::StatusCode;
use ryeos_client_base::ids::{PresentationId, RyeosViewInstanceKey};
use serde_json::json;

const SURFACE_REF: &str = "surface:acme/ui/travelled";
const GOOD_VIEW: &str = "view:acme/travelled-good";
const PLANTED_VIEW: &str = "view:acme/travelled-planted";
const OUTSIDE_SOURCE: &str = "service:ui/ryeos-ui/node/activity";

fn view_body(name: &str, source: &str) -> String {
    format!(
        "name: {name}\nversion: \"1.0.0\"\ndescription: Travelled\n\nwidget: rows\nsources:\n  default:\n    ref: {source}\n    params: {{ expansions: [] }}\n    collection: rows\n"
    )
}

const SURFACE_BODY: &str = "name: acme-travelled\ntitle: Travelled\nversion: \"1.0.0\"\ncapabilities:\n  sources: [\"ryeos.execute.service.ui/ryeos-ui/field/project\", \"ryeos.execute.service.ui/ryeos-ui/node/activity\"]\n  affordances: []\nview_sets:\n  - view_set:acme/travelled\n";

const VIEW_SET_BODY: &str = "schema: 2\nid: travelled\ntitle: Travelled\nroot:\n  type: group\n  views: [\"view:acme/travelled-good\", \"view:acme/travelled-planted\"]\n  active: 0\n";

#[tokio::test(flavor = "multi_thread")]
async fn a_pushed_project_surface_compiles_on_the_receiver_as_project_authored()
-> anyhow::Result<()> {
    let (harness, fixture) = DaemonHarness::start_fast_with(|_, _, _| Ok(()), |_| {}).await?;
    let operator = fixture.user.clone();

    // The sender's checkout: a Surface, a view set and two views, signed by
    // the project's operator.
    let source = tempfile::tempdir()?;
    let source_root = source.path().canonicalize()?;
    std::fs::create_dir_all(source_root.join(".ryeos"))?;
    std::fs::write(
        source_root.join(".ryeos/manifest.yaml"),
        "name: travelled-project\n",
    )?;
    write_signed(
        &source_root,
        ".ryeos/surfaces/acme/ui/travelled.yaml",
        SURFACE_BODY,
        &operator,
    );
    write_signed(
        &source_root,
        ".ryeos/view_sets/acme/travelled.yaml",
        VIEW_SET_BODY,
        &operator,
    );
    write_signed(
        &source_root,
        ".ryeos/views/acme/travelled-good.yaml",
        &view_body("acme-travelled-good", "service:ui/ryeos-ui/field/project"),
        &operator,
    );
    write_signed(
        &source_root,
        ".ryeos/views/acme/travelled-planted.yaml",
        &view_body("acme-travelled-planted", OUTSIDE_SOURCE),
        &operator,
    );

    // The receiver's live checkout declares the project; the push and the
    // apply are the routes a remote push uses.
    let live = tempfile::tempdir()?;
    let live_root = live.path().canonicalize()?;
    std::fs::create_dir_all(live_root.join(".ryeos"))?;
    std::fs::write(
        live_root.join(".ryeos/manifest.yaml"),
        "name: travelled-project\n",
    )?;
    let live_path = live_root.to_str().expect("utf-8 live path");
    let captured = project_push::capture_ai_only_snapshot(&source_root, None)?;
    let pushed = project_push::push_snapshot(&harness, live_path, &captured).await?;
    let (status, applied) =
        project_apply::apply_snapshot(&harness, live_path, &pushed.snapshot_hash, None).await?;
    anyhow::ensure!(
        status.is_success(),
        "apply the pushed snapshot: {status} {applied}"
    );
    anyhow::ensure!(
        live_root
            .join(".ryeos/surfaces/acme/ui/travelled.yaml")
            .is_file(),
        "the Surface reached the receiver's live project: {applied}"
    );

    // A seat bound to the applied project opens the travelled Surface.
    let (session_id, root) = mint_session(&harness, Some(&live_root)).await?;
    let producer = claim_producer(&harness, &session_id, &root).await?;
    let current = session_current(&harness, &session_id).await?;
    let bounds = descriptor_of(&current, root["binding_attachment_id"].as_str().unwrap())
        ["binding_request_bounds"]
        .clone();
    let mut seat = Seat {
        session_id: session_id.clone(),
        producer,
        root: root.clone(),
        bounds,
        next_engine_seq: 0,
    };
    let presentation_id = PresentationId::try_new(seat.presentation_id().to_owned())
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    let origin = RyeosViewInstanceKey::shared_dialog(&presentation_id, "surfaces")
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    let admission = seat.prepared_operation(
        json!({
            "kind": "admission",
            "purpose": "open_surface",
            "surface_open_target": {
                "selection": {"kind": "authored", "surface_ref": SURFACE_REF},
                "placement": {"kind": "new_surface"},
            },
            "particular_selection": null,
            "invocation_origin": origin,
            "request": {
                "binding_attachment_id": root["binding_attachment_id"],
                "binding_generation": root["binding_generation"],
                "binding_digest": root["binding_digest"],
                "coordinate": {
                    "kind": "affordance",
                    "view_ref": "view:ryeos/surfaces/list",
                    "affordance_id": "open",
                },
                "payload": {"kind": "selection", "record": {"canonical_ref": SURFACE_REF}},
            },
            "success_notice": null,
        }),
        "00000000-0000-4000-8000-000000000000",
    );
    seat.append(&harness, &[(PREPARED, serde_json::to_value(&admission)?)])
        .await?;
    let (status, dispatched) = cookie_post(
        &harness,
        "/ui/api/invocations/dispatch",
        &session_id,
        json!({
            "presentation_operation_id": admission.operation_id,
            "producer": seat.producer,
            "binding": admission.admission().expect("admission body").request,
        }),
    )
    .await?;
    anyhow::ensure!(
        status == StatusCode::OK,
        "open the travelled Surface: {dispatched}"
    );
    let opened = locate(&dispatched, "ui_transition");
    let transition = &opened["ui_transition"];
    anyhow::ensure!(transition["kind"] == "open_surface", "{dispatched}");
    seat.append(
        &harness,
        &[(
            COMPLETED,
            json!({"operation_id": admission.operation_id, "result": opened}),
        )],
    )
    .await?;

    // The held descriptor is the receiver's own compile of what travelled.
    let current = session_current(&harness, &session_id).await?;
    let attachment_id = transition["attachment"]["binding_attachment_id"]
        .as_str()
        .expect("the opened Surface has an attachment");
    let held = descriptor_of(&current, attachment_id);
    let shown = serde_json::to_string(held)?;
    anyhow::ensure!(
        held["named_items"]
            .as_array()
            .is_some_and(|items| items.iter().any(|item| item == GOOD_VIEW)),
        "the compiled Surface names {GOOD_VIEW}: {shown}"
    );
    // Each travelled item is read from the project space as a trusted project
    // item of the operator who signed it.
    let presentation = &held["presentation"];
    let surface = &presentation["definition"]["surface"]["authorship"];
    anyhow::ensure!(
        surface["space"] == "project" && surface["trust_class"] == "trusted_project",
        "the Surface is a trusted project item: {shown}"
    );
    let views = &presentation["views"];
    for view in [GOOD_VIEW, PLANTED_VIEW] {
        let authorship = &views[view]["authorship"];
        anyhow::ensure!(
            authorship["space"] == "project" && authorship["trust_class"] == "trusted_project",
            "{view} is a trusted project item: {shown}"
        );
    }
    // The receiver's own bounds apply: the view whose read source the node
    // does not list keeps none of it, and the listed one keeps its source.
    anyhow::ensure!(
        views[GOOD_VIEW]["sources"]["default"]["ref"] == "service:ui/ryeos-ui/field/project",
        "the listed source stays on {GOOD_VIEW}: {shown}"
    );
    anyhow::ensure!(
        views[PLANTED_VIEW]["sources"] == json!({})
            && views[PLANTED_VIEW]["authorship"]["source_refs"] == json!([]),
        "{PLANTED_VIEW} keeps no source past the node's list: {shown}"
    );
    Ok(())
}
