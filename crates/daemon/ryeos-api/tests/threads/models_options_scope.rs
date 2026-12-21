//! `models.options` is an owner-scoped read of the model a thread or item runs
//! with and the model choices that can be rebound. A member reads its own
//! thread and sees every choice disabled as `rebind_operator_only`; the
//! operator sees the real reasons. A stranger learns nothing of a thread.

use ryeos_api::test_support as test_state;

use std::collections::BTreeMap;

use ryeos_api::handler_context::HandlerContext;
use ryeos_api::handlers::models_options::{
    BindingScope, OptionsSource, RebindRule, Routing, Sealed, answer, judge_requested_rebind,
    model_choice_offered, option_id, require_operator_rebind,
};
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;
use ryeos_app::state_store::NewThreadRecord;
use ryeos_engine::runtime_registry::ContinuationRebind;
use ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass;
use ryeos_runtime::model_target::EffortSchemaFacts;
use ryeos_state::objects::{
    EnvironmentAuthority, ExecutionProjectAuthority, PinnedProjectRealization,
    PinnedTerminalPublication,
};
use serde_json::{Value, json};

#[path = "../../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

const CAP: &str = "ryeos.execute.service.models/options";
const BINDINGS: &str = "ryeos.execute.directive.test/models/*";
const ITEM: &str = "ryeos.execute.directive.test/item";
const MEMBER: &str = "fp:1111111111111111111111111111111111111111111111111111111111111111";
const STRANGER: &str = "fp:2222222222222222222222222222222222222222222222222222222222222222";
const SECRET: &str = "sk-live-planted-secret-value";

struct Fake {
    rule: RebindRule,
    /// Refs of installed bindings whose signer this node does not trust.
    untrusted: &'static [&'static str],
}

impl Fake {
    fn new() -> Self {
        Self {
            rule: RebindRule {
                rebind: ContinuationRebind::Operator,
                carry_minimum: Some(16_000),
            },
            untrusted: &[],
        }
    }
}

impl OptionsSource for Fake {
    fn routing(&self) -> Result<Routing, HandlerError> {
        Ok(serde_json::from_value(json!({"tiers": {
            "big": {"provider": "prov-a", "model": "model-big", "context_window": 200000},
            "small": {"provider": "prov-b", "model": "model-small", "context_window": 8000},
        }}))
        .unwrap())
    }

    fn binding_refs(&self) -> Result<Vec<String>, HandlerError> {
        Ok(["big", "ghost", "small"]
            .iter()
            .map(|tier| format!("directive:test/models/{tier}"))
            .collect())
    }

    fn model_block(&self, item_ref: &str) -> Result<Option<Value>, HandlerError> {
        match item_ref {
            "directive:test/item" => Ok(Some(json!({"tier": "big"}))),
            "directive:test/behaviour" => Ok(None),
            other => match other.rsplit('/').next() {
                Some(tier @ ("big" | "ghost" | "small")) => Ok(Some(json!({"tier": tier}))),
                _ => Err(HandlerError::NotFound),
            },
        }
    }

    fn is_trusted(&self, item_ref: &str, _scope: BindingScope<'_>) -> Result<bool, HandlerError> {
        Ok(!self.untrusted.contains(&item_ref))
    }

    fn runtime_rule(&self, _kind: &str) -> Result<RebindRule, HandlerError> {
        Ok(self.rule)
    }

    fn effort_schema(
        &self,
        _provider_id: &str,
        _model: &str,
    ) -> Result<Option<EffortSchemaFacts>, HandlerError> {
        Ok(None)
    }

    fn sealed(&self, thread_id: &str) -> Result<Option<Sealed>, HandlerError> {
        Ok((thread_id != "T-bare").then(|| Sealed {
            facts: json!({
                "provider_id": "prov-a",
                "model_name": "model-big",
                "context_window": 200000,
                "reasoning": {"mode": "enabled", "effort": "high"},
                "config_hash": SECRET,
            }),
            model_ref: Some("directive:test/models/big".to_owned()),
            rule: self.rule,
        }))
    }
}

/// The identity a test key acts for: its digest as an identity id.
fn identity(key: &str) -> ryeos_state::principal_id::PrincipalId {
    format!("pid:v1:{}", key.strip_prefix("fp:").unwrap())
        .parse()
        .unwrap()
}

fn create_thread(state: &AppState, thread_id: &str, owner: &str) {
    let hash = "a".repeat(64);
    let base = "b".repeat(64);
    let project_authority = ExecutionProjectAuthority::pinned(
        "d".repeat(64),
        None,
        base.clone(),
        PinnedProjectRealization::Cow {
            terminal_publication: PinnedTerminalPublication::RetainResult,
        },
        EnvironmentAuthority::None,
        Vec::new(),
    )
    .unwrap();
    state
        .state_store
        .create_thread_for_test(&NewThreadRecord {
            thread_id: thread_id.to_owned(),
            chain_root_id: thread_id.to_owned(),
            kind: "directive".to_owned(),
            item_ref: "directive:test/item".to_owned(),
            executor_ref: "native:test".to_owned(),
            backend_kind: None,
            launch_mode: "wait".to_owned(),
            current_site_id: "site:test".to_owned(),
            origin_site_id: "site:test".to_owned(),
            upstream_thread_id: None,
            requested_by: Some(owner.to_owned()),
            project_root: None,
            project_authority,
            base_project_snapshot_hash: Some(base),
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: Some(ryeos_state::objects::CapturedThreadHistoryPolicy {
                retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
                canonical_item_ref: "directive:test/item".to_owned(),
                item_content_hash: hash.clone(),
                item_signer_fingerprint: Some(hash.clone()),
                item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: hash,
                resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                    node_policy:
                        ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }),
            owner: Some(identity(owner)),
        })
        .unwrap();
}

fn scopes() -> Vec<String> {
    vec![CAP.to_owned(), BINDINGS.to_owned(), ITEM.to_owned()]
}

fn member(fingerprint: &str) -> HandlerContext {
    HandlerContext::new_with_authority(
        fingerprint.to_owned(),
        scopes(),
        true,
        Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
        Some(format!("site:{}", "c".repeat(64))),
    )
    .with_identity(Some(identity(fingerprint)))
}

fn operator_id(state: &AppState) -> String {
    ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
        .unwrap()
        .principal_id()
}

fn operator(state: &AppState) -> HandlerContext {
    HandlerContext::new_with_authority(
        operator_id(state),
        scopes(),
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
    .with_identity(Some(identity(&operator_id(state))))
}

fn ask(
    state: &AppState,
    ctx: &HandlerContext,
    params: Value,
    source: &Fake,
) -> Result<Value, HandlerError> {
    answer(serde_json::from_value(params).unwrap(), ctx, state, source)
}

fn choice<'a>(answer: &'a Value, model: &str) -> &'a Value {
    answer["choices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["model"] == model || (model == "ghost" && row["model"].is_null()))
        .unwrap_or_else(|| panic!("no choice {model}: {answer}"))
}

fn structured_code(error: HandlerError) -> String {
    match error {
        HandlerError::Structured { code, .. } => code,
        other => panic!("expected a structured refusal, got {other:?}"),
    }
}

#[test]
fn a_member_sees_every_choice_disabled_as_rebind_operator_only() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    create_thread(&state, "T-mine", MEMBER);
    let read = ask(
        &state,
        &member(MEMBER),
        json!({"thread_id": "T-mine"}),
        &Fake::new(),
    )
    .unwrap();
    // Its own thread's current values are still read.
    assert_eq!(read["current"]["model"], "model-big");
    assert_eq!(read["current"]["tier"], "big");
    assert_eq!(read["current"]["reasoning"]["effort"], "high");
    let rows = read["choices"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    for row in rows {
        assert_eq!(row["enabled"], false, "{row}");
        assert_eq!(row["reason"], "rebind_operator_only", "{row}");
    }
}

#[test]
fn an_operator_sees_the_real_reasons() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let ctx = operator(&state);
    create_thread(&state, "T-op", &operator_id(&state));
    let read = ask(&state, &ctx, json!({"thread_id": "T-op"}), &Fake::new()).unwrap();
    assert_eq!(read["carry_minimum"], 16000);
    let big = choice(&read, "model-big");
    assert_eq!(big["enabled"], true);
    assert!(big.get("reason").is_none());
    let small = choice(&read, "model-small");
    assert_eq!(small["enabled"], false);
    assert_eq!(small["reason"], "context_window_below_carry_minimum");
    let ghost = choice(&read, "ghost");
    assert_eq!(ghost["reason"], "model_tier_not_found");
    assert_eq!(read["current_option_id"], big["option_id"]);
}

#[test]
fn a_thread_that_has_not_settled_applies_on_the_next_continuation() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    create_thread(&state, "T-live", MEMBER);
    let read = ask(
        &state,
        &member(MEMBER),
        json!({"thread_id": "T-live"}),
        &Fake::new(),
    )
    .unwrap();
    assert_eq!(read["applies"], "next_continuation");
}

#[test]
fn option_ids_are_stable_across_calls_and_are_not_the_ref() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    create_thread(&state, "T-ids", MEMBER);
    let params = json!({"thread_id": "T-ids"});
    let first = ask(&state, &member(MEMBER), params.clone(), &Fake::new()).unwrap();
    let second = ask(&state, &member(MEMBER), params, &Fake::new()).unwrap();
    assert_eq!(first["choices"], second["choices"]);
    for row in first["choices"].as_array().unwrap() {
        let id = row["option_id"].as_str().unwrap();
        assert!(id.starts_with("opt_") && !id.contains("models") && !id.contains("test"));
    }
    assert!(!first.to_string().contains("directive:"));
}

#[test]
fn no_response_string_carries_a_secret_looking_value() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    create_thread(&state, "T-secret", MEMBER);
    let read = ask(
        &state,
        &member(MEMBER),
        json!({"thread_id": "T-secret"}),
        &Fake::new(),
    )
    .unwrap();
    let text = read.to_string();
    assert!(!text.contains(SECRET) && !text.contains("sk-") && !text.contains("config_hash"));
}

#[test]
fn a_stranger_and_an_unknown_thread_are_both_not_found() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    create_thread(&state, "T-theirs", MEMBER);
    for (ctx, id) in [
        (member(STRANGER), "T-theirs"),
        (member(MEMBER), "T-nowhere"),
    ] {
        let error = ask(&state, &ctx, json!({"thread_id": id}), &Fake::new()).unwrap_err();
        assert!(matches!(error, HandlerError::NotFound), "{error:?}");
    }
}

#[test]
fn a_thread_without_a_sealed_model_binding_is_refused_typed() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    create_thread(&state, "T-bare", MEMBER);
    let error = ask(
        &state,
        &member(MEMBER),
        json!({"thread_id": "T-bare"}),
        &Fake::new(),
    )
    .unwrap_err();
    assert_eq!(structured_code(error), "thread_has_no_model_binding");
}

#[test]
fn neither_or_both_targets_are_refused_with_a_typed_code() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    for params in [
        json!({}),
        json!({"thread_id": "T", "item_ref": "directive:test/item"}),
    ] {
        let error = ask(&state, &member(MEMBER), params, &Fake::new()).unwrap_err();
        assert_eq!(structured_code(error), "model_options_target_required");
    }
}

#[test]
fn a_malformed_item_ref_is_refused_with_a_typed_code() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let error = ask(
        &state,
        &member(MEMBER),
        json!({"item_ref": "not a ref"}),
        &Fake::new(),
    )
    .unwrap_err();
    assert_eq!(structured_code(error), "model_options_item_ref_invalid");
}

#[test]
fn a_binding_signed_never_is_not_rebindable_for_the_operator_either() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    create_thread(&state, "T-never", &operator_id(&state));
    let fake = Fake {
        rule: RebindRule {
            rebind: ContinuationRebind::Never,
            carry_minimum: Some(16_000),
        },
        untrusted: &[],
    };
    let read = ask(
        &state,
        &operator(&state),
        json!({"thread_id": "T-never"}),
        &fake,
    )
    .unwrap();
    assert_eq!(read["rebindable"], false);
    assert_eq!(read["choices"], json!([]));
}

#[test]
fn an_item_reads_its_own_model_and_never_a_rebind_it_may_not_have() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let read = ask(
        &state,
        &member(MEMBER),
        json!({"item_ref": "directive:test/item"}),
        &Fake::new(),
    )
    .unwrap();
    assert_eq!(read["target"], "item");
    assert_eq!(read["applies"], "now");
    assert_eq!(read["current"]["model"], "model-big");
    assert!(
        read["choices"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| { row["reason"] == "rebind_operator_only" && row["enabled"] == false })
    );
    // An item the caller cannot execute is not described to it.
    let bare = HandlerContext::new_with_authority(
        MEMBER.to_owned(),
        vec![CAP.to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
        Some(format!("site:{}", "c".repeat(64))),
    )
    .with_identity(Some(identity(MEMBER)));
    let error = ask(
        &state,
        &bare,
        json!({"item_ref": "directive:test/item"}),
        &Fake::new(),
    )
    .unwrap_err();
    assert!(matches!(error, HandlerError::NotFound), "{error:?}");
}

#[test]
fn an_item_without_a_model_block_says_the_binding_supplies_it() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let mut ctx_scopes = scopes();
    ctx_scopes.push("ryeos.execute.directive.test/behaviour".to_owned());
    let ctx = HandlerContext::new_with_authority(
        MEMBER.to_owned(),
        ctx_scopes,
        true,
        Some(AuthorizedKeyPrincipalClass::RemotePrincipal),
        Some(format!("site:{}", "c".repeat(64))),
    )
    .with_identity(Some(identity(MEMBER)));
    let read = ask(
        &state,
        &ctx,
        json!({"item_ref": "directive:test/behaviour"}),
        &Fake::new(),
    )
    .unwrap();
    assert!(read["current"].is_null());
    assert_eq!(read["current_unavailable"], "model_comes_from_the_binding");
}

#[test]
fn a_runtime_that_seals_the_binding_offers_no_choices() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    create_thread(&state, "T-sealed", MEMBER);
    let fake = Fake {
        rule: RebindRule {
            rebind: ContinuationRebind::Never,
            carry_minimum: None,
        },
        untrusted: &[],
    };
    let read = ask(
        &state,
        &member(MEMBER),
        json!({"thread_id": "T-sealed"}),
        &fake,
    )
    .unwrap();
    assert_eq!(read["rebindable"], false);
    assert_eq!(read["choices"], json!([]));
}

#[test]
fn the_handler_names_no_provider_in_code() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = root.join("../../../bundles/directive/.ryeos/config/ryeos-runtime/model-providers");
    let mut ids = BTreeMap::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            ids.insert(stem.to_owned(), ());
        }
    }
    assert!(ids.len() >= 5, "found only {} provider ids", ids.len());
    let source = std::fs::read_to_string(root.join("src/handlers/models_options.rs")).unwrap();
    let production = rust_source_text::production_text("models_options.rs", &source);
    for id in ids.keys() {
        assert!(
            !production.contains(&format!("\"{id}\"")),
            "the handler holds the literal provider id {id:?}"
        );
    }
}

fn refusal(error: HandlerError) -> (String, u16, Value) {
    match error {
        HandlerError::Structured { code, status, body } => (code, status, body),
        other => panic!("expected a structured refusal, got {other:?}"),
    }
}

fn offered(
    state: &AppState,
    ctx: &HandlerContext,
    fake: &Fake,
    thread_id: &str,
    new_ref: &str,
) -> Result<(), HandlerError> {
    model_choice_offered(fake, thread_id, new_ref, ctx, state)
}

#[test]
fn a_member_rebind_is_refused_rebind_operator_only() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let judged =
        ryeos_app::operator_authority::disclosure_class_for(&state, &member(MEMBER)).is_operator();
    assert!(!judged);
    let (code, status, body) = refusal(require_operator_rebind(judged).unwrap_err());
    assert_eq!(code, "rebind_operator_only");
    assert_eq!(status, 403);
    assert!(!body.to_string().contains("directive:"));
}

#[test]
fn an_operator_rebind_to_an_offered_choice_is_allowed() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let ctx = operator(&state);
    let judged = ryeos_app::operator_authority::disclosure_class_for(&state, &ctx).is_operator();
    assert!(judged);
    require_operator_rebind(judged).unwrap();
    offered(
        &state,
        &ctx,
        &Fake::new(),
        "T-op",
        "directive:test/models/big",
    )
    .unwrap();
}

#[test]
fn a_ref_the_options_do_not_list_is_not_offered() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let ctx = operator(&state);
    let unlisted = "directive:test/models/elsewhere";
    let (code, status, body) =
        refusal(offered(&state, &ctx, &Fake::new(), "T-op", unlisted).unwrap_err());
    assert_eq!(code, "model_choice_not_offered");
    assert_eq!(status, 409);
    assert_eq!(body["reason"], "not_listed");
    assert_eq!(body["option_id"], option_id(unlisted));
    assert!(!body.to_string().contains(unlisted));
}

#[test]
fn a_listed_but_disabled_choice_is_refused_with_its_reason() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let ctx = operator(&state);
    for (reference, reason) in [
        (
            "directive:test/models/small",
            "context_window_below_carry_minimum",
        ),
        ("directive:test/models/ghost", "model_tier_not_found"),
    ] {
        let (code, status, body) =
            refusal(offered(&state, &ctx, &Fake::new(), "T-op", reference).unwrap_err());
        assert_eq!(code, "model_choice_not_offered");
        assert_eq!(status, 409);
        assert_eq!(body["reason"], reason);
    }
}

#[test]
fn a_choice_the_caller_may_not_execute_is_not_offered() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let ctx = HandlerContext::new_with_authority(
        operator_id(&state),
        vec![CAP.to_owned()],
        true,
        Some(AuthorizedKeyPrincipalClass::LocalClient),
        None,
    )
    .with_identity(Some(identity(&operator_id(&state))));
    let (code, _, body) = refusal(
        offered(
            &state,
            &ctx,
            &Fake::new(),
            "T-op",
            "directive:test/models/big",
        )
        .unwrap_err(),
    );
    assert_eq!(code, "model_choice_not_offered");
    assert_eq!(body["reason"], "not_executable_by_caller");
}

#[test]
fn a_runtime_signed_never_offers_no_model_choice() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let ctx = operator(&state);
    let fake = Fake {
        rule: RebindRule {
            rebind: ContinuationRebind::Never,
            carry_minimum: None,
        },
        untrusted: &[],
    };
    let (code, _, body) =
        refusal(offered(&state, &ctx, &fake, "T-op", "directive:test/models/big").unwrap_err());
    assert_eq!(code, "model_choice_not_offered");
    assert_eq!(body["reason"], "continuation_rebind_never");
}

#[test]
fn a_thread_with_no_sealed_launch_offers_no_model_choice() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let ctx = operator(&state);
    let (code, _, body) = refusal(
        offered(
            &state,
            &ctx,
            &Fake::new(),
            "T-bare",
            "directive:test/models/big",
        )
        .unwrap_err(),
    );
    assert_eq!(code, "model_choice_not_offered");
    assert_eq!(body["reason"], "not_listed");
}

#[test]
fn a_requested_rebind_is_judged_by_the_declared_value_of_each_name() {
    let declared: BTreeMap<String, ContinuationRebind> = BTreeMap::from([
        ("model".to_owned(), ContinuationRebind::Operator),
        ("sealed".to_owned(), ContinuationRebind::Never),
    ]);
    // `operator`: the operator passes, anyone else is refused as such.
    assert!(judge_requested_rebind(Some(&declared), ["model"], true).is_ok());
    let error = judge_requested_rebind(Some(&declared), ["model"], false).unwrap_err();
    assert_eq!(structured_code(error), "rebind_operator_only");
    // `never`, and a name the contract does not declare, are refused to
    // everyone, the operator included.
    for name in ["sealed", "undeclared"] {
        for operator in [true, false] {
            let error = judge_requested_rebind(Some(&declared), [name], operator).unwrap_err();
            assert_eq!(structured_code(error), "continuation_rebind_never");
        }
    }
    // A thread with no sealed managed runtime declares nothing.
    let error = judge_requested_rebind(None, ["model"], true).unwrap_err();
    assert_eq!(structured_code(error), "continuation_rebind_never");
    // One refused name refuses the whole request.
    let error = judge_requested_rebind(Some(&declared), ["model", "sealed"], true).unwrap_err();
    assert_eq!(structured_code(error), "continuation_rebind_never");
    // An empty request judges nothing.
    assert!(judge_requested_rebind(Some(&declared), std::iter::empty::<&str>(), false).is_ok());
}

#[test]
fn an_untrusted_binding_is_listed_disabled_and_a_rebind_to_it_is_refused() {
    let (_tmp, _owner, state) = test_state::build_test_state();
    let ctx = operator(&state);
    create_thread(&state, "T-op", &operator_id(&state));
    let fake = Fake {
        untrusted: &["directive:test/models/big"],
        ..Fake::new()
    };
    // The options read shows the binding, disabled, with its own reason.
    let read = ask(&state, &ctx, json!({"thread_id": "T-op"}), &fake).unwrap();
    // An untrusted binding resolves to nothing, so its row is found by its
    // opaque option id, not by a model name.
    let big_id = option_id("directive:test/models/big");
    let big = read["choices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["option_id"] == big_id)
        .unwrap_or_else(|| panic!("no untrusted choice: {read}"));
    assert_eq!(big["enabled"], false);
    assert_eq!(big["reason"], "binding_untrusted");
    // The binding's trust does not change another choice.
    assert_eq!(
        choice(&read, "model-small")["reason"],
        "context_window_below_carry_minimum"
    );
    // A rebind to it is refused before any successor, with that reason.
    let (code, status, body) =
        refusal(offered(&state, &ctx, &fake, "T-op", "directive:test/models/big").unwrap_err());
    assert_eq!(code, "model_choice_not_offered");
    assert_eq!(status, 409);
    assert_eq!(body["reason"], "binding_untrusted");
}
