use super::*;
use ryeos_api::surface_views::{EffectiveUiItemIdentity, EmbeddedViewIdentity};
use ryeos_engine::resolution::{EffectiveDefinitionDigest, TrustClass};
use serde_json::json;

fn identity(item_ref: &str, byte: char) -> EffectiveUiItemIdentity {
    EffectiveUiItemIdentity {
        chain: Vec::new(),
        canonical_ref: item_ref.to_string(),
        effective_definition_digest: EffectiveDefinitionDigest::parse(byte.to_string().repeat(64))
            .unwrap(),
        effective_trust_class: TrustClass::TrustedBundle,
    }
}

const ALL: [&str; 3] = [
    "ryeos.read.published.list",
    "ryeos.read.published.describe",
    "ryeos.read.published.blob",
];

fn caps(held: &[&str]) -> Vec<String> {
    held.iter().map(|name| (*name).to_owned()).collect()
}

fn compile(surface: &Value, held: &[&str]) -> Result<SessionCompiledUiBinding, KeylessRefusal> {
    let project = ryeos_engine::contracts::LogicalProject::Absent(
        ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
    );
    let held = caps(held);
    SessionCompiledUiBinding::compile_keyless(
        KeylessCompileContext {
            contract_revision: "test.v1",
            signer_project: &project,
            node_policy_generation_digest: "policy:test",
            no_key_capabilities: &held,
            identities: EmbeddedSurfaceIdentity {
                view_sets: Default::default(),
                request_engine_generation_identity: "engine:test".into(),
                surface: identity("surface:test/public", 'a'),
                views: BTreeMap::from([(
                    "view:test/listing".to_owned(),
                    EmbeddedViewIdentity::Resolved {
                        identity: identity("view:test/listing", 'b'),
                    },
                )]),
            },
        },
        surface,
    )
}

fn id() -> String {
    "1".repeat(32)
}

fn publication_surface() -> Value {
    json!({
        "sources": { "default": { "ref": "published:list" } },
        "views": {
            "view:test/listing": {
                "sources": {
                    "detail": { "ref": "published:describe", "params": { "id": id() } },
                    "file": {
                        "ref": "published:blob",
                        "params": { "id": id(), "hash": "a".repeat(64) }
                    }
                }
            }
        }
    })
}

fn refused(surface: &Value, held: &[&str]) -> KeylessRefusal {
    compile(surface, held).expect_err("the compile refuses")
}

#[test]
fn a_surface_of_publication_reads_the_role_holds_compiles_with_no_principal() {
    let compiled = compile(&publication_surface(), &ALL).expect("compiles");
    assert_eq!(compiled.binding.principal, Principal::Absent);
    assert!(compiled.binding.principal.named().is_err());
    assert!(compiled.binding.named_principal().is_err());
    assert!(compiled.binding.sources.is_empty());
    assert!(compiled.binding.affordances.is_empty());
    assert!(compiled.binding.attenuated.is_empty());
    let surface = &compiled.binding.published_sources["surface:test/public"];
    assert_eq!(surface["default"], PublishedRead::List {});
    let view = &compiled.binding.published_sources["view:test/listing"];
    assert_eq!(view["detail"], PublishedRead::Describe { id: id() });
    assert_eq!(
        view["file"],
        PublishedRead::Blob {
            id: id(),
            hash: "a".repeat(64)
        }
    );
}

#[test]
fn a_source_the_no_key_role_does_not_hold_the_capability_for_is_refused_not_dropped() {
    let refusal = refused(
        &publication_surface(),
        &["ryeos.read.published.list", "ryeos.read.published.blob"],
    );
    assert_eq!(refusal.code(), "keyless_capability_missing");
    assert_eq!(
        refusal,
        KeylessRefusal::CapabilityMissing {
            coordinate: "source:view:test/listing:detail".to_owned(),
            missing: vec!["ryeos.read.published.describe".to_owned()],
        }
    );
}

#[test]
fn a_narrowed_role_refuses_the_same_surface_the_next_compile() {
    assert!(compile(&publication_surface(), &ALL).is_ok());
    assert_eq!(
        refused(&publication_surface(), &[]).code(),
        "keyless_capability_missing"
    );
}

#[test]
fn an_affordance_a_route_a_stream_and_a_per_session_read_are_refused_each_with_its_code() {
    let cases = [
        (
            json!({ "affordances": [{ "id": "go", "invoke": { "plane": "local" } }] }),
            "keyless_affordance_refused",
        ),
        (
            json!({ "input": { "route": { "invoke": { "ref": "service:threads/input" } } } }),
            "keyless_affordance_refused",
        ),
        (
            json!({ "instruments": [{ "id": "tick" }] }),
            "keyless_stream_refused",
        ),
        (
            json!({ "sources": { "live": { "ref": "published:list", "refresh": { "every_secs": 5 } } } }),
            "keyless_stream_refused",
        ),
        (
            json!({ "sources": { "mine": { "ref": "service:threads/list" } } }),
            "keyless_source_not_publication",
        ),
        (
            json!({ "sources": { "mine": { "ref": "service:session/state" } } }),
            "keyless_source_not_publication",
        ),
    ];
    for (surface, code) in cases {
        assert_eq!(refused(&surface, &ALL).code(), code, "{surface}");
    }
}

#[test]
fn an_unknown_form_in_the_publication_namespace_is_refused_at_compile() {
    for form in ["published:index", "published:node", "published:"] {
        let surface = json!({ "sources": { "x": { "ref": form } } });
        assert_eq!(
            refused(&surface, &ALL),
            KeylessRefusal::UnknownSourceForm {
                coordinate: "source:surface:test/public:x".to_owned(),
                form: form.to_owned()
            },
            "{form}"
        );
    }
}

#[test]
fn a_publication_source_takes_exactly_its_own_parameters() {
    for surface in [
        json!({ "sources": { "x": { "ref": "published:list", "params": { "id": "x" } } } }),
        json!({ "sources": { "x": { "ref": "published:describe" } } }),
        json!({ "sources": { "x": { "ref": "published:blob", "params": { "id": id() } } } }),
        json!({ "sources": { "x": { "ref": "published:list", "dynamic_parameters": ["id"] } } }),
        json!({ "sources": { "x": { "ref": "published:list", "requires_project": true } } }),
    ] {
        assert_eq!(
            refused(&surface, &ALL).code(),
            "keyless_params_invalid",
            "{surface}"
        );
    }
}

#[test]
fn a_keyless_binding_never_serializes_as_a_named_one() {
    let compiled = compile(&publication_surface(), &ALL).unwrap();
    let text = serde_json::to_value(&compiled.binding).unwrap();
    assert_eq!(text["principal"], json!({ "kind": "absent" }));
    // An old stored binding that names its principal under the retired field
    // is refused at load.
    let mut old = text.clone();
    old.as_object_mut().unwrap().remove("principal");
    old["principal_id"] = json!("fp:old");
    assert!(serde_json::from_value::<CompiledUiBinding>(old).is_err());
}
