//! The planted node both authority tables run against: a test state with
//! every service bundle installed under the standard profile's compiled
//! policy, and one signing key per grant shape. These are the tables'
//! fixtures, not policy.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lillux::crypto::Ed25519SigningKey;
use ryeos_app::state::AppState;
use ryeos_node_runtime::identity::{
    AuthorizedBy, AuthorizedKeySubject, GrantExpiry, GrantTerms, WildcardPolicy,
};

pub const ORIGIN_SITE: &str = "site:answer-table-origin";
/// Seed of shape g02's key, whose grant a row's `params` may name.
pub const EXACT_SEED: u8 = 0xa2;

/// The ten planted grant shapes, by cell key, with what each is. They are
/// this test's fixtures, not policy.
pub const SHAPES: [(&str, &str); 10] = [
    (
        "g01_full",
        "the bootstrap full grant: scopes [\"*\"], local client, the node's operator key",
    ),
    (
        "g02_exact",
        "a local-client grant whose only scopes are the capabilities the service requires",
    ),
    ("g03_none", "a local-client grant with no scopes"),
    (
        "g04_other",
        "a second identity's local-client grant of shape g02",
    ),
    (
        "g05_second_key",
        "a second key of the operator's owner (added to its principal record), shape g02",
    ),
    (
        "g06_remote_principal",
        "a remote-principal grant with a configured origin site, shape g02, forwarded: its request carries the source-node proof of a remote node of that site holding the forwarded-operator attestation scope",
    ),
    (
        "g07_remote_node",
        "a remote-node grant with a configured origin site, shape g02",
    ),
    (
        "g08_class",
        "a grant admitted by token holding every capability under test but the launch ones, what a retired membership class gave, shape g02",
    ),
    (
        "g09_lapsed",
        "a local-client grant of shape g02 whose expiry has passed",
    ),
    ("g10_no_key", "an unsigned request"),
];

pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

pub fn key(seed: u8) -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[seed; 32])
}

pub fn fingerprint(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

pub fn public_b64(key: &Ed25519SigningKey) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
}

pub fn terms(expires_at: GrantExpiry) -> GrantTerms {
    GrantTerms {
        expires_at,
        authorized_by: AuthorizedBy::principal_request(&"9".repeat(64), None),
        issued: ryeos_node_runtime::identity::Issuance::admission(
            ryeos_node_runtime::grant_body::test_identity(),
            "test-fixture",
        ),
    }
}

/// The keys of the planted shapes. The operator key is the node's own
/// fixture operator.
pub struct Keys {
    pub operator: Ed25519SigningKey,
    pub exact: Ed25519SigningKey,
    pub none: Ed25519SigningKey,
    pub other: Ed25519SigningKey,
    pub second: Ed25519SigningKey,
    pub remote_principal: Ed25519SigningKey,
    pub remote_node: Ed25519SigningKey,
    pub class: Ed25519SigningKey,
    pub lapsed: Ed25519SigningKey,
    /// A remote node of the origin site that forwards g06's requests.
    pub forwarder: Ed25519SigningKey,
}

pub fn remove_grant(state: &AppState, key: &Ed25519SigningKey) {
    let path = state
        .config
        .authorized_keys_dir
        .join(format!("{}.toml", fingerprint(key)));
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("remove {}: {error}", path.display()),
    }
}

pub fn local_grant(
    state: &AppState,
    key: &Ed25519SigningKey,
    scopes: &[String],
    expiry: GrantExpiry,
) {
    let content = ryeos_node_runtime::identity::GrantContent::for_tests("answer-table", scopes);
    write_grant(state, key, &content, expiry);
}

/// The operator's full grant, held by the identity that owns the operator
/// key, so what the operator passes on is judged against it.
pub fn operator_grant(state: &AppState, key: &Ed25519SigningKey) {
    let identity = state
        .engine
        .trust_store
        .owner_for(&fingerprint(key))
        .expect("the operator's identity")
        .principal;
    let content = ryeos_node_runtime::identity::GrantContent::direct_any(
        identity,
        "answer-table",
        &["*".to_owned()],
    );
    write_grant(state, key, &content, GrantExpiry::None);
}

/// A grant held by the identity `key` acts for, giving each of `caps`
/// directly at `scope`, so what the gate judges by owner is judged against
/// that identity.
pub fn scoped_grant(
    state: &AppState,
    key: &Ed25519SigningKey,
    caps: &[String],
    scope: ryeos_node_runtime::identity::GrantScope,
) {
    scoped_grant_until(state, key, caps, scope, GrantExpiry::None);
}

/// [`scoped_grant`] with an end: a lane that honours a grant without one
/// only for the operator reads this one.
pub fn scoped_grant_until(
    state: &AppState,
    key: &Ed25519SigningKey,
    caps: &[String],
    scope: ryeos_node_runtime::identity::GrantScope,
    expiry: GrantExpiry,
) {
    let identity = state
        .engine
        .trust_store
        .owner_for(&fingerprint(key))
        .expect("the key's identity")
        .principal;
    let content = ryeos_node_runtime::identity::GrantContent {
        identity,
        label: "family-test".to_owned(),
        roles: Vec::new(),
        capabilities: caps
            .iter()
            .map(|name| ryeos_node_runtime::identity::GrantCapability {
                name: name.clone(),
                scope: scope.clone(),
                resources: None,
                pass_on: false,
                conditions: Vec::new(),
            })
            .collect(),
        conditions: Vec::new(),
    };
    write_grant(state, key, &content, expiry);
}

/// Write `content` as a local-client grant of `key`, signed by the node.
pub fn write_grant(
    state: &AppState,
    key: &Ed25519SigningKey,
    content: &ryeos_node_runtime::identity::GrantContent,
    expiry: GrantExpiry,
) {
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fingerprint(key),
        &public_b64(key),
        content,
        "2026-01-01T00:00:00Z",
        &terms(expiry),
        state.identity.signing_key(),
        WildcardPolicy::AllowBootstrap,
    )
    .expect("write a local-client grant");
}

pub fn remote_grant(
    state: &AppState,
    key: &Ed25519SigningKey,
    scopes: &[String],
    subject: AuthorizedKeySubject<'_>,
) {
    remove_grant(state, key);
    ryeos_node_runtime::identity::create_authorized_key_toml_for_subject(
        &state.config.authorized_keys_dir,
        &fingerprint(key),
        &public_b64(key),
        &ryeos_node_runtime::identity::GrantContent::for_tests("answer-table", scopes),
        "2026-01-01T00:00:00Z",
        &terms(GrantExpiry::At(4_102_444_800)),
        state.identity.signing_key(),
        subject,
    )
    .expect("write a remote grant");
}

/// The scope a shape holds a service's capabilities at: any where the
/// service item declares no owner, own of the shape's identity where it
/// declares one.
pub fn shape_scope(owned: bool) -> ryeos_node_runtime::identity::GrantScope {
    if owned {
        ryeos_node_runtime::identity::GrantScope::Own
    } else {
        ryeos_node_runtime::identity::GrantScope::Any
    }
}

/// A grant held by the identity `key` acts for, giving each of `caps`
/// directly at `scope`, passable on as a bootstrap grant's are.
fn shape_content(
    state: &AppState,
    key: &Ed25519SigningKey,
    caps: &[String],
    scope: &ryeos_node_runtime::identity::GrantScope,
) -> ryeos_node_runtime::identity::GrantContent {
    let identity = state
        .engine
        .trust_store
        .owner_for(&fingerprint(key))
        .expect("the shape key's identity")
        .principal;
    ryeos_node_runtime::identity::GrantContent {
        identity,
        label: "answer-table".to_owned(),
        roles: Vec::new(),
        capabilities: caps
            .iter()
            .map(|name| ryeos_node_runtime::identity::GrantCapability {
                name: name.clone(),
                scope: scope.clone(),
                resources: None,
                pass_on: true,
                conditions: Vec::new(),
            })
            .collect(),
        conditions: Vec::new(),
    }
}

fn shape_grant(
    state: &AppState,
    key: &Ed25519SigningKey,
    caps: &[String],
    scope: &ryeos_node_runtime::identity::GrantScope,
    expiry: GrantExpiry,
) {
    write_grant(state, key, &shape_content(state, key, caps, scope), expiry);
}

fn remote_shape_grant(
    state: &AppState,
    key: &Ed25519SigningKey,
    caps: &[String],
    scope: &ryeos_node_runtime::identity::GrantScope,
    subject: AuthorizedKeySubject<'_>,
) {
    remove_grant(state, key);
    ryeos_node_runtime::identity::create_authorized_key_toml_for_subject(
        &state.config.authorized_keys_dir,
        &fingerprint(key),
        &public_b64(key),
        &shape_content(state, key, caps, scope),
        "2026-01-01T00:00:00Z",
        &terms(GrantExpiry::At(4_102_444_800)),
        state.identity.signing_key(),
        subject,
    )
    .expect("write a remote grant");
}

/// Write every planted grant for one service's capabilities, each held at
/// [`shape_scope`] of whether the service declares an owner.
pub fn plant_grants(state: &AppState, keys: &Keys, caps: &[String], owned: bool) {
    let far = || GrantExpiry::At(4_102_444_800);
    let scope = shape_scope(owned);
    operator_grant(state, &keys.operator);
    shape_grant(state, &keys.exact, caps, &scope, far());
    local_grant(state, &keys.none, &[], far());
    shape_grant(state, &keys.other, caps, &scope, far());
    shape_grant(state, &keys.second, caps, &scope, far());
    remote_shape_grant(
        state,
        &keys.remote_principal,
        caps,
        &scope,
        AuthorizedKeySubject::RemotePrincipal {
            origin_site_id: ORIGIN_SITE,
        },
    );
    remote_shape_grant(
        state,
        &keys.remote_node,
        caps,
        &scope,
        AuthorizedKeySubject::RemoteNode {
            origin_site_id: ORIGIN_SITE,
        },
    );
    remove_grant(state, &keys.class);
    let class_caps: Vec<String> = caps
        .iter()
        .filter(|cap| {
            !ryeos_node_runtime::node_policy::sections::self_enrolment::names_launch_capability(cap)
        })
        .cloned()
        .collect();
    admitted_grant(state, &keys.class, &class_caps, &scope);
    shape_grant(
        state,
        &keys.lapsed,
        caps,
        &scope,
        GrantExpiry::At(1_000_000_000),
    );
}

/// g08's grant: admitted by a claimed token, as a retired membership class
/// was, holding `caps` at `scope`.
fn admitted_grant(
    state: &AppState,
    key: &Ed25519SigningKey,
    caps: &[String],
    scope: &ryeos_node_runtime::identity::GrantScope,
) {
    let fp = fingerprint(key);
    let hash = lillux::cas::sha256_hex(format!("test-admission-{fp}").as_bytes());
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &state.config.authorized_keys_dir,
        &fp,
        &public_b64(key),
        &shape_content(state, key, caps, scope),
        "2026-01-01T00:00:00Z",
        &GrantTerms {
            issued: ryeos_node_runtime::identity::Issuance::for_tests(&format!(
                "admission:{}",
                &hash[..12]
            )),
            ..GrantTerms::for_tests()
        },
        state.identity.signing_key(),
        WildcardPolicy::AllowBootstrap,
    )
    .expect("an admitted grant");
}

/// Add to the engine every bundle under `bundles/` that ships a service item
/// and is not already one of its roots, so every service resolves as it does
/// on a node with all its bundles installed.
pub fn install_every_service_bundle(engine: &mut ryeos_engine::engine::Engine) {
    let known: BTreeSet<PathBuf> = engine
        .bundle_roots
        .iter()
        .filter_map(|root| root.canonicalize().ok())
        .collect();
    let mut bundles: Vec<PathBuf> = std::fs::read_dir(repo().join("bundles"))
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|bundle| bundle.join(".ryeos/services").is_dir())
        .collect();
    bundles.sort();
    for bundle in bundles {
        let canonical = bundle.canonicalize().unwrap();
        if !known.contains(&canonical) {
            engine.bundle_roots.push(canonical);
        }
    }
}

/// The standard profile's node policy for a local host, compiled as a node
/// compiles its generation, so every service meets the sections a fresh
/// standard node has rather than the test state's partial set.
pub fn standard_profile_policy(
    state: &AppState,
) -> ryeos_node_runtime::node_policy::NodePolicySnapshot {
    use ryeos_node_runtime::node_policy::generation::NodeInitProfile;
    use ryeos_node_runtime::node_policy::{NodePolicyTable, compile_generation};
    let path = repo().join("bundles/.ryeos/node/init/profiles/standard.yaml");
    let raw = std::fs::read_to_string(&path).unwrap();
    let profile: NodeInitProfile =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw)).unwrap();
    let profile = profile.for_host_class("local").unwrap();
    let table = NodePolicyTable::new();
    let generation = profile.validated_generation(&table, &path).unwrap();
    compile_generation(
        &state.config.app_root,
        &table,
        &generation,
        state.identity.fingerprint(),
    )
    .unwrap()
    .with_authorized_keys_dir(state.config.authorized_keys_dir.clone())
}

/// A planted node: its state, the shapes' keys and the operator's principal.
/// The first two fields own the state's folder and store.
pub struct Planted {
    pub _tmp: tempfile::TempDir,
    pub _owner: ryeos_app::test_support::TestStateStore,
    pub state: AppState,
    pub keys: Keys,
    pub operator_id: String,
}

/// Build the planted node.
pub fn planted_node() -> Planted {
    let (_tmp, _owner, mut state) = ryeos_ui::test_support::build_test_state_with_live_bundles_and(
        install_every_service_bundle,
    );
    state.node_policy = Arc::new(standard_profile_policy(&state));
    let operator =
        ryeos_node_runtime::operator_identity::test_support::load_operator(&state.config.app_root)
            .expect("the fixture operator");
    let keys = Keys {
        operator: operator.signing_key().clone(),
        exact: key(EXACT_SEED),
        none: key(0xa3),
        other: key(0xa4),
        second: key(0xa5),
        remote_principal: key(0xa6),
        remote_node: key(0xa7),
        class: key(0xa8),
        lapsed: key(0xa9),
        forwarder: key(0xaa),
    };
    // g02, g05, g06 and g08 act for the operator's identity: their keys are
    // added to its principal record, as a node joins a key to its owner.
    let engine = Arc::make_mut(&mut state.engine);
    if engine.trust_store.succession().is_none() {
        engine.trust_store = engine.trust_store.clone().with_succession_chain(&[]);
    }
    engine.trust_store = engine.trust_store.clone().with_pinned_record_for_tests(
        ryeos_engine::trust::principal_pin_for_tests(
            operator.signing_key(),
            &[
                &keys.second,
                &keys.exact,
                &keys.remote_principal,
                &keys.class,
            ],
        ),
    );
    let operator_id = operator.principal_id();
    remote_grant(
        &state,
        &keys.forwarder,
        &[ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE.to_owned()],
        AuthorizedKeySubject::RemoteNode {
            origin_site_id: ORIGIN_SITE,
        },
    );
    Planted {
        _tmp,
        _owner,
        state,
        keys,
        operator_id,
    }
}

/// The shapes' signers in [`SHAPES`] order; g10 signs nothing.
pub fn signers(keys: &Keys) -> [Option<&Ed25519SigningKey>; 10] {
    [
        Some(&keys.operator),
        Some(&keys.exact),
        Some(&keys.none),
        Some(&keys.other),
        Some(&keys.second),
        Some(&keys.remote_principal),
        Some(&keys.remote_node),
        Some(&keys.class),
        Some(&keys.lapsed),
        None,
    ]
}

/// A checkout registered on the node for the identity `key` acts for, as
/// `node.project.register` registers one, with its canonical path.
pub fn register_project(
    state: &AppState,
    key: &Ed25519SigningKey,
    name: &str,
) -> (tempfile::TempDir, String) {
    let checkout = tempfile::tempdir().expect("a checkout");
    let canonical = checkout.path().canonicalize().expect("canonical checkout");
    std::fs::create_dir_all(canonical.join(".ryeos")).expect("the checkout's .ryeos");
    std::fs::write(
        canonical.join(ryeos_state::project_identity::PROJECT_DECLARATION_PATH),
        format!("name: {name}\n"),
    )
    .expect("declare the project name");
    let owner = state
        .engine
        .trust_store
        .owner_for(&fingerprint(key))
        .expect("the key's identity")
        .principal;
    let identity =
        ryeos_state::project_identity::ProjectIdentity::new(owner, name.parse().expect("a name"));
    ryeos_node::project_registry::register(&ryeos_node::project_registry::RegistrationChange {
        app_root: &state.config.app_root,
        node: &state.identity,
        request_digest: &"0".repeat(64),
        path: &canonical,
        identity: &identity,
    })
    .expect("register the checkout");
    let path = canonical.to_str().expect("a UTF-8 path").to_owned();
    (checkout, path)
}
