//! Two daemons, an ORIGIN and a HOSTED node, wired as a remote pair.
//!
//! ORIGIN holds a remote named `hosted` pinned to the other daemon, and HOSTED
//! admits ORIGIN's node key and the principals the caller names. Shared by the
//! test binaries that need a real receiver.

use ryeosd::test_support as common;

use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;
use ryeos_node_runtime::remote_delegation::{DelegationBody, DelegationParties, SignedDelegation};
use serde_json::{Value, json};

use common::DaemonHarness;
use common::fast_fixture::FastFixture;

pub const HOSTED_REMOTE: &str = "hosted";

pub const THREADS_CAP: &str = "ryeos.execute.service.remote/admin";
/// The hosted node's thread listing, which a delegated threads call reaches.
pub const THREADS_LIST: &str = "ryeos.execute.service.threads/list";
pub const VAULT_LIST: &str = "ryeos.execute.service.vault/list";
pub const VAULT_SET: &str = "ryeos.execute.service.vault/set";
pub const VAULT_DELETE: &str = "ryeos.execute.service.vault/delete";
pub const REVOKE_CAP: &str = "ryeos.execute.service.identity/revoke-delegation";
pub const BUNDLE_EXPORT: &str = "ryeos.execute.service.bundle/export";
pub const OBJECTS_GET: &str = "ryeos.execute.service.objects/get";
/// A bundle HOSTED holds and ORIGIN does not, for the staging scenario.
pub const STAGED_BUNDLE: &str = "staged-demo";

pub fn hosted_node_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[171_u8; 32])
}

pub fn hosted_operator_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[172_u8; 32])
}

pub fn u2_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[173_u8; 32])
}

/// A key the origin operator's principal record adds, holding no signer entry.
pub fn added_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[174_u8; 32])
}

pub fn fingerprint(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

pub fn authorized_keys_dir(state_path: &Path) -> std::path::PathBuf {
    state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/auth/authorized_keys")
}

pub fn public_b64(key: &Ed25519SigningKey) -> String {
    base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
}

pub const DELEGATE_ONLY_ROLE: &str = "delegate-only";

/// Register a synthetic bundle holding [`DELEGATE_ONLY_ROLE`]: the delegate
/// capability at scope any and the delegation limit, nothing else.
pub fn plant_delegate_only_role(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    let body = format!(
        "capabilities:\n  - name: {}\n    scope: any\nlimits:\n  delegation_lifetime_secs: 2592000\nexpiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n",
        ryeos_node_runtime::remote_delegation::DELEGATE_CAP
    );
    let bundle_root = state_path.join(".ryeos/bundles").join(DELEGATE_ONLY_ROLE);
    let path = bundle_root.join(format!(".ryeos/node/roles/{DELEGATE_ONLY_ROLE}.yaml"));
    std::fs::create_dir_all(path.parent().context("role path has no parent")?)?;
    std::fs::write(
        &path,
        lillux::signature::sign_content_at(
            &body,
            &fixture.publisher,
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )?;
    common::fast_fixture::register_fixture_bundle(
        state_path,
        DELEGATE_ONLY_ROLE,
        &bundle_root,
        fixture,
    )
}

/// Grant `key` a `local_client` grant on the daemon at `state_path`.
pub fn authorize_local_client(
    state_path: &Path,
    fixture: &FastFixture,
    key: &Ed25519SigningKey,
    scopes: &[&str],
) -> Result<()> {
    let mut content = ryeos_node_runtime::identity::GrantContent::for_tests(
        "delegation-e2e-local",
        &strings(scopes),
    );
    // A key that signs a delegation holds the capability through a role that
    // gives exactly it and the delegation limit, so the scopes it names stay
    // the only thing it holds.
    if scopes.contains(&ryeos_node_runtime::remote_delegation::DELEGATE_CAP) {
        content.roles = vec![DELEGATE_ONLY_ROLE.to_owned()];
    }
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &authorized_keys_dir(state_path),
        &fingerprint(key),
        &public_b64(key),
        &content,
        &lillux::time::iso8601_now(),
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        &fixture.node,
        ryeos_node_runtime::identity::WildcardPolicy::Reject,
    )?;
    Ok(())
}

pub fn authorize_remote_node(
    state_path: &Path,
    fixture: &FastFixture,
    node: &Ed25519SigningKey,
    site_id: &str,
) -> Result<()> {
    ryeos_node_runtime::identity::write_authorized_remote_node_key_toml(
        &authorized_keys_dir(state_path),
        &fingerprint(node),
        &public_b64(node),
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "delegation-e2e-origin-node",
            &[ryeos_node_runtime::identity::FORWARDED_OPERATOR_ATTESTATION_SCOPE.to_owned()],
        ),
        &lillux::time::iso8601_now(),
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        site_id,
        &fixture.node,
    )?;
    Ok(())
}

pub fn authorize_remote_principal(
    state_path: &Path,
    principal: &Ed25519SigningKey,
    site_id: &str,
    scopes: &[&str],
) -> Result<()> {
    let identity_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/identity/private_key.pem");
    let identity = ryeos_node_runtime::identity::NodeIdentity::load(&identity_path)?;
    ryeos_node_runtime::identity::reconcile_authorized_key_toml_scopes(
        &authorized_keys_dir(state_path),
        &fingerprint(principal),
        &public_b64(principal),
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "delegation-e2e-principal",
            &strings(scopes),
        ),
        &lillux::time::iso8601_now(),
        &ryeos_node_runtime::identity::GrantTerms {
            issued: ryeos_node_runtime::identity::Issuance::admission(
                ryeos_node_runtime::grant_body::test_identity(),
                "test-fixture",
            ),
            ..ryeos_node_runtime::identity::GrantTerms::for_tests()
        },
        &identity,
        ryeos_node_runtime::identity::WildcardPolicy::Reject,
        false,
        Some(site_id),
        false,
    )?;
    Ok(())
}

pub struct Pair {
    pub origin: DaemonHarness,
    pub origin_fixture: FastFixture,
    pub hosted: DaemonHarness,
    pub hosted_fixture: FastFixture,
    pub http: reqwest::Client,
}

/// The grants U1 holds on HOSTED in the ordinary pair.
pub const DEFAULT_U1_HOSTED_SCOPES: &[&str] = &[
    THREADS_LIST,
    VAULT_LIST,
    VAULT_SET,
    REVOKE_CAP,
    BUNDLE_EXPORT,
    OBJECTS_GET,
];

pub async fn start_pair() -> Result<Pair> {
    start_pair_with(None, DEFAULT_U1_HOSTED_SCOPES).await
}

/// The ordinary pair, with ORIGIN's remote optionally bound to a local
/// project (a `full_project` binding naming the project the checkout
/// declares) and U1's grant on HOSTED set to `u1_hosted_scopes`; an empty
/// list writes no grant for U1 at all.
pub async fn start_pair_with(
    bound_project: Option<&Path>,
    u1_hosted_scopes: &[&str],
) -> Result<Pair> {
    start_pair_admitting(bound_project, u1_hosted_scopes, true).await
}

/// The pair, with HOSTED admitting ORIGIN's node key only when `admit_origin`
/// is set: without it HOSTED has never heard of ORIGIN.
pub async fn start_pair_admitting(
    bound_project: Option<&Path>,
    u1_hosted_scopes: &[&str],
    admit_origin: bool,
) -> Result<Pair> {
    start_pair_configured(
        bound_project,
        u1_hosted_scopes,
        admit_origin,
        &[],
        false,
        true,
    )
    .await
}

/// The ordinary pair for a push from ORIGIN: ORIGIN's installed bundles also
/// declare `origin_sync_roots` in their sync table (HOSTED has none of them),
/// ORIGIN's remote carries the receiver's ingest rules so a push is allowed,
/// and U1 holds the push grants on HOSTED.
pub async fn start_pair_for_push(origin_sync_roots: &[&str]) -> Result<Pair> {
    start_pair_configured(
        None,
        &[
            "ryeos.execute.service.objects/has",
            "ryeos.execute.service.objects/put",
            "ryeos.execute.service.system/push-head",
            "ryeos.execute.service.system/sync-table",
        ],
        true,
        origin_sync_roots,
        true,
        true,
    )
    .await
}

/// A push pair whose receiver has the ryeos UI bundle (the standard profile
/// does) or, with `hosted_has_ui` false, only the core and knowledge bundles.
pub async fn start_pair_for_push_with_receiver_ui(hosted_has_ui: bool) -> Result<Pair> {
    start_pair_configured(
        None,
        &[
            "ryeos.execute.service.objects/has",
            "ryeos.execute.service.objects/put",
            "ryeos.execute.service.system/push-head",
            "ryeos.execute.service.system/sync-table",
        ],
        true,
        &[],
        true,
        hosted_has_ui,
    )
    .await
}

async fn start_pair_configured(
    bound_project: Option<&Path>,
    u1_hosted_scopes: &[&str],
    admit_origin: bool,
    origin_sync_roots: &[&str],
    push_ready: bool,
    hosted_has_ui: bool,
) -> Result<Pair> {
    start_pair_configured_at(
        bound_project,
        u1_hosted_scopes,
        admit_origin,
        origin_sync_roots,
        push_ready,
        hosted_has_ui,
        None,
    )
    .await
}

/// The ordinary pair with ORIGIN's remote bound to `bound_project`, whose
/// project on HOSTED is the directory `remote_project_path` names: the push
/// and the launch read it there. It must be a directory the test made.
pub async fn start_pair_with_remote_project(
    bound_project: &Path,
    u1_hosted_scopes: &[&str],
    remote_project_path: &Path,
) -> Result<Pair> {
    start_pair_configured_at(
        Some(bound_project),
        u1_hosted_scopes,
        true,
        &[],
        true,
        true,
        Some(remote_project_path),
    )
    .await
}

/// What a test adds to HOSTED beyond the ordinary pair: it then starts under
/// the Development profile's `hosted` host class, with the development
/// bundles installed, and `plant` runs on its state before it starts.
pub struct HostedExtra<'a> {
    pub plant: &'a dyn Fn(&Path, &FastFixture) -> Result<()>,
}

/// [`start_pair_with_remote_project`] with `extra` planted on HOSTED.
pub async fn start_pair_with_hosted_extra(
    bound_project: &Path,
    u1_hosted_scopes: &[&str],
    remote_project_path: &Path,
    extra: &HostedExtra<'_>,
) -> Result<Pair> {
    start_pair_configured_extra(
        Some(bound_project),
        u1_hosted_scopes,
        true,
        &[],
        true,
        true,
        Some(remote_project_path),
        Some(extra),
    )
    .await
}

async fn start_pair_configured_at(
    bound_project: Option<&Path>,
    u1_hosted_scopes: &[&str],
    admit_origin: bool,
    origin_sync_roots: &[&str],
    push_ready: bool,
    hosted_has_ui: bool,
    remote_project_path: Option<&Path>,
) -> Result<Pair> {
    start_pair_configured_extra(
        bound_project,
        u1_hosted_scopes,
        admit_origin,
        origin_sync_roots,
        push_ready,
        hosted_has_ui,
        remote_project_path,
        None,
    )
    .await
}

async fn start_pair_configured_extra(
    bound_project: Option<&Path>,
    u1_hosted_scopes: &[&str],
    admit_origin: bool,
    origin_sync_roots: &[&str],
    push_ready: bool,
    hosted_has_ui: bool,
    remote_project_path: Option<&Path>,
    hosted_extra: Option<&HostedExtra<'_>>,
) -> Result<Pair> {
    let origin_node = common::fast_fixture::node_signing_key();
    let u1 = common::fast_fixture::user_signing_key();
    let u2 = u2_key();
    let origin_site = format!("site:{}", fingerprint(&origin_node));
    let (origin, origin_fixture) = DaemonHarness::start_fast_with(
        |state_path, _, fixture| {
            plant_delegate_only_role(state_path, fixture)?;
            authorize_local_client(
                state_path,
                fixture,
                &u2,
                &[
                    "ryeos.execute.service.remote/delegate",
                    "ryeos.execute.service.remote/threads",
                    "ryeos.execute.service.remote/vault-set",
                    "ryeos.execute.service.remote/authorize",
                    "ryeos.execute.service.remote/pull",
                    "ryeos.execute.service.remote/bundle-install",
                    // The remote bundle-install service also requires the
                    // local bundle-install capability before it goes out.
                    "ryeos.execute.service.bundle/install",
                    // Reading the staged list is a plain principal's view.
                    "ryeos.execute.service.bundle/list",
                    THREADS_CAP,
                    THREADS_LIST,
                    "ryeos.execute.service.remote/delegation-revoke",
                ],
            )?;
            // A key the operator's principal record adds; it is not a signer,
            // so it is not the operator.
            authorize_local_client(
                state_path,
                fixture,
                &added_key(),
                &["ryeos.execute.service.remote/pull"],
            )?;
            ryeos_engine::trust::pin_principal_record_for_tests(
                state_path,
                &fixture.node,
                &fixture.user,
                &[&added_key()],
            )
            .map_err(|error| anyhow::anyhow!("pin the record that adds the key: {error}"))?;
            if !origin_sync_roots.is_empty() {
                common::fast_fixture::register_fixture_bundle_with_sync_roots(
                    state_path,
                    "origin-sync-demo",
                    fixture,
                    origin_sync_roots,
                    |_| Ok(()),
                )?;
            }
            Ok(())
        },
        |_| {},
    )
    .await?;
    let plant_hosted = |state_path: &Path, _: &Path, fixture: &FastFixture| -> Result<()> {
        if admit_origin {
            authorize_remote_node(state_path, fixture, &origin_node, &origin_site)?;
        }
        if !u1_hosted_scopes.is_empty() {
            authorize_remote_principal(state_path, &u1, &origin_site, u1_hosted_scopes)?;
        }
        if remote_project_path.is_some() {
            // U1 owns what it pushes: HOSTED pins a principal record rooted
            // at U1, so the owner HOSTED resolves for U1 is the record's
            // principal, which the binding below records.
            ryeos_engine::trust::pin_principal_record_for_tests(
                state_path,
                &fixture.node,
                &u1,
                &[],
            )
            .map_err(|error| anyhow::anyhow!("pin U1's principal record on HOSTED: {error}"))?;
        }
        common::fast_fixture::register_config_fixture_bundle(
            state_path,
            STAGED_BUNDLE,
            fixture,
            |_| Ok(()),
        )?;
        authorize_remote_principal(state_path, &u2, &origin_site, &[THREADS_LIST, VAULT_LIST])?;
        Ok(())
    };
    let (hosted, hosted_fixture) = if let Some(extra) = hosted_extra {
        DaemonHarness::start_fast_development_hosted_with_node_and_user_keys(
            hosted_node_key(),
            hosted_operator_key(),
            |state_path, user, fixture| {
                (extra.plant)(state_path, fixture)?;
                plant_hosted(state_path, user, fixture)
            },
            |_| {},
        )
        .await?
    } else if hosted_has_ui {
        DaemonHarness::start_fast_with_node_and_user_keys(
            hosted_node_key(),
            hosted_operator_key(),
            plant_hosted,
            |_| {},
        )
        .await?
    } else {
        DaemonHarness::start_fast_core_knowledge_with_node_and_user_keys_and_plant(
            hosted_node_key(),
            hosted_operator_key(),
            plant_hosted,
        )
        .await?
    };
    let project_bindings = match bound_project {
        Some(local) => {
            let canonical = ryeos_api::remote::config::canonical_local_project_path(local)?;
            HashMap::from([(
                ryeos_api::remote::config::local_project_identity(&canonical)?.to_owned(),
                ryeos_api::remote::config::RemoteProjectBinding {
                    project_name: ryeos_state::project_identity::ProjectDeclaration::declared_name(
                        local,
                    )?
                    .context("the bound local checkout declares a project name")?,
                    remote_owner: if remote_project_path.is_some() {
                        ryeos_engine::trust::principal_pin_for_tests(&u1, &[]).principal
                    } else {
                        format!("pid:v1:{}", "a".repeat(64))
                            .parse()
                            .expect("fixture project owner principal")
                    },
                    remote_project_path: remote_project_path
                        .map(|path| path.display().to_string())
                        .unwrap_or_else(|| "/srv/remote-worker-refusals/project".to_owned()),
                    sync_scope: ryeos_api::remote::config::ProjectSyncScope::FullProject,
                },
            )])
        }
        None => HashMap::new(),
    };
    let hosted_node = hosted_node_key();
    let public =
        base64::engine::general_purpose::STANDARD.encode(hosted_node.public_key().raw_bytes());
    ryeos_api::remote::config::write_remote_pin(
        &origin.state_path,
        &origin_fixture.node,
        &ryeos_api::remote::config::RemoteConfig {
            name: HOSTED_REMOTE.to_owned(),
            url: Some(format!("http://{}", hosted.bind)),
            reachability: ryeos_api::remote::config::Reachability::Outbound,
            principal_id: format!("fp:{}", fingerprint(&hosted_node)),
            signing_key: format!("ed25519:{public}"),
            site_id: hosted_fixture.site_id(),
            vault_fingerprint: "sha256:delegation-e2e-vault".to_owned(),
            ingest_ignore: push_ready.then(|| ryeos_app::ignore::IgnoreConfig { patterns: vec![] }),
            project_bindings,
        },
        ryeos_api::remote::config::PinSource::DescriptorWithoutContact,
        None,
    )?;
    Ok(Pair {
        origin,
        origin_fixture,
        hosted,
        hosted_fixture,
        http: reqwest::Client::new(),
    })
}

impl Pair {
    /// Call an ORIGIN service as `key`.
    pub(super) async fn origin_service(
        &self,
        key: &Ed25519SigningKey,
        service: &str,
        parameters: Value,
    ) -> Result<(reqwest::StatusCode, Value)> {
        let body = json!({
            "item_ref": service,
            "ref_bindings": {},
            "parameters": parameters,
            "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::projectless(
                ryeos_app::execution_policy::ExecutionResponse::Wait,
            ),
        });
        let bytes = serde_json::to_vec(&body)?;
        let mut request = self
            .http
            .post(format!("http://{}/execute", self.origin.bind))
            .header("content-type", "application/json")
            .body(bytes.clone());
        for (name, value) in common::build_signed_headers_for_bytes(
            key,
            &self.origin_fixture.node,
            "POST",
            "/execute",
            &bytes,
        ) {
            request = request.header(name, value);
        }
        let response = request.send().await?;
        let status = response.status();
        let value = response.json().await.unwrap_or(json!({}));
        Ok((status, value))
    }

    /// Sign a delegation with `key` for `hosted`, the way `ryeos remote
    /// delegate` does, and store it on ORIGIN.
    pub async fn delegate(
        &self,
        key: &Ed25519SigningKey,
        scopes: &[&str],
    ) -> Result<SignedDelegation> {
        let (status, template) = self
            .origin_service(
                key,
                "service:remote/delegate",
                json!({"remote": HOSTED_REMOTE}),
            )
            .await?;
        ensure!(
            status.is_success(),
            "delegation template: {status} {template}"
        );
        // The limit and the role it comes from reach the caller over the
        // service path.
        ensure!(
            template["result"]["max_lifetime_secs"] == json!(2_592_000),
            "template answer carries the limit: {template}"
        );
        let expected_role = if fingerprint(key) == fingerprint(&u2_key()) {
            DELEGATE_ONLY_ROLE
        } else {
            "full"
        };
        ensure!(
            template["result"]["limit_role"] == json!(expected_role),
            "template answer names the limit's role {expected_role}: {template}"
        );
        let facts = &template["result"]["template"];
        let field = |name: &str| -> Result<String> {
            facts[name]
                .as_str()
                .map(str::to_owned)
                .with_context(|| format!("template omits {name}"))
        };
        let body = DelegationBody::new(
            &field("delegator")?,
            DelegationParties {
                delegate_site: &field("delegate_site")?,
                delegate_node: &field("delegate_node")?,
                audience_site: &field("audience_site")?,
                audience_node: &field("audience_node")?,
            },
            &strings(scopes),
            now() + 600,
        );
        let signed = SignedDelegation::sign(body, key)?;
        self.store(key, &signed).await?;
        Ok(signed)
    }

    pub async fn store(&self, key: &Ed25519SigningKey, signed: &SignedDelegation) -> Result<()> {
        let (status, stored) = self
            .origin_service(
                key,
                "service:remote/delegate",
                json!({"remote": HOSTED_REMOTE, "delegation": signed}),
            )
            .await?;
        ensure!(status.is_success(), "store delegation: {status} {stored}");
        Ok(())
    }
}
