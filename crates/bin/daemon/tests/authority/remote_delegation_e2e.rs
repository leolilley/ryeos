//! Two-daemon end-to-end proof of principal-signed remote delegation.
//!
//! ORIGIN (node A) holds two local principals, U1 (its operator) and U2. HOSTED
//! (node B) admits ORIGIN's node key as `remote_node` for ORIGIN's site, and
//! admits U1 and U2 as `remote_principal` grants bound to that site with
//! different scopes. ORIGIN holds a remote named `hosted`.
//!
//! Scenarios through ORIGIN's services prove the delegated path: a call runs on
//! HOSTED as the delegating principal, its scopes are the grant intersected
//! with the delegation, a principal with no delegation is refused on ORIGIN,
//! and revoking a delegation records a tombstone on HOSTED that refuses it.
//! Scenarios that drive HOSTED directly forge requests the way a compromised or
//! mistaken origin could, signing with ORIGIN's node key, and prove HOSTED
//! refuses wrong-audience, expired, tampered and transitive delegations.
//!
//! Run it under nextest (one process per test), or with `-- --test-threads 1`.
//! The tests start two daemons each and set up their node policy in the test
//! process, where the native SQLite host's process-wide guard
//! (`ryeos_native_process_matches`) refuses a check made while another thread
//! installs or closes the native region. Plain `cargo test` runs the tests as
//! threads of one process and can hit "inherited native process authority
//! refused" during setup; that is the suite sharing the guard, not a fault in
//! the code under test.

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

pub(super) const HOSTED_REMOTE: &str = "hosted";

const THREADS_CAP: &str = "ryeos.execute.service.remote/admin";
/// The hosted node's thread listing, which a delegated threads call reaches.
const THREADS_LIST: &str = "ryeos.execute.service.threads/list";
const VAULT_LIST: &str = "ryeos.execute.service.vault/list";
const VAULT_SET: &str = "ryeos.execute.service.vault/set";
const VAULT_DELETE: &str = "ryeos.execute.service.vault/delete";
const REVOKE_CAP: &str = "ryeos.execute.service.identity/revoke-delegation";
const BUNDLE_EXPORT: &str = "ryeos.execute.service.bundle/export";
const OBJECTS_GET: &str = "ryeos.execute.service.objects/get";
/// A bundle HOSTED holds and ORIGIN does not, for the staging scenario.
pub(super) const STAGED_BUNDLE: &str = "staged-demo";

pub(super) fn hosted_node_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[171_u8; 32])
}

fn hosted_operator_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[172_u8; 32])
}

fn u2_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[173_u8; 32])
}

/// A key the origin operator's principal record adds, holding no signer entry.
fn added_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[174_u8; 32])
}

pub(super) fn fingerprint(key: &Ed25519SigningKey) -> String {
    lillux::signature::compute_fingerprint(&key.public_key())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub(super) fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

fn authorized_keys_dir(state_path: &Path) -> std::path::PathBuf {
    state_path
        .join(ryeos_engine::AI_DIR)
        .join("node/auth/authorized_keys")
}

fn public_b64(key: &Ed25519SigningKey) -> String {
    base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes())
}

/// Grant `key` a `local_client` grant on the daemon at `state_path`.
const DELEGATE_ONLY_ROLE: &str = "delegate-only";

/// Register a synthetic bundle holding [`DELEGATE_ONLY_ROLE`]: the delegate
/// capability at scope any and the delegation limit, nothing else.
fn plant_delegate_only_role(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    let body = format!(
        "capabilities:\n  - name: {}\n    scope: any\nlimits:\n  delegation_lifetime_secs: 2592000\nexpiry_required: false\n",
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

fn authorize_local_client(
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

fn authorize_remote_node(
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

fn authorize_remote_principal(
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

pub(super) struct Pair {
    pub(super) origin: DaemonHarness,
    pub(super) origin_fixture: FastFixture,
    pub(super) hosted: DaemonHarness,
    pub(super) hosted_fixture: FastFixture,
    pub(super) http: reqwest::Client,
}

/// The grants U1 holds on HOSTED in the ordinary pair.
const DEFAULT_U1_HOSTED_SCOPES: &[&str] = &[
    THREADS_LIST,
    VAULT_LIST,
    VAULT_SET,
    REVOKE_CAP,
    BUNDLE_EXPORT,
    OBJECTS_GET,
];

async fn start_pair() -> Result<Pair> {
    start_pair_with(None, DEFAULT_U1_HOSTED_SCOPES).await
}

/// The ordinary pair, with ORIGIN's remote optionally bound to a local
/// project (a `full_project` binding naming the project the checkout
/// declares) and U1's grant on HOSTED set to `u1_hosted_scopes`; an empty
/// list writes no grant for U1 at all.
pub(super) async fn start_pair_with(
    bound_project: Option<&Path>,
    u1_hosted_scopes: &[&str],
) -> Result<Pair> {
    start_pair_admitting(bound_project, u1_hosted_scopes, true).await
}

/// The pair, with HOSTED admitting ORIGIN's node key only when `admit_origin`
/// is set: without it HOSTED has never heard of ORIGIN.
pub(super) async fn start_pair_admitting(
    bound_project: Option<&Path>,
    u1_hosted_scopes: &[&str],
    admit_origin: bool,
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
            Ok(())
        },
        |_| {},
    )
    .await?;
    let (hosted, hosted_fixture) = DaemonHarness::start_fast_with_node_and_user_keys(
        hosted_node_key(),
        hosted_operator_key(),
        |state_path, _, fixture| {
            if admit_origin {
                authorize_remote_node(state_path, fixture, &origin_node, &origin_site)?;
            }
            if !u1_hosted_scopes.is_empty() {
                authorize_remote_principal(state_path, &u1, &origin_site, u1_hosted_scopes)?;
            }
            common::fast_fixture::register_config_fixture_bundle(
                state_path,
                STAGED_BUNDLE,
                fixture,
                |_| Ok(()),
            )?;
            authorize_remote_principal(state_path, &u2, &origin_site, &[THREADS_LIST, VAULT_LIST])?;
            Ok(())
        },
        |_| {},
    )
    .await?;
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
                    remote_owner: format!("pid:v1:{}", "a".repeat(64))
                        .parse()
                        .expect("fixture project owner principal"),
                    remote_project_path: "/srv/remote-worker-refusals/project".to_owned(),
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
            ingest_ignore: None,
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
    pub(super) async fn delegate(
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

    async fn store(&self, key: &Ed25519SigningKey, signed: &SignedDelegation) -> Result<()> {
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

    /// A delegation signed by `key` for HOSTED with explicit parties, for the
    /// forged-request scenarios.
    fn forged_delegation(
        &self,
        key: &Ed25519SigningKey,
        audience_site: &str,
        not_after: u64,
        scopes: &[&str],
    ) -> SignedDelegation {
        let origin_node = common::fast_fixture::node_signing_key();
        let body = DelegationBody::new(
            &format!("fp:{}", fingerprint(key)),
            DelegationParties {
                delegate_site: &self.origin_fixture.site_id(),
                delegate_node: &format!("fp:{}", fingerprint(&origin_node)),
                audience_site,
                audience_node: &format!("fp:{}", self.hosted_fixture.node_fp()),
            },
            &strings(scopes),
            not_after,
        );
        SignedDelegation::sign(body, key).expect("sign forged delegation")
    }

    /// POST to HOSTED's `/revoke-delegation`, signed by `primary` and
    /// co-signed by ORIGIN's node key as the forwarding authority.
    async fn hosted_post(
        &self,
        primary: &Ed25519SigningKey,
        delegation: Option<&SignedDelegation>,
        body: &Value,
    ) -> Result<(reqwest::StatusCode, String)> {
        let path = "/revoke-delegation";
        let origin_node = common::fast_fixture::node_signing_key();
        let audience = format!("fp:{}", self.hosted_fixture.node_fp());
        let bytes = serde_json::to_vec(body)?;
        let timestamp = now().to_string();
        let nonce = format!("{:016x}", rand::random::<u64>());
        let body_hash = lillux::cas::sha256_hex(&bytes);
        let to_sign = format!(
            "ryeos-request-v1\nPOST\n{path}\n{body_hash}\n{timestamp}\n{nonce}\n{audience}"
        );
        let signature = primary.sign(lillux::cas::sha256_hex(to_sign.as_bytes()).as_bytes());
        let signature_b64 = base64::engine::general_purpose::STANDARD.encode(signature.as_bytes());
        let key_id = format!("fp:{}", fingerprint(primary));
        let forwarding_key_id = format!("fp:{}", fingerprint(&origin_node));
        let site = self.origin_fixture.site_id();
        let forwarded = format!(
            "ryeos-forwarded-request-v1\nPOST\n{path}\n{body_hash}\n{timestamp}\n{nonce}\n{audience}\n{key_id}\n{signature_b64}\n{forwarding_key_id}\n{site}"
        );
        let forwarding_signature =
            origin_node.sign(lillux::cas::sha256_hex(forwarded.as_bytes()).as_bytes());
        let mut request = self
            .http
            .post(format!("http://{}{path}", self.hosted.bind))
            .header("content-type", "application/json")
            .header("x-ryeos-key-id", key_id)
            .header("x-ryeos-timestamp", timestamp)
            .header("x-ryeos-nonce", nonce)
            .header("x-ryeos-signature", signature_b64)
            .header("x-ryeos-forwarding-key-id", forwarding_key_id)
            .header("x-ryeos-forwarding-site-id", &site)
            .header(
                "x-ryeos-forwarding-signature",
                base64::engine::general_purpose::STANDARD.encode(forwarding_signature.as_bytes()),
            )
            .body(bytes);
        if let Some(delegation) = delegation {
            request = request.header(
                ryeos_node_runtime::remote_delegation::DELEGATION_HEADER,
                delegation.to_header_value()?,
            );
        }
        let response = request.send().await?;
        let status = response.status();
        Ok((status, response.text().await?))
    }

    /// POST to HOSTED signed by ORIGIN's node key, carrying `delegation`.
    async fn hosted_as_node(
        &self,
        delegation: &SignedDelegation,
        digest: &str,
    ) -> Result<(reqwest::StatusCode, String)> {
        self.hosted_post(
            &common::fast_fixture::node_signing_key(),
            Some(delegation),
            &json!({"delegator": delegation.body.delegator, "delegation_digest": digest}),
        )
        .await
    }

    fn tombstone_path(&self, digest: &str) -> std::path::PathBuf {
        self.hosted
            .state_path
            .join(ryeos_engine::AI_DIR)
            .join("node/auth/delegation_revocations")
            .join(format!("{digest}.toml"))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delegated_call_is_recorded_on_hosted_as_the_principal_and_revocation_sticks()
-> Result<()> {
    let pair = start_pair().await?;
    let u1 = common::fast_fixture::user_signing_key();
    let u1_principal = format!("fp:{}", fingerprint(&u1));
    let delegation = pair
        .delegate(&u1, &[THREADS_CAP, THREADS_LIST, VAULT_LIST, REVOKE_CAP])
        .await?;
    let digest = delegation.digest()?;

    // The delegated call reaches HOSTED and is admitted as U1.
    let (status, body) = pair
        .origin_service(
            &u1,
            "service:remote/threads",
            json!({"remote": HOSTED_REMOTE}),
        )
        .await?;
    ensure!(
        status.is_success(),
        "delegated threads call: {status} {body}"
    );

    // A forwarded request carrying the delegation is recorded as the
    // delegating principal, with the forwarding site named.
    let probe = lillux::sha256_hex(b"recorded-as-the-principal");
    let (status, text) = pair.hosted_as_node(&delegation, &probe).await?;
    ensure!(status.is_success(), "forwarded request: {status} {text}");
    // The forwarded principal is not the hosted node's operator, so the
    // response discloses only the digest and time; the ledger holds who revoked
    // and through which site.
    let ledger = std::fs::read_to_string(pair.tombstone_path(&probe))
        .context("hosted holds no tombstone for the forwarded request")?;
    assert!(
        ledger.contains(&format!("revoked_by = \"{u1_principal}\"")),
        "{ledger}"
    );
    assert!(
        ledger.contains(&format!(
            "delegated_via = \"{}\"",
            pair.origin_fixture.site_id()
        )),
        "{ledger}"
    );

    // Revoking from ORIGIN tombstones the digest on HOSTED and drops the local
    // record.
    let (status, body) = pair
        .origin_service(
            &u1,
            "service:remote/delegation-revoke",
            json!({"remote": HOSTED_REMOTE}),
        )
        .await?;
    ensure!(status.is_success(), "revoke: {status} {body}");
    assert_eq!(body["result"]["remote_tombstoned"], true);
    let ledger = std::fs::read_to_string(pair.tombstone_path(&digest))
        .context("hosted holds no tombstone for the revoked delegation")?;
    assert!(
        ledger.contains(&format!("revoked_by = \"{u1_principal}\"")),
        "{ledger}"
    );
    assert!(ledger.contains("delegated_via = "), "{ledger}");

    let (status, body) = pair
        .origin_service(
            &u1,
            "service:remote/threads",
            json!({"remote": HOSTED_REMOTE}),
        )
        .await?;
    assert!(!status.is_success());
    assert!(
        body.to_string().contains("remote_delegation_missing"),
        "{body}"
    );

    // Storing the same signed delegation again does not resurrect it: HOSTED
    // refuses the tombstoned digest.
    pair.store(&u1, &delegation).await?;
    let (status, body) = pair
        .origin_service(
            &u1,
            "service:remote/threads",
            json!({"remote": HOSTED_REMOTE}),
        )
        .await?;
    assert!(!status.is_success());
    assert!(
        body.to_string().contains("remote_delegation_revoked"),
        "{body}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn effective_scopes_are_the_grant_intersected_with_the_delegation() -> Result<()> {
    let pair = start_pair().await?;
    let u1 = common::fast_fixture::user_signing_key();
    // U1's grant on HOSTED holds vault/list, vault/set and revoke; the
    // delegation lends vault/list (granted) and vault/delete (not granted).
    pair.delegate(&u1, &[THREADS_CAP, THREADS_LIST, VAULT_LIST, VAULT_DELETE])
        .await?;

    // Granted but not lent.
    let (status, body) = pair
        .origin_service(
            &u1,
            "service:remote/vault-set",
            json!({"remote": HOSTED_REMOTE, "name": "N", "value": "v"}),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    // Lent but not granted.
    let (status, body) = pair
        .origin_service(
            &u1,
            "service:remote/vault-delete",
            json!({"remote": HOSTED_REMOTE, "name": "N"}),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    // Both granted and lent: not refused for authority.
    let (status, body) = pair
        .origin_service(
            &u1,
            "service:remote/vault-list",
            json!({"remote": HOSTED_REMOTE}),
        )
        .await?;
    assert_ne!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    assert_ne!(status, reqwest::StatusCode::UNAUTHORIZED, "{body}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_principal_without_a_delegation_is_refused_on_origin_and_capped_on_hosted() -> Result<()>
{
    let pair = start_pair().await?;
    let u2 = u2_key();
    let (status, body) = pair
        .origin_service(
            &u2,
            "service:remote/threads",
            json!({"remote": HOSTED_REMOTE}),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    assert!(
        body.to_string().contains("remote_delegation_missing"),
        "{body}"
    );
    // The cure sentence is for the operator; a principal without a delegation
    // reads only the stable code above.

    // With a delegation that lends more than U2's grant on HOSTED holds, HOSTED
    // still refuses the capability outside the grant.
    pair.delegate(&u2, &[THREADS_CAP, THREADS_LIST, VAULT_LIST, VAULT_SET])
        .await?;
    let (status, body) = pair
        .origin_service(
            &u2,
            "service:remote/vault-set",
            json!({"remote": HOSTED_REMOTE, "name": "N", "value": "v"}),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn authorize_bundle_install_and_pull_go_out_as_the_caller() -> Result<()> {
    let pair = start_pair().await?;
    let u2 = u2_key();
    let pull = json!({
        "remote": HOSTED_REMOTE,
        "root": {"kind": "thread_result", "thread_id": "T-x"},
        "object_hashes": ["object:00"],
        "output_dir": "/nonexistent/out",
    });
    let calls = [
        (
            "service:remote/authorize",
            json!({
                "remote": HOSTED_REMOTE,
                "public_key": format!("ed25519:{}", public_b64(&hosted_operator_key())),
                "label": "x",
                "scopes": ["ryeos.execute.service.threads/list"],
            }),
        ),
        (
            "service:remote/bundle-install",
            json!({"remote": HOSTED_REMOTE, "bundle_name": "knowledge"}),
        ),
        // A pull writes into a host directory it names; its item declares no
        // owner, so a caller holding it at scope any is let through and goes
        // out as itself.
        ("service:remote/pull", pull),
    ];
    for (service, params) in calls {
        let (status, body) = pair.origin_service(&u2, service, params).await?;
        assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{service}: {body}");
        assert!(
            body.to_string().contains("remote_delegation_missing"),
            "{service}: {body}"
        );
    }
    Ok(())
}

/// A key the operator's principal record adds, holding the pull at scope
/// any, is judged by its grant alone: it goes out as itself and, with no
/// delegation of its own, is refused for that, not for being another key.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_the_operators_record_adds_pulls_as_itself() -> Result<()> {
    let pair = start_pair().await?;
    let (status, body) = pair
        .origin_service(
            &added_key(),
            "service:remote/pull",
            json!({
                "remote": HOSTED_REMOTE,
                "root": {"kind": "thread_result", "thread_id": "T-x"},
                "object_hashes": ["object:00"],
                "output_dir": "/nonexistent/out",
            }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "remote/pull: {body}"
    );
    assert!(
        body.to_string().contains("remote_delegation_missing"),
        "a key the record adds pulls under its own delegation: {body}"
    );
    Ok(())
}

/// A caller the origin authorizes (a stored delegation for the remote) has the
/// bundle fetched, verified and staged on ORIGIN: nothing is registered or put
/// in a bundle root, ORIGIN boots again, bundle/list shows it as staged and
/// not installed, an operator sees the stage's detail and another principal
/// sees the status only.
#[tokio::test(flavor = "multi_thread")]
async fn an_authorized_remote_bundle_install_stages_and_registers_nothing() -> Result<()> {
    let mut pair = start_pair().await?;
    let u1 = common::fast_fixture::user_signing_key();
    let u2 = u2_key();
    pair.delegate(&u1, &[VAULT_LIST, BUNDLE_EXPORT, OBJECTS_GET])
        .await?;
    let bundle = STAGED_BUNDLE;
    let journal = pair.origin.state_path.join(".ryeos/state/node-journal");
    let journal_before = listing(&journal);

    let (status, body) = pair
        .origin_service(
            &u1,
            "service:remote/bundle-install",
            json!({"remote": HOSTED_REMOTE, "bundle_name": bundle}),
        )
        .await?;
    assert_eq!(status.as_u16(), 200, "{body}");
    let result = &body["result"];
    assert_eq!(result["status"], "staged", "{body}");
    assert_eq!(result["installed"], false, "{body}");
    assert_eq!(
        result["receipt"],
        "fetched and verified; staged; takes effect at the next start by a signed operation",
        "{body}"
    );
    let digest = result["tree_digest"]
        .as_str()
        .context("tree digest")?
        .to_owned();
    assert!(
        !pair
            .origin
            .state_path
            .join(".ryeos/bundles")
            .join(bundle)
            .exists(),
        "a staged install put a bundle in the bundle root"
    );
    assert!(
        !pair
            .origin
            .state_path
            .join(".ryeos/node/bundles")
            .join(format!("{bundle}.yaml"))
            .exists(),
        "a staged install registered a bundle"
    );
    assert_eq!(
        listing(&journal),
        journal_before,
        "staging wrote to the ledger"
    );
    assert!(
        pair.origin
            .state_path
            .join(".ryeos/state/bundle-staging")
            .join(&digest)
            .join("stage.record")
            .is_file()
    );

    pair.origin.restart().await?;
    for (key, operator) in [(&u1, true), (&u2, false)] {
        let (status, listed) = pair
            .origin_service(key, "service:bundle/list", json!({}))
            .await?;
        assert_eq!(status.as_u16(), 200, "{listed}");
        assert!(
            !listed["result"]["bundles"]
                .as_array()
                .context("bundles")?
                .iter()
                .any(|entry| entry["name"] == bundle),
            "a staged bundle is listed as installed: {listed}"
        );
        let entry = listed["result"]["staged"]
            .as_array()
            .context("staged")?
            .iter()
            .find(|entry| entry["name"] == bundle)
            .with_context(|| format!("the stage is not listed: {listed}"))?;
        assert_eq!(entry["status"], "staged", "{listed}");
        if operator {
            assert_eq!(entry["tree_digest"], digest, "{listed}");
            assert!(entry["declared"].is_object(), "{listed}");
        } else {
            let keys: Vec<&String> = entry.as_object().context("entry")?.keys().collect();
            assert_eq!(
                keys.len(),
                2,
                "a principal sees the name and status only: {listed}"
            );
        }
    }
    Ok(())
}

fn listing(dir: &Path) -> Vec<(String, u64)> {
    let mut entries: Vec<(String, u64)> = std::fs::read_dir(dir)
        .map(|read| {
            read.map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    entry.metadata().unwrap().len(),
                )
            })
            .collect()
        })
        .unwrap_or_default();
    entries.sort();
    entries
}

#[tokio::test(flavor = "multi_thread")]
async fn hosted_refuses_wrong_audience_expired_tampered_and_transitive_delegations() -> Result<()> {
    let pair = start_pair().await?;
    let u1 = common::fast_fixture::user_signing_key();
    let hosted_site = pair.hosted_fixture.site_id();
    let probe = lillux::sha256_hex(b"refusal-probe");
    let scopes = [REVOKE_CAP];

    let wrong_audience = pair.forged_delegation(&u1, "site:elsewhere", now() + 600, &scopes);
    let (status, text) = pair.hosted_as_node(&wrong_audience, &probe).await?;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);
    assert!(text.contains("remote_delegation_wrong_audience"), "{text}");

    let expired = pair.forged_delegation(&u1, &hosted_site, now() - 10, &scopes);
    let (status, text) = pair.hosted_as_node(&expired, &probe).await?;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);
    assert!(text.contains("remote_delegation_expired"), "{text}");

    let mut tampered = pair.forged_delegation(&u1, &hosted_site, now() + 600, &scopes);
    tampered.body.scopes = strings(&[REVOKE_CAP, VAULT_SET]);
    let (status, text) = pair.hosted_as_node(&tampered, &probe).await?;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);
    assert!(text.contains("remote_delegation_bad_signature"), "{text}");

    // A request already forwarded once, signed by the principal's own key,
    // cannot also carry a delegation.
    let good = pair.forged_delegation(&u1, &hosted_site, now() + 600, &scopes);
    let (status, text) = pair
        .hosted_post(
            &u1,
            Some(&good),
            &json!({"delegator": good.body.delegator, "delegation_digest": probe}),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);
    assert!(text.contains("remote_delegation_not_transitive"), "{text}");

    // Positive control: the untampered delegation is admitted.
    let (status, text) = pair.hosted_as_node(&good, &probe).await?;
    ensure!(status.is_success(), "control request: {status} {text}");
    Ok(())
}

/// `remote configure` and `remote status` run against a live peer, not a
/// config written by the fixture: the peer's public-key document is read
/// through its service tier as the public reads it, and it must carry the
/// vault fingerprint the pin binds.
#[tokio::test(flavor = "multi_thread")]
async fn configure_and_status_read_a_live_peers_public_key_document() -> Result<()> {
    let pair = start_pair().await?;
    let operator = common::fast_fixture::user_signing_key();
    let hosted_node = hosted_node_key();
    let (status, configured) = pair
        .origin_service(
            &operator,
            "service:remote/configure",
            json!({
                "remote": "live",
                "url": format!("http://{}", pair.hosted.bind),
                "expect_fingerprint": fingerprint(&hosted_node),
            }),
        )
        .await?;
    ensure!(
        status.is_success(),
        "remote configure: {status} {configured}"
    );
    let vault = configured["result"]["vault_fingerprint"]
        .as_str()
        .with_context(|| format!("configure returned no vault fingerprint: {configured}"))?;
    ensure!(!vault.is_empty(), "empty vault fingerprint: {configured}");

    let (status, report) = pair
        .origin_service(
            &operator,
            "service:remote/status",
            json!({"remote": "live"}),
        )
        .await?;
    ensure!(status.is_success(), "remote status: {status} {report}");
    ensure!(
        report["result"]["remote"]["configured_vault_matches"] == json!(true),
        "the live peer's vault fingerprint is not the pinned one: {report}"
    );
    Ok(())
}
