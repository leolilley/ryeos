//! End-to-end: provider config loading + env-var secret injection.
//!
//! Exercises the full chain that turns a YAML model-provider config into
//! a live HTTP request with the operator's secret in the auth header:
//!
//! 1. Daemon loads `.ryeos/config/ryeos-runtime/model-providers/<id>.yaml`
//!    via the verified-loader (signature + trust-class checked at boot).
//! 2. Directive declares `model.tier: general`; `model_routing.yaml`
//!    maps that tier to provider `mock`.
//! 3. At launch preparation the directive launch handler
//!    (`crates/tools/handler-bins/src/directive_launch.rs`) calls
//!    `ryeos_directive_definition::prepare_directive_launch`, which
//!    resolves the provider YAML into a `ResolvedProviderSnapshot`
//!    shipped in the launch `runtime_data`. The runtime's
//!    `crates/runtimes/directive/src/bootstrap.rs::bootstrap` consumes
//!    that snapshot and never re-reads provider YAML from disk.
//! 4. `crates/runtimes/directive/src/provider_adapter/prepared.rs::prepare_provider_request`
//!    reads `auth.env_var`, calls `std::env::var(...)`, and freezes
//!    `<header_name>: <prefix><secret>` into the prepared request
//!    (the credential is fixed at prepare time).
//! 5. The daemon's runtime spawn
//!    (`ryeos-executor/src/execution/launch/runtime_request.rs::spawn_runtime`)
//!    builds a closed env: an allowlisted parent snapshot + declared
//!    secrets pulled from the sealed vault. After lillux's
//!    `env_clear()` contract change the subprocess sees ONLY this
//!    env, so secrets MUST be declared in the directive's
//!    `required_secrets` AND present in the operator vault.
//!
//! These tests prove that chain end-to-end by capturing the headers
//! the mock provider receives and asserting the value flows from
//! vault → admitted secret delivery → spec.env → directive-runtime subprocess.
//!
//! Two scenarios:
//! - `secret_injection_with_custom_header_and_prefix` —
//!   `auth: { env_var, header_name, prefix }` all set; the header
//!   name and prefix are non-default to prove the YAML wins over the
//!   adapter's `Authorization`/`Bearer ` defaults.
//! - `secret_injection_with_default_authorization_bearer` —
//!   `auth: { env_var: ... }` only; defaults take effect →
//!   `Authorization: Bearer <secret>`.

use ryeosd::test_support as common;

use std::path::Path;
use std::time::Duration;

use common::DaemonHarness;
use common::fast_fixture::{
    FastFixture, register_config_fixture_bundle, register_workflow_bundles,
};
use common::mock_provider::{MockProvider, MockResponse};
use lillux::crypto::Ed25519SigningKey;

/// Plant a mock model_provider config with a fully-specified `auth`
/// block. `env_var` names the env var the runtime will read; the
/// daemon process must have it set before spawning the runtime.
fn plant_mock_provider_with_auth(
    root: &Path,
    mock_base_url: &str,
    env_var: &str,
    header_name: Option<&str>,
    prefix: Option<&str>,
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime/model-providers");
    std::fs::create_dir_all(&dir)?;
    let mut auth_lines = format!("  env_var: \"{env_var}\"\n");
    auth_lines.push_str(&format!(
        "  header_name: \"{}\"\n",
        header_name.unwrap_or("Authorization")
    ));
    if let Some(p) = prefix {
        auth_lines.push_str(&format!("  prefix: \"{p}\"\n"));
    }
    let body = format!(
        r#"family: chat_completions
capabilities: {{seed: true, temperature: true}}
reviewed: unreviewed
transport:
  kind: remote_http
  base_url: "{mock_base_url}"
body_template:
  model: "{{model}}"
  messages: "{{messages}}"
  tools: "{{tools}}"
  stream: "{{stream}}"
auth:
{auth_lines}headers: {{}}
schemas:
  streaming:
    mode: delta_merge
  output_limit: {{path: max_tokens, semantics: provider_native_output_tokens}}
pricing:
  input_per_million: "0.0"
  output_per_million: "0.0"
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "#", None);
    std::fs::write(dir.join("mock.yaml"), signed)?;
    Ok(())
}

fn register_mock_provider_bundle(
    state_path: &Path,
    mock_base_url: &str,
    env_var: &str,
    header_name: Option<&str>,
    prefix: Option<&str>,
    fixture: &FastFixture,
) -> anyhow::Result<()> {
    register_config_fixture_bundle(
        state_path,
        "fixture-provider-secret-model-config",
        fixture,
        |bundle_root| {
            plant_mock_provider_with_auth(
                bundle_root,
                mock_base_url,
                env_var,
                header_name,
                prefix,
                &fixture.publisher,
            )
        },
    )
}

fn plant_model_routing(root: &Path, signer: &Ed25519SigningKey) -> anyhow::Result<()> {
    let dir = root.join(".ryeos/config/ryeos-runtime");
    std::fs::create_dir_all(&dir)?;
    let body = r#"tiers:
  general:
    provider: mock
    model: mock-model
    context_window: 200000
"#;
    let signed = lillux::signature::sign_content(body, signer, "#", None);
    std::fs::write(dir.join("model_routing.yaml"), signed)?;
    Ok(())
}

/// Plant a directive that declares `required_secrets` in its frontmatter.
///
/// The dispatcher reads only declared secrets out of the operator vault
/// (`required_secrets` plumbing in `dispatch.rs`). Tests that need the
/// vault path exercised must pass the list of secret env vars they
/// expect to flow through.
fn plant_directive_with_secrets(
    root: &Path,
    rel_path: &str,
    body_text: &str,
    required_secrets: &[&str],
    signer: &Ed25519SigningKey,
) -> anyhow::Result<()> {
    let path = root.join(format!(".ryeos/directives/{rel_path}.md"));
    let dir_relative = Path::new(rel_path)
        .parent()
        .and_then(|p| p.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("");
    let stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(rel_path);
    std::fs::create_dir_all(path.parent().expect("directive parent dir"))?;
    let required_secrets_yaml = if required_secrets.is_empty() {
        String::new()
    } else {
        let mut s = String::from("required_secrets:\n");
        for k in required_secrets {
            s.push_str(&format!("  - {k}\n"));
        }
        s
    };
    let body = format!(
        r#"---
name: {stem}
category: "{dir_relative}"
description: "Provider secret-injection e2e fixture"
inputs:
  - name: name
    type: string
    required: true
model:
  tier: general
{required_secrets_yaml}---
{body_text}
"#
    );
    let signed = lillux::signature::sign_content(&body, signer, "<!--", Some("-->"));
    std::fs::write(&path, signed)?;
    Ok(())
}

/// Run a directive end-to-end with a vault-backed secret and return
/// the headers the mock provider observed on its first
/// `/chat/completions` request.
///
/// After lillux's `env_clear()` contract change, the directive
/// runtime subprocess no longer inherits the daemon process's env.
/// Secrets MUST be declared in the directive's `required_secrets`
/// AND present in the operator's sealed vault store at
/// `<state>/.ryeos/state/secrets/store.enc`. The dispatcher reads the
/// declared secrets out of the vault after the launch's admission is
/// verified, delivers them as named environment entries, and the
/// directive-runtime subprocess sees them as `std::env::var(env_var)`.
async fn run_directive_and_capture_first_request_headers(
    env_var: &str,
    secret_value: &str,
    header_name: Option<&str>,
    prefix: Option<&str>,
) -> std::collections::HashMap<String, String> {
    let mock = MockProvider::start(vec![MockResponse::Text("ok".into())]).await;
    let mock_url = mock.base_url.clone();

    let env_var_owned = env_var.to_string();
    let secret_owned = secret_value.to_string();

    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_mock_provider_bundle(
                state_path,
                &mock_url,
                &env_var_owned,
                header_name,
                prefix,
                fixture,
            )?;
            // Seal the secret into the daemon's vault store BEFORE boot
            // so `SealedEnvelopeVault::load` decrypts it at request time.
            let mut secrets = std::collections::HashMap::new();
            secrets.insert(env_var_owned.clone(), secret_owned.clone());
            plant_sealed_vault_secrets(state_path, &secrets)?;
            Ok(())
        };

    let (h, fixture) = DaemonHarness::start_fast_with(plant, move |cmd| {
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "info,ryeos_directive_runtime=debug,ryeosd=debug".into()),
        );
    })
    .await
    .expect("start daemon with mock provider + vault-backed secret");

    // Project routing selects the bundle-owned fixture provider; the directive
    // declares the env var as a required secret so the dispatcher reads it out of the vault
    // and injects it into the runtime subprocess. Without this
    // declaration, dispatch ignores the vault entirely (post-step-7a
    // scoping).
    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_directive_with_secrets(
        project.path(),
        "test/secret_injection",
        "Say hello to ${inputs.name}.",
        &[env_var],
        &fixture.publisher,
    )
    .expect("plant directive");
    let post_fut = h.post_execute(
        "directive:test/secret_injection",
        project.path().to_str().unwrap(),
        serde_json::json!({"name": "World"}),
    );
    let (status, body) = tokio::time::timeout(Duration::from_secs(30), post_fut)
        .await
        .expect("/execute timed out")
        .expect("/execute send failed");
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "/execute should succeed; body={body:#}"
    );

    let captured = mock.captured_headers().await;
    assert!(
        !captured.is_empty(),
        "mock provider received zero requests; daemon→runtime spawn or directive flow is broken"
    );

    drop(project);
    drop(mock);
    captured
        .into_iter()
        .next()
        .expect("at least one captured request")
}

#[tokio::test(flavor = "multi_thread")]
async fn secret_injection_with_custom_header_and_prefix() {
    // NOTE: vault key names must not start with `RYEOS_` — that prefix
    // is on the vault's OS-protected blocked list
    // (`ryeos_vault::policy::BLOCKED_PREFIXES`).
    let env_var = "OPENAI_API_KEY";
    let secret = "sk-test-custom-9f8e7d6c5b4a3210";
    let header_name = "X-Provider-Auth";
    let prefix = "Token ";

    let headers = run_directive_and_capture_first_request_headers(
        env_var,
        secret,
        Some(header_name),
        Some(prefix),
    )
    .await;

    let lower = header_name.to_ascii_lowercase();
    let actual = headers.get(&lower).unwrap_or_else(|| {
        panic!(
            "expected captured request to carry header `{header_name}`; \
             got headers: {headers:#?}"
        )
    });
    let expected = format!("{prefix}{secret}");
    assert_eq!(
        actual, &expected,
        "auth header value mismatch — daemon-side env_var injection should produce \
         `{header_name}: {expected}`, got `{actual}`",
    );

    // Defense-in-depth: the secret must NOT have leaked into any
    // OTHER header (e.g. via a stale Authorization fallback). The
    // YAML overrode the defaults, so only the custom header should
    // contain the secret.
    for (name, value) in &headers {
        if name == &lower {
            continue;
        }
        assert!(
            !value.contains(secret),
            "secret value leaked into header `{name}: {value}` — only `{header_name}` should carry it"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn secret_injection_with_default_authorization_bearer() {
    // `RYEOS_`-prefixed keys are vault-blocked; use a neutral name.
    let env_var = "ANTHROPIC_API_KEY";
    let secret = "sk-test-default-deadbeefcafebabe";

    // Omit header_name + prefix → adapter defaults to
    // `Authorization: Bearer <secret>`.
    let headers =
        run_directive_and_capture_first_request_headers(env_var, secret, None, None).await;

    let actual = headers.get("authorization").unwrap_or_else(|| {
        panic!("expected default Authorization header; got headers: {headers:#?}")
    });
    let expected = format!("Bearer {secret}");
    assert_eq!(
        actual, &expected,
        "default Authorization header value mismatch — `auth.env_var` only (no \
         header_name/prefix overrides) should produce `Authorization: Bearer <secret>`",
    );
}

// ── Vault-backed secret injection ─────────────────────────────────────
//
// All secret-injection tests in this file go through the sealed
// vault. Operators put their API keys in the sealed-envelope store
// at `<state>/.ryeos/state/secrets/store.enc`, the daemon's
// `SealedEnvelopeVault` decrypts them after the launch's admission is
// verified, and the authorized declared secrets are delivered as named
// entries of the spawned subprocess's `spec.env`. After lillux's `env_clear()` contract
// change this is the only path that delivers a secret into the
// directive runtime — the parent process's env is no longer
// inherited.
//
// Because the daemon auto-generates the vault X25519 keypair at boot
// (in `bootstrap::init`), the test fixture pre-generates the same
// keypair in `pre_init` (which runs before daemon start) and writes
// the sealed store using its public key. The daemon then loads the
// existing private key on boot and decrypts the planted store.

/// Pre-generate the daemon's vault X25519 keypair and seal `secrets`
/// into `<state>/.ryeos/state/secrets/store.enc`.
///
/// `pre_init` runs before daemon start, so writing the secret key
/// here means the daemon's `bootstrap::init` will see the existing
/// key and skip generation, then `SealedEnvelopeVault::load` picks
/// up our pre-placed key and decrypts the sealed store we've planted.
fn plant_sealed_vault_secrets(
    state_path: &Path,
    secrets: &std::collections::HashMap<String, String>,
) -> anyhow::Result<()> {
    let secret_key_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault")
        .join("private_key.pem");
    let sk = lillux::vault::VaultSecretKey::generate();
    lillux::vault::write_secret_key(&secret_key_path, &sk)?;
    let pk = sk.public_key();
    // Mirror bootstrap.rs which also writes the public_key.pem alongside.
    let pub_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault")
        .join("public_key.pem");
    lillux::vault::write_public_key(&pub_path, &pk)?;

    let store_path = ryeos_app::vault::default_sealed_store_path(state_path);
    ryeos_app::vault::write_sealed_secrets(&store_path, &pk, secrets)?;
    Ok(())
}

async fn run_directive_with_vault_secret(
    env_var: &str,
    secret_value: &str,
    header_name: Option<&str>,
    prefix: Option<&str>,
) -> std::collections::HashMap<String, String> {
    let mock = MockProvider::start(vec![MockResponse::Text("ok".into())]).await;
    let mock_url = mock.base_url.clone();

    let env_var_owned = env_var.to_string();
    let secret_owned = secret_value.to_string();

    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_mock_provider_bundle(
                state_path,
                &mock_url,
                &env_var_owned,
                header_name,
                prefix,
                fixture,
            )?;
            // Crucial: secret comes from the sealed vault store, NOT
            // cmd.env(...). Pre-generate the daemon's vault keypair so we
            // can seal the store before daemon boot picks the key up.
            let mut secrets = std::collections::HashMap::new();
            secrets.insert(env_var_owned.clone(), secret_owned.clone());
            plant_sealed_vault_secrets(state_path, &secrets)?;
            Ok(())
        };

    let (h, fixture) = DaemonHarness::start_fast_with(plant, move |cmd| {
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "info,ryeos_directive_runtime=debug,ryeosd=debug".into()),
        );
    })
    .await
    .expect("start daemon with vault-backed secret");

    // Project routing selects the bundle-owned fixture provider. The directive
    // declares the env var as a required secret so the dispatcher reads it out of the vault
    // and injects it into the runtime subprocess. Without this
    // declaration, dispatch ignores the vault entirely (post-step-7a
    // scoping).
    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_directive_with_secrets(
        project.path(),
        "test/vault_secret",
        "Hello ${inputs.name}.",
        &[env_var],
        &fixture.publisher,
    )
    .expect("plant directive");
    let post_fut = h.post_execute(
        "directive:test/vault_secret",
        project.path().to_str().unwrap(),
        serde_json::json!({"name": "World"}),
    );
    let (status, body) = tokio::time::timeout(Duration::from_secs(30), post_fut)
        .await
        .expect("/execute timed out")
        .expect("/execute send failed");
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "/execute should succeed; body={body:#}"
    );

    let captured = mock.captured_headers().await;
    assert!(
        !captured.is_empty(),
        "mock provider received zero requests; vault → secret delivery → spec.env path \
         is broken"
    );

    drop(project);
    drop(mock);
    captured
        .into_iter()
        .next()
        .expect("at least one captured request")
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_secret_reaches_provider_with_default_bearer() {
    // End-to-end: secret only exists in the sealed vault store at
    // `<state>/.ryeos/state/secrets/store.enc`. Nothing on the daemon's
    // command line, nothing in `cmd.env()`. If the header arrives at
    // the mock provider with the expected value, the full pipe works:
    //   store.enc → SealedEnvelopeVault → admitted secret delivery →
    //   spawn_item spec.env →
    //   Command::env() → directive-runtime subprocess →
    //   std::env::var(provider.auth.env_var) → outbound auth header.
    // `RYEOS_`-prefixed keys are vault-blocked; use a neutral name.
    let env_var = "ZEN_API_KEY";
    let secret = "sk-vault-default-cafef00dbaadf00d";

    let headers = run_directive_with_vault_secret(env_var, secret, None, None).await;

    let actual = headers.get("authorization").unwrap_or_else(|| {
        panic!(
            "expected default Authorization header from vault-backed secret; \
             got headers: {headers:#?}"
        )
    });
    let expected = format!("Bearer {secret}");
    assert_eq!(
        actual, &expected,
        "vault → subprocess env → auth header mismatch — sealed vault store at \
         `<state>/.ryeos/state/secrets/store.enc` must reach the provider HTTP \
         request via admitted secret delivery",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dotenv_overlay_supplies_declared_secret_to_provider() {
    // End-to-end: secret is provisioned via a project-local `.env`
    // file (no vault entry, no `cmd.env(...)`). This exercises the
    // step 7c overlay: dispatcher walks `[user_home, project_root]`
    // for `.env`, parses KEY=VALUE, layers it under the (empty)
    // vault, then projects to the directive's declared
    // `required_secrets` and delivers the result through
    // admitted secret delivery → spec.env → directive-runtime subprocess →
    // outbound auth header.
    // `RYEOS_`-prefixed keys are vault-blocked; use a neutral name.
    let env_var = "OPENROUTER_API_KEY";
    let secret = "sk-dotenv-only-feedfacefeedface";

    let mock = MockProvider::start(vec![MockResponse::Text("ok".into())]).await;
    let mock_url = mock.base_url.clone();

    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        register_mock_provider_bundle(state_path, &mock_url, env_var, None, None, fixture)?;
        // Pre-generate vault keypair so the daemon boots cleanly,
        // but DO NOT seal any secret — the .env overlay must be the
        // sole source of the declared secret.
        let secrets = std::collections::HashMap::new();
        plant_sealed_vault_secrets(state_path, &secrets)?;
        Ok(())
    };

    let (h, fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env_remove(env_var);
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "info,ryeos_directive_runtime=debug,ryeosd=debug".into()),
        );
    })
    .await
    .expect("start daemon with empty vault but .env-backed secret");

    // Project routing selects the bundle-owned fixture provider; the directive
    // declares the secret.
    // The `.env` file goes in the same project root the dispatcher
    // walks for the overlay.
    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_directive_with_secrets(
        project.path(),
        "test/dotenv_secret",
        "Hello ${inputs.name}.",
        &[env_var],
        &fixture.publisher,
    )
    .expect("plant directive");
    std::fs::write(project.path().join(".env"), format!("{env_var}={secret}\n"))
        .expect("write project .env");

    let post_fut = h.post_execute(
        "directive:test/dotenv_secret",
        project.path().to_str().unwrap(),
        serde_json::json!({"name": "World"}),
    );
    let (status, body) = tokio::time::timeout(Duration::from_secs(30), post_fut)
        .await
        .expect("/execute timed out")
        .expect("/execute send failed");
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "/execute should succeed; body={body:#}"
    );

    let captured = mock.captured_headers().await;
    assert!(
        !captured.is_empty(),
        ".env → secret delivery → spec.env path is broken; mock got 0 requests"
    );
    let headers = captured.into_iter().next().unwrap();
    let actual = headers.get("authorization").unwrap_or_else(|| {
        panic!("expected Authorization from .env-backed secret; got: {headers:#?}")
    });
    let expected = format!("Bearer {secret}");
    assert_eq!(
        actual, &expected,
        ".env → subprocess env → auth header mismatch — project `.env` must \
         supply declared `required_secrets` when the vault is empty",
    );

    drop(project);
    drop(mock);
}

/// Seal a poisoned plaintext (containing a key like `PATH` that would
/// normally be rejected) directly via `lillux::vault::seal`,
/// bypassing `write_sealed_secrets`'s pre-encryption blocklist check.
/// This simulates a corrupt or malicious sealed store on disk so the
/// daemon's `validate_decrypted_keys` post-decrypt check fires.
fn plant_poisoned_sealed_store(state_path: &Path, plaintext_toml: &str) -> anyhow::Result<()> {
    let secret_key_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault")
        .join("private_key.pem");
    let sk = lillux::vault::VaultSecretKey::generate();
    lillux::vault::write_secret_key(&secret_key_path, &sk)?;
    let pub_path = state_path
        .join(ryeos_engine::AI_DIR)
        .join("node")
        .join("vault")
        .join("public_key.pem");
    lillux::vault::write_public_key(&pub_path, &sk.public_key())?;

    let envelope = lillux::vault::seal(&sk.public_key(), plaintext_toml.as_bytes())?;
    let envelope_toml = toml::to_string(&envelope)?;
    let store_path = ryeos_app::vault::default_sealed_store_path(state_path);
    if let Some(parent) = store_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&store_path, envelope_toml.as_bytes())?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_blocked_name_fails_request_loud() {
    // Operator-protection: a sealed vault store containing `PATH=...`
    // (e.g. corrupt / tampered / pre-policy) MUST NOT silently shadow
    // the OS-inherited PATH for spawned subprocesses. The daemon's
    // `validate_decrypted_keys` bails at read time with a typed error;
    // the dispatch path maps that to a 5xx so the operator notices
    // immediately rather than discovering the corruption later.
    let mock = MockProvider::start(vec![MockResponse::Text("ok".into())]).await;
    let mock_url = mock.base_url.clone();

    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        register_mock_provider_bundle(state_path, &mock_url, "ZEN_API_KEY", None, None, fixture)?;
        // Poisoned sealed store: PATH is on the blocked list, but we
        // bypass write-time validation by sealing the plaintext
        // directly. The declared secret is included so the test
        // isolates the blocked-name failure rather than a "missing
        // required" error. (`ZEN_API_KEY` is in the runtime's signed
        // provider-secret allow-list and is not blocked — PATH must be
        // the only key that trips.)
        plant_poisoned_sealed_store(state_path, "ZEN_API_KEY = \"ok\"\nPATH = \"/evil:/path\"\n")?;
        Ok(())
    };

    let (h, fixture) = DaemonHarness::start_fast_with(plant, move |cmd| {
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "info,ryeos_directive_runtime=debug,ryeosd=debug".into()),
        );
    })
    .await
    .expect("daemon starts even with poisoned vault — vault is read at request time, not boot");

    // Project routing selects the bundle-owned fixture provider. The directive
    // declares a required secret so the vault is actually read at dispatch time. Without a
    // declared secret the post-step-7a dispatcher skips the vault read
    // entirely and a poisoned PATH key in the store never trips.
    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_directive_with_secrets(
        project.path(),
        "test/vault_blocked",
        "noop",
        &["ZEN_API_KEY"],
        &fixture.publisher,
    )
    .expect("plant directive");
    let post_fut = h.post_execute(
        "directive:test/vault_blocked",
        project.path().to_str().unwrap(),
        serde_json::json!({}),
    );
    let (status, body) = tokio::time::timeout(Duration::from_secs(30), post_fut)
        .await
        .expect("/execute timed out")
        .expect("/execute send failed");

    assert!(
        status.is_server_error(),
        "poisoned vault must fail the request (5xx); got status={status} body={body:#}"
    );
    // The caller is told which fault, in fixed text; the key and the store
    // path stay in the node log, so the answer cannot leak them.
    let body_str = body.to_string();
    assert_eq!(body["code"], "vault_store_refused", "{body_str}");
    assert!(
        body_str.contains("vault") && body_str.contains("policy blocks"),
        "5xx response should name the vault and its policy; got: {body_str}"
    );
    assert!(
        !body_str.contains("PATH") && !body_str.contains("/evil"),
        "the answer must not carry the offending key or its value: {body_str}"
    );

    drop(project);
    drop(mock);
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_over_the_entry_limit_answers_the_fixed_line_and_logs_the_cause() {
    // A sealed store over the entry limit is an untyped fault: the answer is
    // the fixed line and the cause is logged.
    let mock = MockProvider::start(vec![MockResponse::Text("ok".into())]).await;
    let mock_url = mock.base_url.clone();

    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        register_mock_provider_bundle(state_path, &mock_url, "ZEN_API_KEY", None, None, fixture)?;
        // Poisoned sealed store: PATH is on the blocked list, but we
        // bypass write-time validation by sealing the plaintext
        // directly. The declared secret is included so the test
        // isolates the blocked-name failure rather than a "missing
        // required" error. (`ZEN_API_KEY` is in the runtime's signed
        // provider-secret allow-list and is not blocked — PATH must be
        // the only key that trips.)
        // More entries than the store allows (1024).
        let mut plaintext = String::from("ZEN_API_KEY = \"ok\"\n");
        for index in 0..1100 {
            plaintext.push_str(&format!("EXTRA_KEY_{index} = \"v\"\n"));
        }
        plant_poisoned_sealed_store(state_path, &plaintext)?;
        Ok(())
    };

    let (h, fixture) = DaemonHarness::start_fast_with(plant, move |cmd| {
        cmd.env(
            "RUST_LOG",
            std::env::var("RUST_LOG")
                .unwrap_or_else(|_| "info,ryeos_directive_runtime=debug,ryeosd=debug".into()),
        );
    })
    .await
    .expect("daemon starts even with poisoned vault — vault is read at request time, not boot");

    // Project routing selects the bundle-owned fixture provider. The directive
    // declares a required secret so the vault is actually read at dispatch time. Without a
    // declared secret the post-step-7a dispatcher skips the vault read
    // entirely and a poisoned PATH key in the store never trips.
    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_directive_with_secrets(
        project.path(),
        "test/vault_blocked",
        "noop",
        &["ZEN_API_KEY"],
        &fixture.publisher,
    )
    .expect("plant directive");
    let post_fut = h.post_execute(
        "directive:test/vault_blocked",
        project.path().to_str().unwrap(),
        serde_json::json!({}),
    );
    let (status, body) = tokio::time::timeout(Duration::from_secs(30), post_fut)
        .await
        .expect("/execute timed out")
        .expect("/execute send failed");

    assert!(
        status.is_server_error(),
        "poisoned vault must fail the request (5xx); got status={status} body={body:#}"
    );
    // A fault no caller can cure answers the fixed `internal` line; the
    // cause, which names the store's size and path, is in the node's log.
    let body_str = body.to_string();
    assert_eq!(body["code"], "internal", "{body_str}");
    assert!(
        !body_str.contains("entries") && !body_str.contains("maximum"),
        "the answer must not carry the cause: {body_str}"
    );
    let log = h.stderr_so_far();
    assert!(
        log.contains("entries; maximum is"),
        "the cause must reach the node log; log tail: {}",
        h.stderr_tail(40)
    );

    drop(project);
    drop(mock);
}

/// POST a validate-only `/execute` for a project directive.
async fn validate_only_directive(
    h: &DaemonHarness,
    item_ref: &str,
    project: &Path,
) -> serde_json::Value {
    let post_fut = h.post_json(
        "/execute",
        serde_json::json!({
            "item_ref": item_ref,
            "ref_bindings": { "model": item_ref },
            "project_path": project,
            "parameters": { "name": "World" },
            "validate_only": true,
            "execution_policy": ryeos_app::execution_policy::ExecutionPolicy::local_live(
                ryeos_app::execution_policy::ExecutionResponse::Wait,
            ),
        }),
    );
    let (status, body) = tokio::time::timeout(Duration::from_secs(30), post_fut)
        .await
        .expect("validate-only /execute timed out")
        .expect("validate-only /execute send failed");
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "validate-only preview should answer; body={body:#}"
    );
    assert_eq!(body.get("validated"), Some(&serde_json::json!(true)));
    body
}

/// A node-space provider file layered over the bundle entry replaces the
/// endpoint, and the validate preview reports the resulting request URL (and
/// both contributing spaces) without calling the provider.
#[tokio::test(flavor = "multi_thread")]
async fn validate_only_preview_reports_node_overridden_endpoint() {
    let env_var = "OPENROUTER_API_KEY";
    let mock = MockProvider::start(vec![MockResponse::Text("ok".into())]).await;
    let mock_url = mock.base_url.clone();

    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        register_mock_provider_bundle(state_path, &mock_url, env_var, None, None, fixture)?;
        // Operator-signed node-space override carrying only the changed keys.
        let dir = state_path.join(".ryeos/config/ryeos-runtime/model-providers");
        std::fs::create_dir_all(&dir)?;
        let body = "category: \"ryeos-runtime/model-providers\"\n\
                    transport:\n  kind: remote_http\n  base_url: \"https://override.example.test/v9/\"\n";
        let signed = lillux::signature::sign_content(body, &fixture.user, "#", None);
        std::fs::write(dir.join("mock.yaml"), signed)?;
        Ok(())
    };

    let (h, fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env_remove(env_var);
    })
    .await
    .expect("start daemon with a node-space provider override");

    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_directive_with_secrets(
        project.path(),
        "test/preview_endpoint",
        "Hello {{ name }}.",
        &[],
        &fixture.publisher,
    )
    .expect("plant directive");

    let body = validate_only_directive(&h, "directive:test/preview_endpoint", project.path()).await;
    assert_eq!(
        body.pointer("/runtime_preparation/runtime_facts/request_url"),
        Some(&serde_json::json!(
            "https://override.example.test/v9/chat/completions"
        )),
        "body={body:#}"
    );
    assert_eq!(
        body.pointer("/runtime_preparation/runtime_facts/provider_id"),
        Some(&serde_json::json!("mock")),
        "body={body:#}"
    );
    let sources = body
        .pointer("/runtime_preparation/runtime_facts/config_sources")
        .and_then(|v| v.as_array())
        .expect("config_sources fact");
    assert!(
        sources
            .iter()
            .any(|s| s.as_str().is_some_and(|s| s.starts_with("node"))),
        "node-space contributor must be reported; body={body:#}"
    );
    assert!(
        !body.to_string().contains(&mock_url),
        "the overridden bundle URL must not be reported; body={body:#}"
    );
    assert_eq!(
        mock.captured_headers().await.len(),
        0,
        "validation must not call the provider"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn validate_only_preview_sees_vault_secret() {
    // The preview asks the vault for the declared names only. A secret sealed
    // in the vault reads as present and leaves admission ready; a declared name
    // the vault lacks is reported by name and holds admission back. The mock
    // provider is never called: validation launches nothing.
    let present = "OPENROUTER_API_KEY";
    let absent = "DEEPSEEK_API_KEY";
    let secret = "sk-preview-present-0badc0de0badc0de";

    let mock = MockProvider::start(vec![MockResponse::Text("ok".into())]).await;
    let mock_url = mock.base_url.clone();

    let plant = |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
        register_workflow_bundles(state_path, fixture)?;
        register_mock_provider_bundle(state_path, &mock_url, present, None, None, fixture)?;
        let mut secrets = std::collections::HashMap::new();
        secrets.insert(present.to_string(), secret.to_string());
        plant_sealed_vault_secrets(state_path, &secrets)?;
        Ok(())
    };

    let (h, fixture) = DaemonHarness::start_fast_with(plant, |cmd| {
        cmd.env_remove(present);
        cmd.env_remove(absent);
    })
    .await
    .expect("start daemon with one vault-backed secret");

    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_directive_with_secrets(
        project.path(),
        "test/preview_present",
        "Hello {{ name }}.",
        &[present],
        &fixture.publisher,
    )
    .expect("plant present directive");
    plant_directive_with_secrets(
        project.path(),
        "test/preview_missing",
        "Hello {{ name }}.",
        &[present, absent],
        &fixture.publisher,
    )
    .expect("plant missing directive");

    let ready = validate_only_directive(&h, "directive:test/preview_present", project.path()).await;
    assert_eq!(
        ready.pointer("/runtime_preparation/credential_readiness"),
        Some(&serde_json::json!({ "status": "present", "required_count": 1 })),
        "body={ready:#}"
    );
    assert_eq!(
        ready.get("admission_ready"),
        Some(&serde_json::json!(true)),
        "a vault-present secret must not hold admission back; body={ready:#}"
    );
    assert!(
        !ready.to_string().contains(secret),
        "the preview must never carry a secret value; body={ready:#}"
    );

    let missing =
        validate_only_directive(&h, "directive:test/preview_missing", project.path()).await;
    assert_eq!(
        missing.pointer("/runtime_preparation/credential_readiness"),
        Some(&serde_json::json!({
            "status": "missing",
            "required_count": 2,
            "missing": [absent],
        })),
        "body={missing:#}"
    );
    assert_eq!(
        missing.get("admission_ready"),
        Some(&serde_json::json!(false)),
        "body={missing:#}"
    );
    assert!(
        !missing.to_string().contains(secret),
        "the preview must never carry a secret value; body={missing:#}"
    );

    assert!(
        mock.captured_headers().await.is_empty(),
        "validate-only must not reach the provider"
    );
    drop(project);
    drop(mock);
}

#[tokio::test(flavor = "multi_thread")]
async fn operator_vault_is_refused_without_capability_and_still_reaches_the_operator() {
    // A caller holding execute rights on every item and live project write,
    // but not the operator-vault capability, asks for the standard local-live
    // policy, whose project overlay includes the operator vault. The daemon
    // refuses it with the typed error before any launch, so no thread exists
    // and the provider is never contacted with the vault secret. The
    // configured operator (bootstrap `*`) then runs the same directive and the
    // secret reaches the provider.
    use ryeos_app::execution_policy::{
        ExecutionPolicy, ExecutionResponse, LIVE_PROJECT_WRITE_CAPABILITY,
        OPERATOR_VAULT_CAPABILITY,
    };

    let env_var = "ZEN_API_KEY";
    let secret = "sk-operator-vault-gate-0ddba11c0ffee";
    let item_ref = "directive:test/operator_vault_gate";
    let caller = Ed25519SigningKey::from_seed(&[0x5a_u8; 32]);
    let caller_for_plant = caller.clone();

    let mock = MockProvider::start(vec![MockResponse::Text("ok".into())]).await;
    let mock_url = mock.base_url.clone();

    let plant =
        move |state_path: &Path, _user: &Path, fixture: &FastFixture| -> anyhow::Result<()> {
            register_workflow_bundles(state_path, fixture)?;
            register_mock_provider_bundle(state_path, &mock_url, env_var, None, None, fixture)?;
            let mut secrets = std::collections::HashMap::new();
            secrets.insert(env_var.to_owned(), secret.to_owned());
            plant_sealed_vault_secrets(state_path, &secrets)?;
            common::fast_fixture::write_authorized_key_with_scopes(
                state_path,
                &caller_for_plant,
                &fixture.node,
                &["ryeos.execute.*", LIVE_PROJECT_WRITE_CAPABILITY],
            )
        };
    let (h, fixture) = DaemonHarness::start_fast_with(plant, |_| {})
        .await
        .expect("start daemon with a vault secret and a caller without operator-vault authority");

    let project = tempfile::tempdir().expect("project tempdir");
    plant_model_routing(project.path(), &fixture.publisher).expect("plant routing");
    plant_directive_with_secrets(
        project.path(),
        "test/operator_vault_gate",
        "Hello {{ name }}.",
        &[env_var],
        &fixture.publisher,
    )
    .expect("plant directive");

    let body = serde_json::json!({
        "item_ref": item_ref,
        "ref_bindings": {"model": item_ref},
        "project_path": project.path().to_str().unwrap(),
        "parameters": {"name": "World"},
        "execution_policy": ExecutionPolicy::local_live(ExecutionResponse::Wait),
    });
    let body_bytes = serde_json::to_vec(&body).unwrap();
    let node_key = h.node_key.as_ref().expect("fast fixture node key");
    let mut request = reqwest::Client::new()
        .post(format!("http://{}/execute", h.bind))
        .header("content-type", "application/json")
        .body(body_bytes.clone());
    for (name, value) in
        common::build_signed_headers_for_bytes(&caller, node_key, "POST", "/execute", &body_bytes)
    {
        request = request.header(name, value);
    }
    let response = tokio::time::timeout(Duration::from_secs(30), request.send())
        .await
        .expect("refused /execute timed out")
        .expect("refused /execute send failed");
    let status = response.status();
    let recorded_thread = response.headers().get("x-ryeos-thread-id").cloned();
    let refused: serde_json::Value = response.json().await.unwrap_or_default();
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "a caller without the operator-vault capability must be refused: {refused:#}"
    );
    assert_eq!(
        refused["error_code"], "operator_vault_capability_required",
        "the refusal must be the typed operator-vault error: {refused:#}"
    );
    assert_eq!(refused["required_capability"], OPERATOR_VAULT_CAPABILITY);
    assert!(
        refused.get("thread_id").is_none() && recorded_thread.is_none(),
        "the refusal precedes any launch: {refused:#}"
    );
    assert!(
        mock.captured_headers().await.is_empty(),
        "a refused caller must never reach the provider with the operator's secret"
    );

    // The configured operator still receives its own vault secret.
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(30),
        h.post_execute(
            item_ref,
            project.path().to_str().unwrap(),
            serde_json::json!({"name": "World"}),
        ),
    )
    .await
    .expect("operator /execute timed out")
    .expect("operator /execute send failed");
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the configured operator's run must be unaffected: {body:#}"
    );
    let captured = mock.captured_headers().await;
    let headers = captured
        .first()
        .expect("the operator's run must reach the provider");
    assert_eq!(
        headers.get("authorization"),
        Some(&format!("Bearer {secret}")),
        "the operator vault secret must reach the provider for the operator: {headers:#?}"
    );

    drop(project);
    drop(mock);
}
