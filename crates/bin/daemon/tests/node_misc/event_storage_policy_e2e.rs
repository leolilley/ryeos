//! The `event_storage` node-policy section, end to end through a node.
//!
//! A node whose policy generation predates the section does not start: the
//! daemon names the missing section and the replacement that cures it, and
//! never falls back to a code mapping. The stopped-node
//! `ryeos node reset policy-generation` takes the section from the release's
//! profile, after which the node starts.

use ryeosd::test_support as common;

use std::ffi::OsStr;
use std::process::Stdio;

use anyhow::{Context, Result};

use common::{DaemonHarness, ryeos_binary};

/// Run one stopped-node `ryeos` command against the harness node, requiring
/// success, and return its stdout.
async fn ryeos_offline(h: &DaemonHarness, args: &[&OsStr]) -> Result<String> {
    let output = tokio::process::Command::new(ryeos_binary())
        .args(args)
        .env("RYEOS_APP_ROOT", &h.state_path)
        .env("HOME", h.user_space.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await
        .with_context(|| format!("spawn ryeos {args:?}"))?;
    anyhow::ensure!(
        output.status.success(),
        "ryeos {args:?} exited {}; stdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The fast fixture pins its signers with placeholder event digests and no
/// key-event chain. A policy-generation replacement re-opens the node-signed
/// registry and cross-checks every record against the chain, so give the
/// stopped node the real thing: the same records, written through the
/// registry's own writer.
fn give_the_signer_registry_its_event_chain(
    state_path: &std::path::Path,
    node: &lillux::crypto::Ed25519SigningKey,
    operator_fp: &str,
) -> Result<()> {
    let directory = ryeos_engine::trust::signers_dir(state_path);
    let mut signers = Vec::new();
    for entry in std::fs::read_dir(&directory).context("read the signer registry")? {
        let path = entry?.path();
        let text = std::fs::read_to_string(&path)?;
        let record: ryeos_engine::trust::SignerRecord =
            serde_yaml::from_str(&lillux::signature::strip_signature_lines(&text))
                .with_context(|| format!("parse {}", path.display()))?;
        let key = record
            .verifying_key()
            .map_err(|error| anyhow::anyhow!("{}: {error}", path.display()))?;
        signers.push((key, record.label, record.role, record.scope));
        std::fs::remove_file(&path)?;
    }
    let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(state_path),
    )?;
    ryeos_node::trust_registry::record_init_signers(
        state_path,
        &lock,
        &ryeos_node::trust_registry::Actor {
            node_key: node,
            operator: operator_fp,
            request_digest: &lillux::sha256_hex(b"event-storage-policy-e2e/signer-chain"),
        },
        &signers,
    )?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_without_event_storage_refuses_to_start_until_the_policy_reset() -> Result<()> {
    common::require_bundles_prepared(&["core"])?;
    let (mut h, fixture) = DaemonHarness::start_fast_core_only_with(|state_path, _, _| {
        // A node initialized by `ryeos init` holds its genesis in the
        // authority log, which the replacement's init judges against.
        common::fast_fixture::log_genesis_for_operator(state_path)
    })
    .await?;
    h.stop_gracefully().await?;
    give_the_signer_registry_its_event_chain(
        &h.state_path,
        &common::fast_fixture::node_signing_key(),
        &fixture.user_fp(),
    )?;

    // The generation as a node initialized before this release holds it:
    // every other section, signed, and no event_storage member.
    let section = h.state_path.join(".ryeos/node/policies/event_storage.yaml");
    anyhow::ensure!(
        section.is_file(),
        "a node initialized from the shipped profile holds event_storage"
    );
    std::fs::remove_file(&section).context("remove the event_storage member")?;

    let refusal = format!(
        "{:#}",
        h.respawn_with(|_| {})
            .await
            .expect_err("a generation without event_storage must not start")
    );
    anyhow::ensure!(
        refusal.contains("`event_storage`")
            && refusal.contains("ryeos node reset policy-generation"),
        "the refusal must name the missing section and its cure:\n{refusal}"
    );

    // The cure, exactly as an operator runs it: the profile source of this
    // release (narrowed as the fixture narrows its node), the node's host
    // class, and the new section named for the profile's body.
    let authored = tempfile::tempdir().context("create the profile source root")?;
    common::fast_fixture::author_direct_host_profile_source(
        &common::workspace_root().join("bundles"),
        "core",
        authored.path(),
    )?;
    let substrate: serde_json::Value = serde_json::from_slice(&std::fs::read(
        h.state_path.join(".ryeos/node/substrate-identity.json"),
    )?)?;
    let host_class = substrate["host_class"]
        .as_str()
        .context("the node's substrate identity records no host class")?
        .to_owned();
    // The fast fixture records no verified initialization completion, so the
    // image digest cannot be defaulted from it; name it as the operator would.
    let image_digest = substrate["image_digest"]
        .as_str()
        .context("the node's substrate identity records no image digest")?
        .to_owned();
    ryeos_offline(
        &h,
        &[
            OsStr::new("node"),
            OsStr::new("reset"),
            OsStr::new("policy-generation"),
            OsStr::new("--node-profile"),
            OsStr::new("core"),
            OsStr::new("--host-class"),
            OsStr::new(&host_class),
            OsStr::new("--substrate-image-digest"),
            OsStr::new(&image_digest),
            OsStr::new("--source"),
            authored.path().as_os_str(),
            OsStr::new("--app-root"),
            h.state_path.as_os_str(),
            OsStr::new("--reset-section"),
            OsStr::new("event_storage"),
            OsStr::new("--confirm"),
        ],
    )
    .await?;
    anyhow::ensure!(
        section.is_file(),
        "the replacement must publish the event_storage member"
    );

    h.respawn_with(|_| {}).await?;
    Ok(())
}

/// The command a stale-schema refusal prints: the text between the backticks
/// that starts `ryeos node reset policy-generation`, split as a shell would
/// for these plain arguments, with the placeholders the node could not fill
/// replaced.
fn printed_cure(refusal: &str, profile: &str, host_class: &str) -> Result<Vec<String>> {
    let start = refusal
        .find("`ryeos node reset policy-generation")
        .context("the refusal prints no reset command")?
        + 1;
    let end = refusal[start..]
        .find('`')
        .context("the printed command is not closed")?;
    Ok(refusal[start..start + end]
        .split_whitespace()
        .skip(1)
        .map(|token| match token {
            "<profile>" => profile.to_owned(),
            "<host-class>" => host_class.to_owned(),
            other => other.to_owned(),
        })
        .collect())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_whose_command_registration_is_at_the_old_schema_is_cured_by_the_command_it_prints()
-> Result<()> {
    common::require_bundles_prepared(&["core"])?;
    let (mut h, fixture) = DaemonHarness::start_fast_core_only_with(|state_path, _, _| {
        // A node initialized by `ryeos init` holds its genesis in the
        // authority log, which the replacement's init judges against.
        common::fast_fixture::log_genesis_for_operator(state_path)
    })
    .await?;
    h.stop_gracefully().await?;
    give_the_signer_registry_its_event_chain(
        &h.state_path,
        &common::fast_fixture::node_signing_key(),
        &fixture.user_fp(),
    )?;

    // The member as a node initialized before the schema move holds it: the
    // old schema number and the per-bundle capability list, node-signed.
    let section = h
        .state_path
        .join(".ryeos/node/policies/command_registration.yaml");
    let raw = std::fs::read_to_string(&section).context("read command_registration")?;
    let mut body: serde_json::Value =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))?;
    body["schema"] = serde_json::json!(1);
    body["bundle_source_caps"] = serde_json::json!({"core": []});
    std::fs::write(
        &section,
        lillux::signature::sign_content_at(
            &serde_yaml::to_string(&body)?,
            &common::fast_fixture::node_signing_key(),
            "#",
            None,
            common::fast_fixture::FAST_FIXTURE_TIME,
        ),
    )?;

    let refusal = format!(
        "{:#}",
        h.respawn_with(|_| {})
            .await
            .expect_err("a schema-1 command_registration must not start")
    );
    anyhow::ensure!(
        refusal.contains("`command_registration` section at schema 1")
            && refusal.contains("requires schema 2")
            && refusal.contains("then run `ryeos init`"),
        "the refusal must name the stale section, both schemas and the init that follows:\n{refusal}"
    );

    // The cure exactly as printed, with only what the fixture's node must
    // name added: the profile source, the image digest and the app root.
    let substrate: serde_json::Value = serde_json::from_slice(&std::fs::read(
        h.state_path.join(".ryeos/node/substrate-identity.json"),
    )?)?;
    let host_class = substrate["host_class"]
        .as_str()
        .context("the node's substrate identity records no host class")?
        .to_owned();
    let image_digest = substrate["image_digest"]
        .as_str()
        .context("the node's substrate identity records no image digest")?
        .to_owned();
    let authored = tempfile::tempdir().context("create the profile source root")?;
    common::fast_fixture::author_direct_host_profile_source(
        &common::workspace_root().join("bundles"),
        "core",
        authored.path(),
    )?;
    let mut command: Vec<std::ffi::OsString> = printed_cure(&refusal, "core", &host_class)?
        .into_iter()
        .map(Into::into)
        .collect();
    command.extend([
        "--substrate-image-digest".into(),
        image_digest.into(),
        "--source".into(),
        authored.path().into(),
        "--app-root".into(),
        h.state_path.clone().into(),
    ]);
    let args: Vec<&OsStr> = command.iter().map(|arg| arg.as_os_str()).collect();
    ryeos_offline(&h, &args).await?;

    let raw = std::fs::read_to_string(&section)?;
    let stored: serde_json::Value =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))?;
    anyhow::ensure!(
        stored["schema"] == 2 && stored.get("bundle_source_caps").is_none(),
        "the replacement must publish the current command_registration: {stored}"
    );
    h.respawn_with(|_| {}).await?;
    Ok(())
}

// Probe: a gate runs this file to see whether its two refusal tests still reach
// their refusal on a node whose authority log records the policy files.
