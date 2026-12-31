//! Support for the end-to-end proof that every shipped profile selecting
//! isolation `mode: disabled` launches without running a command by its
//! path. The profiles are the files that
//! `git grep -ln 'mode: disabled' -- bundles/.ryeos/node/init/profiles`
//! lists, read here from the same directory with the same match. Each one
//! starts a node under a host class whose mode is disabled and runs four
//! launches through `/execute`, three that must run and one that must be
//! refused:
//!
//! * a Python tool on the core script runtime, whose script is verified code;
//! * a tool whose command is spelled on the system runtime surface
//!   (`/bin/echo`), which runs from its resolved file;
//! * a tool whose command is the project's own program, which must run from
//!   a sealed copy: the program prints the path it started from, and that is
//!   an anonymous descriptor, never the project's file;
//! * a tool on a project program larger than the profile's per-file limit,
//!   which cannot be pinned and must be refused before it starts.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use lillux::crypto::Ed25519SigningKey;
use ryeosd::test_support::DaemonHarness;
use ryeosd::test_support::fast_fixture::FastFixture;
use serde_json::Value;

const PROFILES: &str = "bundles/.ryeos/node/init/profiles";

/// The order a host class is chosen in when a profile disables several.
const CLASS_PREFERENCE: &[&str] = &["local_unconfined", "hosted", "local"];

const VERIFIED_TOOL: &str = r#"#!/usr/bin/env python3
# ryeos-tool:
#   category: "offprofile"
#   version: "1.0.0"
#   executor_id: "tool:ryeos/core/runtimes/python/script"
#   execution_protocol: "protocol:ryeos/core/tool_callback"
#   description: "prints a marker from verified code"

import json
print(json.dumps({"marker": "verified-launch-ran"}))
"#;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("workspace root")
}

/// Every profile file that selects the disabled mode, with the host class
/// the node is started under, sorted by name.
pub fn disabled_profiles() -> Vec<(String, String)> {
    let dir = workspace_root().join(PROFILES);
    let mut profiles = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("read profiles") {
        let path = entry.expect("profile entry").path();
        if path.extension().is_none_or(|ext| ext != "yaml") {
            continue;
        }
        let raw = std::fs::read_to_string(&path).expect("read profile");
        if !raw.contains("mode: disabled") {
            continue;
        }
        let document: Value = serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))
            .expect("parse profile");
        let classes = host_classes(&document)
            .unwrap_or_else(|| panic!("{} has no host_classes table", path.display()));
        let class = CLASS_PREFERENCE
            .iter()
            .find(|class| {
                classes
                    .get(**class)
                    .and_then(|policy| policy.get("mode"))
                    .and_then(Value::as_str)
                    == Some("disabled")
            })
            .unwrap_or_else(|| {
                panic!(
                    "{} selects mode: disabled under no host class this test starts",
                    path.display()
                )
            });
        let name = path
            .file_stem()
            .expect("profile stem")
            .to_string_lossy()
            .into_owned();
        profiles.push((name, (*class).to_owned()));
    }
    profiles.sort();
    profiles
}

fn host_classes(document: &Value) -> Option<&serde_json::Map<String, Value>> {
    match document {
        Value::Object(map) => map
            .get("host_classes")
            .and_then(Value::as_object)
            .or_else(|| map.values().find_map(host_classes)),
        Value::Array(items) => items.iter().find_map(host_classes),
        _ => None,
    }
}

fn plant(project: &Path, name: &str, body: &str, signer: &Ed25519SigningKey) {
    let dir = project.join(".ryeos/tools/offprofile");
    std::fs::create_dir_all(&dir).expect("create tools dir");
    std::fs::write(
        dir.join(name),
        lillux::signature::sign_content(body, signer, "#", None),
    )
    .expect("write tool");
}

fn command_tool(command: &Path, args: &[&str]) -> String {
    let args = args
        .iter()
        .map(|arg| format!("\"{arg}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "category: offprofile\nversion: \"1.0.0\"\nexecutor_id: \"@subprocess\"\nexecution_protocol: \"protocol:ryeos/core/opaque\"\nconfig:\n  command: {}\n  args: [{args}]\n  timeout_secs: 30\n",
        command.display()
    )
}

fn project(h: &DaemonHarness, fixture: &FastFixture, profile: &str) -> PathBuf {
    let project = h.user_space.path().join(format!("offprofile-{profile}"));
    std::fs::create_dir_all(project.join(".ryeos")).expect("create project");
    std::fs::write(
        project.join(".ryeos/manifest.source.yaml"),
        format!("name: offprofile-{profile}\nversion: \"0.1.0\"\n"),
    )
    .expect("write manifest");
    let project = project.canonicalize().expect("canonical project");

    plant(&project, "verified.py", VERIFIED_TOOL, &fixture.user);
    plant(
        &project,
        "surface.yaml",
        &command_tool(Path::new("/bin/echo"), &["surface-launch-ran"]),
        &fixture.user,
    );
    let program = project.join("bin/own-program");
    std::fs::create_dir_all(program.parent().expect("bin dir")).expect("create bin dir");
    // The program prints the path it was started from: a sealed copy is an
    // anonymous descriptor, never the project's file.
    std::fs::write(
        &program,
        "#!/bin/sh\necho \"sealed-launch-ran from=$0 end\"\n",
    )
    .expect("write program");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
        .expect("make program executable");
    plant(
        &project,
        "sealed.yaml",
        &command_tool(&program, &[]),
        &fixture.user,
    );
    // A program larger than the profile's per-file limit cannot be pinned,
    // so it must never start. The file is sparse: its size is checked before
    // any byte is read.
    let oversized = project.join("bin/oversized-program");
    let file = std::fs::File::create(&oversized).expect("create oversized program");
    std::io::Write::write_all(&mut &file, b"#!/bin/sh\necho oversized-launch-ran\n")
        .expect("write oversized program");
    file.set_len(file_limit(profile) + 1)
        .expect("grow oversized program");
    std::fs::set_permissions(&oversized, std::fs::Permissions::from_mode(0o755))
        .expect("make oversized program executable");
    plant(
        &project,
        "oversized.yaml",
        &command_tool(&oversized, &[]),
        &fixture.user,
    );
    project
}

/// The per-file limit the profile's isolation policy states: the field the
/// node loads as `inspection.limits.verified_artifact_file_bytes`, which both
/// the plan-time command capture and the disabled launch branch read.
fn file_limit(profile: &str) -> u64 {
    let path = workspace_root()
        .join(PROFILES)
        .join(format!("{profile}.yaml"));
    let raw = std::fs::read_to_string(&path).expect("read profile");
    let document: Value = serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))
        .expect("parse profile");
    document
        .pointer("/policies/isolation/policy/limits/verified_artifact_file_bytes")
        .and_then(Value::as_u64)
        .unwrap_or_else(|| {
            panic!(
                "{} states no policies.isolation.policy.limits.verified_artifact_file_bytes",
                path.display()
            )
        })
}

/// A launch that must be refused before it starts, as a launch policy
/// refusal carrying `code`.
async fn refused(
    h: &DaemonHarness,
    project: &Path,
    item_ref: &str,
    marker: &str,
    code: &str,
) -> Result<(), String> {
    let (status, body) = h
        .post_execute(
            item_ref,
            project.to_str().expect("utf-8 path"),
            serde_json::json!({}),
        )
        .await
        .map_err(|error| format!("{item_ref}: post /execute: {error:#}"))?;
    if status != reqwest::StatusCode::FORBIDDEN
        || body.get("code").and_then(Value::as_str) != Some(code)
        || body.to_string().contains(marker)
    {
        // A run that failed instead says why only in its thread's
        // diagnostics: name them, so the failure shows its cause.
        let diagnostics = match body.pointer("/details/thread_id").and_then(Value::as_str) {
            Some(thread_id) => h
                .post_execute(
                    "service:threads/diagnostics",
                    ".",
                    serde_json::json!({ "thread_id": thread_id }),
                )
                .await
                .map_or_else(
                    |error| format!("{error:#}"),
                    |(_, answer)| answer.to_string(),
                ),
            None => "no thread".to_owned(),
        };
        return Err(format!(
            "{item_ref} was not refused 403 {code}: {status}: {body}; diagnostics: {diagnostics}"
        ));
    }
    Ok(())
}

async fn run(
    h: &DaemonHarness,
    project: &Path,
    item_ref: &str,
    marker: &str,
) -> Result<String, String> {
    let (status, body) = h
        .post_execute(
            item_ref,
            project.to_str().expect("utf-8 path"),
            serde_json::json!({}),
        )
        .await
        .map_err(|error| format!("{item_ref}: post /execute: {error:#}"))?;
    if !status.is_success() || !body.to_string().contains(marker) {
        return Err(format!("{item_ref}: {status}: {body}"));
    }
    Ok(body.to_string())
}

/// The path the project's own program reports it ran from.
fn reported_origin(body: &str) -> Option<&str> {
    let start = body.find("sealed-launch-ran from=")? + "sealed-launch-ran from=".len();
    let rest = &body[start..];
    Some(&rest[..rest.find(" end")?])
}

pub async fn prove(profile: &'static str, class: &'static str) -> Result<(), String> {
    let (h, fixture) =
        DaemonHarness::start_fast_authored_with(profile, class, |_, _, _| Ok(()), |_| {})
            .await
            .map_err(|error| format!("start under {class}: {error:#}"))?;
    let project = project(&h, &fixture, profile);
    run(
        &h,
        &project,
        "tool:offprofile/verified",
        "verified-launch-ran",
    )
    .await?;
    run(
        &h,
        &project,
        "tool:offprofile/surface",
        "surface-launch-ran",
    )
    .await?;
    refused(
        &h,
        &project,
        "tool:offprofile/oversized",
        "oversized-launch-ran",
        "command_capture_read_failed",
    )
    .await?;
    let body = run(&h, &project, "tool:offprofile/sealed", "sealed-launch-ran").await?;
    let program = project.join("bin/own-program");
    match reported_origin(&body) {
        Some(origin)
            if Path::new(origin) != program
                && (origin.starts_with("/dev/fd/") || origin.starts_with("/proc/self/fd/")) =>
        {
            Ok(())
        }
        origin => Err(format!(
            "the project's program ran from {origin:?}, not from a sealed copy (its file is {}): {body}",
            program.display()
        )),
    }
}

/// The bundles a profile selects: its `exact_bundles`.
pub fn profile_bundles(profile: &str) -> Vec<String> {
    let path = workspace_root()
        .join(PROFILES)
        .join(format!("{profile}.yaml"));
    let raw = std::fs::read_to_string(&path).expect("read profile");
    let document: Value = serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))
        .expect("parse profile");
    document["exact_bundles"]
        .as_array()
        .unwrap_or_else(|| panic!("{} has no exact_bundles", path.display()))
        .iter()
        .map(|name| name.as_str().expect("bundle name").to_owned())
        .collect()
}

/// The bundles a bundle set prepares, as `scripts/pkg/bundle-sets.sh` names
/// them.
pub fn bundle_set(set: &str) -> Vec<String> {
    let script = workspace_root().join("scripts/pkg/bundle-sets.sh");
    let output = std::process::Command::new("bash")
        .arg("-c")
        .arg("source \"$1\" && ryeos_bundle_set_names \"$2\"")
        .arg("bash")
        .arg(&script)
        .arg(set)
        .output()
        .expect("run bundle-sets.sh");
    assert!(output.status.success(), "bundle set {set} is not defined");
    String::from_utf8(output.stdout)
        .expect("utf-8 bundle names")
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The set that proves a profile: the development set (the daemon suite's
/// own) when it holds every bundle the profile selects, else the first of
/// `ROUTED_SETS` that does.
pub fn proving_set(profile: &str) -> Option<&'static str> {
    let bundles = profile_bundles(profile);
    std::iter::once("development")
        .chain(ROUTED_SETS.iter().copied())
        .find(|set| {
            let names = bundle_set(set);
            bundles.iter().all(|bundle| names.contains(bundle))
        })
}

/// [`disabled_profiles`], read once per test binary. The harness names a
/// profile and host class for the life of the process.
static DISABLED_PROFILES: std::sync::LazyLock<Vec<(String, String)>> =
    std::sync::LazyLock::new(disabled_profiles);

/// The bundle sets a routed binary of this proof runs under, besides the
/// daemon suite's development set.
pub const ROUTED_SETS: &[&str] = &["bundle-source", "local-inference"];

/// Start a node for every disabled profile that `set` proves and run its
/// four launches; fails naming every profile that did not.
pub async fn prove_set(set: &str) {
    let mut proved = 0;
    let mut failures = Vec::new();
    for (profile, class) in DISABLED_PROFILES.iter() {
        if proving_set(profile) != Some(set) {
            continue;
        }
        proved += 1;
        let (profile, class) = (profile.as_str(), class.as_str());
        if let Err(failure) = prove(profile, class).await {
            failures.push(format!("{profile} ({class}): {failure}"));
        }
    }
    assert!(
        proved > 0,
        "no disabled profile is proved under the {set} set"
    );
    assert!(
        failures.is_empty(),
        "profiles that failed:\n{}",
        failures.join("\n")
    );
}
