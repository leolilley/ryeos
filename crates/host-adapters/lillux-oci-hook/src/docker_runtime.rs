//! Explicit Docker runtime adapter. Docker/containerd retains lifecycle ownership;
//! this adapter attaches the installed host hooks and then replaces itself with
//! the administrator-selected runc executable. It never creates a delegation.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

const MAX_SPEC_BYTES: u64 = 1_048_576;

const USAGE: &str = "usage: ryeos-lillux-oci-hook docker-runtime --runc /absolute/path/runc --runc-sha256 sha256:<64 hex> -- <runc arguments>";

/// The installed arguments before `--`: the delegated runtime and its pinned
/// digest. An install without the digest is refused, never run unpinned.
struct Installed<'a> {
    runtime: &'a Path,
    digest: &'a str,
    delegated: &'a [OsString],
}

fn parse_installed(arguments: &[OsString]) -> Result<Installed<'_>> {
    if arguments.first().is_none_or(|flag| flag != "--runc") || arguments.len() < 3 {
        bail!(USAGE);
    }
    if arguments[2] == "--" {
        bail!(
            "{}: the installed hook names no digest for its runtime; install it again with the installer",
            lillux::program_pin::ProgramPinRefusal::PinMissing.code()
        );
    }
    if arguments[2] != "--runc-sha256" || arguments.len() < 6 || arguments[4] != "--" {
        bail!(USAGE);
    }
    Ok(Installed {
        runtime: Path::new(&arguments[1]),
        digest: arguments[3]
            .to_str()
            .context("runtime digest is not UTF-8")?,
        delegated: &arguments[5..],
    })
}

pub(super) fn run(arguments: Vec<OsString>) -> Result<()> {
    let installed = parse_installed(&arguments)?;
    let runtime = open_pinned_runtime(installed.runtime, installed.digest)?;
    let hook = std::env::current_exe()?;
    if installed.runtime == hook {
        bail!("Docker runtime delegate cannot be the hook executable");
    }
    let delegated: Vec<String> = installed
        .delegated
        .iter()
        .map(|value| {
            value
                .to_str()
                .map(str::to_owned)
                .context("runtime argument is not UTF-8")
        })
        .collect::<Result<_>>()?;
    if let Some(bundle) = creation_bundle(&delegated)? {
        install_hooks(&bundle, &hook)?;
    }
    // The runtime starts from the open file the digest was checked on, so a
    // swap of the path after the check cannot change what runs.
    Err(start_held(runtime, installed.runtime, installed.delegated)
        .context("execute installed runc"))
}

/// Replace this process with the checked file: the command is built on the
/// held descriptor's path, Lillux keeps the descriptor open across the start,
/// and the process is replaced through Lillux. Returns only the failure.
fn start_held(
    file: lillux::PinnedRegularFile,
    argv0: &Path,
    arguments: &[OsString],
) -> anyhow::Error {
    let held = match file.into_inherited_descriptor_path() {
        Ok(held) => held,
        Err(error) => return error.context("hold the checked runtime"),
    };
    let mut command = std::process::Command::new(held.path());
    command.arg0(argv0).args(arguments);
    if let Err(error) = lillux::configure_inherited_descriptor_authorities(
        &mut command,
        std::slice::from_ref(&held),
    ) {
        return anyhow::anyhow!("retain the checked runtime: {error}");
    }
    anyhow::Error::new(lillux::replace_current_process(&mut command))
}

fn open_pinned_runtime(path: &Path, digest: &str) -> Result<lillux::PinnedRegularFile> {
    if !path.is_absolute() {
        bail!("runtime executable must be absolute");
    }
    let directory = lillux::PinnedDirectory::open_owned_hierarchy(
        path.parent().context("runtime has no parent")?,
        0,
    )?
    .context("runtime executable parent is absent")?;
    let file = directory
        .open_pinned_regular(path.file_name().context("runtime has no filename")?, false)?
        .context("runtime executable is absent")?;
    file.require_owner(0)?;
    file.require_executable()?;
    check_runtime_digest(&file, digest)?;
    Ok(file)
}

fn check_runtime_digest(file: &lillux::PinnedRegularFile, digest: &str) -> Result<()> {
    lillux::program_pin::require_program_digest(file, Some(digest))?;
    Ok(())
}

/// Parse only the runc command boundary, not arbitrary occurrences of `create`
/// in log paths or container names. Unknown global options fail closed so a new
/// runc CLI cannot accidentally bypass creation interception.
fn creation_bundle(arguments: &[String]) -> Result<Option<PathBuf>> {
    let mut index = 0;
    while let Some(argument) = arguments.get(index) {
        let (flag, inline) = argument
            .split_once('=')
            .map_or((argument.as_str(), None), |(a, b)| (a, Some(b)));
        match flag {
            "--root" | "--log" | "--log-format" | "--rootless" => {
                if inline.is_none() {
                    index += 1;
                    arguments
                        .get(index)
                        .context("missing runc global option value")?;
                }
            }
            "--debug" | "--systemd-cgroup" if inline.is_none() => {}
            "--version" | "-v" | "--help" | "-h" if inline.is_none() => return Ok(None),
            _ if argument.starts_with('-') => bail!("unsupported runc global option: {argument}"),
            _ => break,
        }
        index += 1;
    }
    let command = arguments.get(index).context("missing runc command")?;
    match command.as_str() {
        "restore" | "checkpoint" | "run" => bail!(
            "contained Docker runtime supports create/start lifecycle only; {command} is unsupported"
        ),
        "create" => {}
        "start" | "delete" | "kill" | "state" | "exec" | "list" | "ps" | "events" | "pause"
        | "resume" | "update" | "features" | "help" => return Ok(None),
        _ => bail!("unsupported runc command: {command}"),
    }
    let mut bundle = None;
    let mut container = None;
    index += 1;
    while let Some(argument) = arguments.get(index) {
        let (flag, inline) = argument
            .split_once('=')
            .map_or((argument.as_str(), None), |(a, b)| (a, Some(b)));
        match flag {
            "--bundle" | "-b" | "--console-socket" | "--pid-file" | "--preserve-fds" => {
                let value = match inline {
                    Some(value) => value,
                    None => {
                        index += 1;
                        arguments
                            .get(index)
                            .context("missing runc create option value")?
                    }
                };
                if matches!(flag, "--bundle" | "-b") {
                    if bundle.is_some() {
                        bail!("duplicate OCI bundle argument");
                    }
                    bundle = Some(PathBuf::from(value));
                }
            }
            "--no-pivot" | "--no-new-keyring" if inline.is_none() => {}
            _ if argument.starts_with('-') => bail!("unsupported runc create option: {argument}"),
            _ => {
                if container.replace(argument).is_some() {
                    bail!("multiple runc container IDs");
                }
            }
        }
        index += 1;
    }
    container.context("missing container ID")?;
    let bundle = bundle.context("contained runtime requires an explicit absolute OCI bundle")?;
    if !bundle.is_absolute() {
        bail!("OCI bundle must be absolute");
    }
    Ok(Some(bundle))
}

fn install_hooks(bundle: &Path, executable: &Path) -> Result<()> {
    let directory = lillux::PinnedDirectory::open_owned_hierarchy(bundle, 0)?
        .context("administrator-owned OCI bundle is absent")?;
    let file = directory
        .open_pinned_regular("config.json".as_ref(), false)?
        .context("OCI bundle config is absent")?;
    file.require_owner(0)?;
    let observation = file.observation()?;
    let mut spec: Value =
        serde_json::from_slice(&file.read_stable_bounded(&observation, MAX_SPEC_BYTES)?)?;
    attach_hooks(&mut spec, executable)?;
    directory.atomic_write_pinned_if_same(
        "config.json".as_ref(),
        Some(&file),
        &serde_json::to_vec(&spec)?,
        0o600,
        crate::OCI_HOOK_TEMP_PURPOSE,
    )?;
    Ok(())
}

fn attach_hooks(spec: &mut Value, executable: &Path) -> Result<()> {
    let expected = json!([
        "/usr/bin/tini",
        "--",
        "/usr/local/bin/contained-workflow-entrypoint"
    ]);
    if spec.pointer("/process/args") != Some(&expected)
        || spec.pointer("/process/user/uid").and_then(Value::as_u64) != Some(0)
        || spec.pointer("/process/user/gid").and_then(Value::as_u64) != Some(0)
    {
        bail!("contained runtime requires the fixed contained-workflow bootstrap as root");
    }
    let namespaces = spec
        .pointer("/linux/namespaces")
        .and_then(Value::as_array)
        .context("contained runtime requires Linux namespaces")?;
    for required in ["mount", "pid"] {
        let matches: Vec<_> = namespaces
            .iter()
            .filter(|item| item["type"] == required)
            .collect();
        if matches.len() != 1 || matches[0].get("path").is_some() {
            bail!("contained runtime requires a private {required} namespace");
        }
    }
    if namespaces.iter().any(|item| item["type"] == "user") {
        bail!("contained runtime does not support remapped controller accounts");
    }
    let object = spec
        .as_object_mut()
        .context("OCI specification must be an object")?;
    let hooks = object
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("OCI hooks must be an object")?;
    let executable = executable.to_str().context("hook path is not UTF-8")?;
    for operation in ["prestart", "poststop"] {
        let hook = json!({"path": executable, "args": [executable, operation], "timeout": 60});
        let list = hooks
            .entry(operation)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .context("OCI hook list must be an array")?;
        // A repeated create can reuse only our exact existing hook, at the end
        // after any pre-existing runtime preparation. Never add duplicate hooks.
        if list.iter().any(|item| item["path"] == executable) {
            if list.last() != Some(&hook)
                || list
                    .iter()
                    .filter(|item| item["path"] == executable)
                    .count()
                    != 1
            {
                bail!("conflicting installed {operation} hook");
            }
        } else {
            list.push(hook);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    fn os(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn an_install_without_its_runtime_digest_is_refused_with_its_code() {
        let error = parse_installed(&os(&["--runc", "/usr/bin/runc", "--", "create"]))
            .err()
            .unwrap();
        assert!(
            format!("{error:#}").starts_with("program_pin_missing"),
            "{error:#}"
        );
        let pin = lillux::Sha256Digest::of(b"runc").to_string();
        let arguments = os(&[
            "--runc",
            "/usr/bin/runc",
            "--runc-sha256",
            &pin,
            "--",
            "create",
        ]);
        let installed = parse_installed(&arguments).unwrap();
        assert_eq!(installed.runtime, Path::new("/usr/bin/runc"));
        assert_eq!(installed.digest, pin);
        assert_eq!(installed.delegated, os(&["create"]).as_slice());
        assert!(
            parse_installed(&os(&["--runc", "/usr/bin/runc", "--other", "x", "--", "a"])).is_err()
        );
    }

    #[test]
    fn the_pinned_runtime_passes_and_a_swapped_one_is_refused_before_it_starts() {
        let dir = std::env::temp_dir().join(format!("oci-hook-pin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("runc");
        std::fs::write(&path, b"original").unwrap();
        let pin = lillux::Sha256Digest::of(b"original").to_string();
        let file = lillux::open_pinned_regular_file_no_follow(&path).unwrap();
        check_runtime_digest(&file, &pin).unwrap();
        std::fs::write(&path, b"swapped").unwrap();
        let file = lillux::open_pinned_regular_file_no_follow(&path).unwrap();
        let error = check_runtime_digest(&file, &pin).unwrap_err();
        assert!(
            format!("{error:#}").starts_with("program_digest_mismatch"),
            "{error:#}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // Runs in a child process of the test below: opens the script, swaps the
    // path's bytes, then replaces itself with the held file.
    #[test]
    fn held_start_child() {
        let Some(path) = std::env::var_os("HOOK_HELD_START_SCRIPT") else {
            return;
        };
        let path = PathBuf::from(path);
        let file = lillux::open_pinned_regular_file_no_follow(&path).unwrap();
        let other = path.with_extension("other");
        std::fs::write(&other, b"#!/bin/sh\necho bytes-after-the-swap\n").unwrap();
        std::fs::rename(&other, &path).unwrap();
        let error = start_held(file, &path, &[]);
        panic!("the held start returned: {error:#}");
    }

    #[test]
    fn a_swapped_path_still_starts_the_held_bytes_even_for_a_script() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("oci-hook-start-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("runtime");
        std::fs::write(&path, b"#!/bin/sh\necho bytes-that-were-held\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "docker_runtime::tests::held_start_child",
                "--nocapture",
            ])
            .env("HOOK_HELD_START_SCRIPT", &path)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "{:?}: {text} {errors}",
            output.status
        );
        assert!(
            text.lines().any(|line| line == "bytes-that-were-held"),
            "{text} {errors}"
        );
        assert!(!text.contains("bytes-after-the-swap"), "{text}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn docker_runtime_intercepts_creation_after_global_arguments() {
        assert_eq!(
            creation_bundle(&args(&[
                "--log",
                "create",
                "--root=/run/runc",
                "create",
                "--bundle",
                "/run/bundle",
                "node"
            ]))
            .unwrap(),
            Some(PathBuf::from("/run/bundle"))
        );
        assert_eq!(creation_bundle(&args(&["delete", "create"])).unwrap(), None);
        for values in [
            vec!["restore", "node"],
            vec!["create", "node"],
            vec!["create", "-b", "relative", "node"],
            vec!["--unknown", "create"],
        ] {
            assert!(creation_bundle(&args(&values)).is_err());
        }
    }

    #[test]
    fn docker_runtime_requires_contained_entry_and_private_namespaces() {
        let spec = json!({"process": {"args": ["/usr/bin/tini", "--", "/usr/local/bin/contained-workflow-entrypoint"], "user": {"uid": 0, "gid": 0}}, "linux": {"namespaces": [{"type": "mount"}, {"type": "pid"}]}});
        let path = Path::new("/usr/lib/ryeos/ryeos-lillux-oci-hook");
        let mut accepted = spec.clone();
        attach_hooks(&mut accepted, path).unwrap();
        let first = accepted.clone();
        attach_hooks(&mut accepted, path).unwrap();
        assert_eq!(first, accepted);
        assert_eq!(accepted["hooks"]["prestart"].as_array().unwrap().len(), 1);
        let mut ordinary = spec.clone();
        ordinary["process"]["args"] = json!(["/entrypoint.sh"]);
        assert!(attach_hooks(&mut ordinary, path).is_err());
        let mut shared = spec.clone();
        shared["linux"]["namespaces"][1]["path"] = json!("/proc/1/ns/pid");
        assert!(attach_hooks(&mut shared, path).is_err());
        let mut conflict = first;
        conflict["hooks"]["prestart"][0]["timeout"] = json!(0);
        assert!(attach_hooks(&mut conflict, path).is_err());
    }
}
