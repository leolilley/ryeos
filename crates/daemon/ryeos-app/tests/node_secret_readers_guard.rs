//! Every reader of a secret value that does not go through the recipient
//! judgement is pinned here by file and function. Delivery to a run goes only
//! through `vault::authorize_secret_delivery` and its siblings, which judge who
//! may receive the node's own secrets first; the readers below are the node's
//! own (the output floor, node maintenance credentials, startup and config, the
//! operator's vault verbs) and deliver nothing to a run. A new call site of any
//! of these readers fails this guard until it is listed with its reason. The
//! sweep reads non-test source the way the callers guards do.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// The readers, as they are spelled at a call site.
const READERS: &[&str] = &[
    "node_held_secret_values(",
    "read_sealed_secrets(",
    "read_dotenv_overlay_pinned(",
    "get_scoped_secret(",
    ".read_all()",
    "placement_credential(",
    ".external_channel_authority(",
    "external_connector_capability(",
    "read_named_secret(",
    "read_node_secret_for(",
];

/// (reader, file, enclosing function) for every call site allowed today.
const EXPECTED: &[(&str, &str, &str)] = &[
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "admit_retained_ready_and_author_release",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "advance_external_candidate_completion",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "apply_and_contact_external_relay_request",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "authenticate_external_channel_bootstrap",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "author_external_channel_command",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "exchange_external_channel_frame",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "prepare",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "prepare_direct",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "prepare_retained_direct_for_purpose",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "prepare_retained_qualification_for_cleanup",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "prepare_retained_qualification_for_start",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "prepare_retained_session_for_cleanup",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "recover_external_relay_bootstrap",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "request_external_candidate_cleanup",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "request_external_protocol_input_close",
    ),
    (
        "external_channel_authority",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "request_external_qualification_native_completion",
    ),
    (
        "external_connector_capability",
        "crates/daemon/ryeos-app/src/external_connector.rs",
        "prepare_connector",
    ),
    (
        "external_connector_capability",
        "crates/daemon/ryeos-app/src/vault.rs",
        "ensure_external_connector_capability",
    ),
    (
        "external_connector_capability",
        "crates/daemon/ryeos-app/src/vault.rs",
        "provision_external_connector_capability",
    ),
    (
        "get_scoped_secret",
        "crates/daemon/ryeos-app/src/runtime_vault_service.rs",
        "get",
    ),
    (
        "node_held_secret_values",
        "crates/bin/daemon/src/uds/server/workload_client.rs",
        "collect_request",
    ),
    (
        "node_held_secret_values",
        "crates/daemon/ryeos-app/src/secret_floor.rs",
        "for_node",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "admit_fresh_lease_then_read_credential",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "contact_external_relay_transfer",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "install_precontact_binding_with_settings_and_timeout",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "preflight_external_candidate_program",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "preflight_external_direct_endpoint",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "preflight_external_qualification_program",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "prepare",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "prepare_direct",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "prepare_retained_direct_for_purpose",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "prepare_retained_qualification_for_cleanup",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "prepare_retained_qualification_for_start",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "prepare_retained_session_for_cleanup",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "read_owner_report",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "read_placement_credential",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/external_placement.rs",
        "reserve_composed_session",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/node_config/sections/external_execution.rs",
        "provision_installed_test_placement_credential",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/node_config/sections/external_execution/provision.rs",
        "provision_installed_placement_credential",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/node_config/sections/external_execution/provision.rs",
        "store_secret",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/operator_runtime_snapshot.rs",
        "bootstrap_source_checked",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/operator_runtime_snapshot.rs",
        "continue_staged_create",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/operator_runtime_snapshot.rs",
        "create_qualification_occurrence_checked",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/operator_runtime_snapshot.rs",
        "fetch_bootstrap_source_readiness",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/operator_runtime_snapshot.rs",
        "observe_readiness",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/operator_runtime_snapshot.rs",
        "observe_restored_occurrence",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/operator_runtime_snapshot.rs",
        "produce_checked",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/operator_runtime_snapshot.rs",
        "terminate_qualification_occurrence_under_contact_gate",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/operator_runtime_snapshot.rs",
        "terminate_retained_bootstrap_source",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/operator_runtime_snapshot.rs",
        "verify_consumer_occurrence_with_callback",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/operator_runtime_snapshot.rs",
        "verify_qualification_occurrence_under_contact_gate",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/provider_inventory.rs",
        "run_provider_inventory",
    ),
    (
        "placement_credential",
        "crates/daemon/ryeos-app/src/vault.rs",
        "provision_placement_credential",
    ),
    (
        "read_all",
        "crates/daemon/ryeos-app/src/vault.rs",
        "get_scoped_secret",
    ),
    (
        "read_all",
        "crates/daemon/ryeos-app/src/vault.rs",
        "node_held_secret_values",
    ),
    (
        "read_all",
        "crates/daemon/ryeos-app/src/vault.rs",
        "read_authorized_secret_values",
    ),
    (
        "read_all",
        "crates/daemon/ryeos-app/src/vault.rs",
        "read_named_secret",
    ),
    (
        "read_all",
        "crates/host-adapters/modal-sandbox-adapter/src/activation.rs",
        "preflight",
    ),
    (
        "read_dotenv_overlay_pinned",
        "crates/daemon/ryeos-app/src/vault.rs",
        "read_authorized_secret_values",
    ),
    (
        "read_named_secret",
        "crates/daemon/ryeos-app/src/vault.rs",
        "get_scoped_secret",
    ),
    (
        "read_named_secret",
        "crates/daemon/ryeos-app/src/vault.rs",
        "read_node_secret_for",
    ),
    (
        "read_node_secret_for",
        "crates/daemon/ryeos-api/src/handlers/model_providers_validate.rs",
        "handle",
    ),
    // Offline verify of a backup file only (`node backup verify` with a recovery
    // key, through `ryeos_node::credential_backup::verify`). It opens the
    // backup's own staged copy of the vault store, with the vault key the
    // operator's recovery key just unsealed, to prove that key opens it. The
    // values are dropped unused: nothing is returned, delivered, logged or
    // written, and it never reads the live node's store.
    (
        "read_sealed_secrets",
        "crates/daemon/ryeos-app/src/credential_backup.rs",
        "open_sealed_files",
    ),
    (
        "read_sealed_secrets",
        "crates/daemon/ryeos-app/src/vault.rs",
        "operator_secret_names",
    ),
    (
        "read_sealed_secrets",
        "crates/daemon/ryeos-app/src/vault.rs",
        "placement_credential_present",
    ),
    (
        "read_sealed_secrets",
        "crates/daemon/ryeos-app/src/vault.rs",
        "read_all_with_key",
    ),
    (
        "read_sealed_secrets",
        "crates/state/ryeos-vault/src/sealed.rs",
        "recover_rewrap",
    ),
    (
        "read_sealed_secrets",
        "crates/tools/core-tools/src/actions/vault.rs",
        "run_list",
    ),
    (
        "read_sealed_secrets",
        "crates/tools/core-tools/src/actions/vault.rs",
        "run_put",
    ),
    (
        "read_sealed_secrets",
        "crates/tools/core-tools/src/actions/vault.rs",
        "run_remove",
    ),
    (
        "read_sealed_secrets",
        "crates/tools/core-tools/src/actions/vault.rs",
        "run_rewrap_locked",
    ),
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap()
}

fn sources(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                continue;
            }
            sources(root, &path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && !name.ends_with("tests.rs")
            && !name.contains("test_support")
        {
            out.push(path.strip_prefix(root).unwrap().to_owned());
        }
    }
}

/// The reader's bare name: the spelling without its `.` and parentheses.
fn reader_name(reader: &str) -> &str {
    reader.trim_matches(|c| c == '.' || c == '(' || c == ')')
}

/// The function a `fn <name>(` or `fn <name><` on this line declares.
fn declared_fn(line: &str) -> Option<&str> {
    let mut words = line.split_whitespace();
    while let Some(word) = words.next() {
        if word == "fn"
            && let Some(next) = words.clone().next()
        {
            let end = next
                .find(|c: char| !(c.is_alphanumeric() || c == '_'))
                .unwrap_or(next.len());
            if end > 0 && matches!(next[end..].chars().next(), Some('(' | '<')) {
                return Some(&next[..end]);
            }
        }
    }
    None
}

/// Whether this line declares a function whose name starts with `name`.
fn declares_reader(line: &str, name: &str) -> bool {
    let mut words = line.split_whitespace();
    while let Some(word) = words.next() {
        if word == "fn"
            && words
                .clone()
                .next()
                .is_some_and(|next| next.starts_with(name))
        {
            return true;
        }
    }
    false
}

/// Every (reader, file, enclosing function) call site in `files`.
fn call_sites(files: &[(String, String)]) -> BTreeSet<(String, String, String)> {
    let mut sites = BTreeSet::new();
    for (path, text) in files {
        let production = rust_source_text::production_text(path, text);
        let mut current = String::new();
        for line in production.lines() {
            if let Some(name) = declared_fn(line) {
                current = name.to_owned();
            }
            if line.trim_start().starts_with("//") {
                continue;
            }
            for reader in READERS {
                let name = reader_name(reader);
                if line.contains(reader) && !declares_reader(line, name) {
                    sites.insert((name.to_owned(), path.clone(), current.clone()));
                }
            }
        }
    }
    sites
}

fn expected() -> BTreeSet<(String, String, String)> {
    EXPECTED
        .iter()
        .map(|(reader, file, function)| {
            (reader.to_string(), file.to_string(), function.to_string())
        })
        .collect()
}

#[test]
fn every_node_only_secret_reader_is_listed_by_file_and_function() {
    let found = call_sites(&workspace_files());
    let expected = expected();
    let unlisted: Vec<_> = found.difference(&expected).collect();
    let stale: Vec<_> = expected.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "unlisted readers (deliver through the recipient judgement, or list one with its reason): {unlisted:#?}\n\
         listed readers no longer found (remove them): {stale:#?}\n\
         every call site found: {found:#?}"
    );
}

/// The one file that may spell a handler route's principal: the constructor
/// the route compiler calls with the route it verified.
const ROUTE_HANDLER_CONSTRUCTOR: &str = "crates/daemon/ryeos-app/src/route_handler_principal.rs";

/// Every file whose non-test, non-comment text spells `route-handler:`.
fn route_handler_literal_files(files: &[(String, String)]) -> BTreeSet<String> {
    files
        .iter()
        .filter(|(path, text)| {
            rust_source_text::production_text(path, text)
                .lines()
                .any(|line| !line.trim_start().starts_with("//") && line.contains("route-handler:"))
        })
        .map(|(path, _)| path.clone())
        .collect()
}

fn workspace_files() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut paths = Vec::new();
    sources(&root, &root.join("crates"), &mut paths);
    assert!(paths.len() > 500, "the sweep found {} files", paths.len());
    paths
        .iter()
        .map(|path| {
            (
                path.to_string_lossy().into_owned(),
                std::fs::read_to_string(root.join(path)).unwrap(),
            )
        })
        .collect()
}

#[test]
fn only_the_constructor_spells_a_route_handler_principal() {
    let files = route_handler_literal_files(&workspace_files());
    assert_eq!(
        files,
        BTreeSet::from([ROUTE_HANDLER_CONSTRUCTOR.to_owned()]),
        "a route handler's principal is built only by RouteHandlerPrincipal::for_installed_route"
    );
    let planted = vec![(
        "crates/daemon/planted/src/route.rs".to_owned(),
        "pub fn forge(id: &str) -> String {\n    format!(\"route-handler:{id}\")\n}\n".to_owned(),
    )];
    assert_eq!(
        route_handler_literal_files(&planted),
        BTreeSet::from(["crates/daemon/planted/src/route.rs".to_owned()])
    );
}

#[test]
fn a_new_direct_reader_fails_the_guard() {
    let planted = vec![(
        "crates/daemon/planted/src/leak.rs".to_owned(),
        "pub fn leak_secret(vault: &dyn NodeVault) -> usize {\n    vault.read_all().unwrap().len()\n}\n"
            .to_owned(),
    )];
    let found = call_sites(&planted);
    let unlisted: Vec<_> = found.difference(&expected()).cloned().collect();
    assert_eq!(
        unlisted,
        vec![(
            "read_all".to_owned(),
            "crates/daemon/planted/src/leak.rs".to_owned(),
            "leak_secret".to_owned(),
        )]
    );
}
