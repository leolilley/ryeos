// The node fingerprint a trust decision uses (`node_fingerprint_for_trust`)
// is the opened key's in a process that established it. In a process that
// did not (the CLI, a tool, offline maintenance before it opens the key) it
// falls back to the unopened read, which a full substitution of a stopped
// node's key file and public identity passes, and in a marked daemon it is
// refused. So every production site that reaches it is listed here by file
// and enclosing function with its class, and a new site fails until it is
// classified:
//
// - REPORT-ONLY: reads or reports and grants nothing by the value, or reads
//   only policy sections the node fingerprint does not change (the
//   fingerprint stamps a compiled policy's provenance; the generation itself
//   is verified against the node trust root).
// - REFUSE-ONLY: a check that can only refuse.
// - ESTABLISHES-FIRST: it, or every path into it, opens the node key and
//   establishes it before the read, so the value is the opened key's.
// - DAEMON: reached only in the daemon after it is marked and has
//   established its opened key.
// - MECHANISM: the reader itself; its class is that of the sites listed
//   that reach it.
//
// A site is a call of `node_fingerprint_for_trust`, of the policy snapshot
// loader `node_policy::load_snapshot` (qualified, or unqualified in a file
// that imports it with `use`), or a construction of the bundle registration
// loader (`BundleBootstrapLoader { .. }`) or the node-config loader
// (`NodeConfigLoader { .. }`), the three that read it.
//
// The fingerprint a policy compile uses reaches the sections only as
// `NodePolicyContext::signer_fingerprint`. Its readers are listed too
// (`CONTEXT_READERS`), so it stays a provenance stamp: a new reader fails
// until it is shown not to decide trust.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

const CLASSES: &[&str] = &[
    "REPORT-ONLY",
    "REFUSE-ONLY",
    "ESTABLISHES-FIRST",
    "DAEMON",
    "MECHANISM",
];

/// (repository-relative file, enclosing function, class) of every site.
const ALLOWED: &[(&str, &str, &str)] = &[
    // The CLI (never marked, never holds the node key here).
    // `ryeos node doctor`.
    (
        "crates/bin/cli/src/lifecycle_commands.rs",
        "run_node_doctor_command",
        "REPORT-ONLY",
    ),
    // Pre-launch, doctor, help and the operator's offline command dispatch,
    // which runs as the operator with no node key and signs nothing.
    (
        "crates/bin/cli/src/node_descriptors.rs",
        "load_verified_policy_snapshot_with_trust",
        "REPORT-ONLY",
    ),
    (
        "crates/bin/cli/src/node_descriptors.rs",
        "load_verified_snapshot_with_trust",
        "REPORT-ONLY",
    ),
    // `ryeos start`'s upgrade check and `ryeos node upgrade`'s plan.
    (
        "crates/bin/cli/src/node_upgrade.rs",
        "detect_bundles",
        "REPORT-ONLY",
    ),
    // The daemon's two-phase bootstrap: after establish (controller) or after
    // the standalone path's establish.
    (
        "crates/bin/daemon/src/bootstrap.rs",
        "load_node_config_two_phase_with_socket",
        "DAEMON",
    ),
    // Daemon request handlers.
    (
        "crates/daemon/ryeos-api/src/handlers/bundle_install.rs",
        "admit_completed_staging",
        "DAEMON",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/bundle_install.rs",
        "build_prospective_bundle_plan",
        "DAEMON",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/bundle_install.rs",
        "lane_requirement_guard",
        "DAEMON",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/bundle_pull.rs",
        "installed_bundles",
        "DAEMON",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/bundle_remove.rs",
        "admit_prospective_remove",
        "DAEMON",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/bundle_remove.rs",
        "build_prospective_remove_plan",
        "DAEMON",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/lane_update.rs",
        "held_registration",
        "DAEMON",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/lane_update.rs",
        "installed_dependents",
        "DAEMON",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/stage_lane.rs",
        "prepare_apply_lane",
        "DAEMON",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/stage_lane.rs",
        "refuse_name_held",
        "DAEMON",
    ),
    // Reached from offline-operation hosts (daemon start and the CLI), inside
    // application, which establishes the opened key first.
    (
        "crates/daemon/ryeos-api/src/scheduler_selection.rs",
        "scheduler_selected_for_app_root",
        "ESTABLISHES-FIRST",
    ),
    // Install refusals, from daemon handlers and offline bundle application.
    (
        "crates/daemon/ryeos-app/src/bundle_transaction.rs",
        "refuse_laned_replacement",
        "REFUSE-ONLY",
    ),
    (
        "crates/daemon/ryeos-app/src/bundle_transaction.rs",
        "refuse_native_holder",
        "REFUSE-ONLY",
    ),
    // Binding coherence and recompose: every writer opens the node key with
    // `load_node_identity`, which establishes it.
    (
        "crates/daemon/ryeos-app/src/node_config/coherence.rs",
        "read_installed_artifact_hashes",
        "ESTABLISHES-FIRST",
    ),
    (
        "crates/daemon/ryeos-app/src/node_config/sections/external_execution/compose.rs",
        "with_installed_bundles",
        "ESTABLISHES-FIRST",
    ),
    (
        "crates/daemon/ryeos-app/src/node_config/loader.rs",
        "load_full",
        "MECHANISM",
    ),
    // Offline maintenance establishes the key it was handed.
    (
        "crates/daemon/ryeos-app/src/offline_native.rs",
        "load_signed_maintenance_snapshot",
        "ESTABLISHES-FIRST",
    ),
    // Init: the daemon's policy preflight subcommand, the prospective config
    // check, the completion verification and the digest comparison before a
    // completion is written all only refuse.
    (
        "crates/daemon/ryeos-node/src/init.rs",
        "preflight_existing_policy_generation",
        "REFUSE-ONLY",
    ),
    (
        "crates/daemon/ryeos-node/src/init.rs",
        "run_init_under_lock_on_storage",
        "REFUSE-ONLY",
    ),
    (
        "crates/daemon/ryeos-node/src/init.rs",
        "validate_prospective_staging",
        "REFUSE-ONLY",
    ),
    (
        "crates/daemon/ryeos-node/src/init.rs",
        "verify_init_completion_checking_capacity",
        "REFUSE-ONLY",
    ),
    (
        "crates/daemon/ryeos-node/src/init.rs",
        "write_init_completion",
        "REFUSE-ONLY",
    ),
    // Opens the node key and establishes it before its policy read.
    (
        "crates/daemon/ryeos-node/src/init.rs",
        "seal_current_init_completion",
        "ESTABLISHES-FIRST",
    ),
    // A fixture sealer compiled only with the test-support feature.
    (
        "crates/daemon/ryeos-node/src/init.rs",
        "seal_test_fixture_init_completion",
        "REPORT-ONLY",
    ),
    // Native capacity capture runs in the daemon's composition.
    (
        "crates/daemon/ryeos-node/src/native_capacity.rs",
        "capture",
        "DAEMON",
    ),
    // Offline-operation handlers run inside application, which establishes
    // the opened key first.
    (
        "crates/daemon/ryeos-node/src/offline_operation/bundle_apply.rs",
        "current_policy_generation",
        "ESTABLISHES-FIRST",
    ),
    (
        "crates/daemon/ryeos-node/src/offline_operation/envelope.rs",
        "delegated_remote_operations",
        "ESTABLISHES-FIRST",
    ),
    (
        "crates/daemon/ryeos-node/src/offline_operation/handlers.rs",
        "bundle_state_import",
        "ESTABLISHES-FIRST",
    ),
    (
        "crates/daemon/ryeos-node/src/offline_operation/handlers.rs",
        "external_compose",
        "ESTABLISHES-FIRST",
    ),
    // Taken in the daemon's main before the controller is marked: it reads
    // the provider environment declaration, which the node fingerprint does
    // not change, and bootstrap later binds it to the generation it loads.
    (
        "crates/daemon/ryeos-node/src/provider_env.rs",
        "take_at_startup",
        "REPORT-ONLY",
    ),
    // Reached only from the writers of a signer's and a retired principal
    // key's holdings record, each after establishing the key it signs with.
    (
        "crates/daemon/ryeos-node/src/trust_registry.rs",
        "held_by_under",
        "ESTABLISHES-FIRST",
    ),
    // The readers themselves.
    (
        "crates/engine/ryeos-node-runtime/src/bundle_bootstrap.rs",
        "audit_installed_bundles",
        "MECHANISM",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/bundle_bootstrap.rs",
        "load_registrations",
        "MECHANISM",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/engine_init.rs",
        "load_registered_generation_under_lock",
        "MECHANISM",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/engine_init.rs",
        "validate_installed_bundle_plan",
        "MECHANISM",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/node_policy/mod.rs",
        "load_snapshot",
        "MECHANISM",
    ),
    // The trust-pin refusal of a development key beside official bundles.
    (
        "crates/engine/ryeos-node-runtime/src/bundle_bootstrap.rs",
        "installed_bundle_signer_fingerprints",
        "REFUSE-ONLY",
    ),
    // Tools read the hosted, authorization and membership sections, which the
    // node fingerprint does not change.
    (
        "crates/tools/core-tools/src/actions/hosted_policy.rs",
        "load_authorization_policy",
        "REPORT-ONLY",
    ),
    (
        "crates/tools/core-tools/src/actions/hosted_policy.rs",
        "load_hosted_policy",
        "REPORT-ONLY",
    ),
    (
        "crates/tools/core-tools/src/actions/hosted_policy.rs",
        "load_membership_policy",
        "REPORT-ONLY",
    ),
    (
        "crates/tools/core-tools/src/actions/sign_bundle.rs",
        "bundle_verify_dependency_roots",
        "REPORT-ONLY",
    ),
    (
        "crates/tools/core-tools/src/bin/ryeos-core-tools.rs",
        "run_doctor",
        "REPORT-ONLY",
    ),
];

/// (repository-relative file, enclosing function) of every production read
/// of `signer_fingerprint` on a `NodePolicyContext`.
const CONTEXT_READERS: &[(&str, &str)] = &[
    // Copied into the thread-history policy's provenance record (where the
    // policy came from), which nothing judges trust by.
    (
        "crates/engine/ryeos-node-runtime/src/node_policy/sections/thread_history.rs",
        "parse",
    ),
];

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository root")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read crate directory") {
        let path = entry.expect("directory entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name == "target" || name == "tests" || name == "benches" {
                continue;
            }
            rust_files(&path, out);
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// Test code the source text cannot mark as test-only.
fn is_test_code(relative: &str, function: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    name == "tests.rs"
        || name.ends_with("_tests.rs")
        || name.starts_with("test_support")
        || relative.contains("/test_support/")
        || function.ends_with("_for_tests")
        || function.starts_with("test_")
}

/// The name of the last `fn` declared before `offset`.
fn enclosing_function(text: &str, offset: usize) -> String {
    let before = &text[..offset];
    let Some(at) = before.rfind("fn ") else {
        return String::from("<no function>");
    };
    before[at + 3..]
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Whether `name` at `offset` is a whole word followed by `next` (after
/// whitespace) and is not its own definition (`fn` or `struct` before it).
fn site_at(text: &str, offset: usize, name: &str, next: char) -> bool {
    let bytes = text.as_bytes();
    let end = offset + name.len();
    if offset > 0 && word_byte(bytes[offset - 1]) {
        return false;
    }
    if end < bytes.len() && word_byte(bytes[end]) {
        return false;
    }
    if !text[end..].trim_start().starts_with(next) {
        return false;
    }
    let before = text[..offset].trim_end();
    !(before.ends_with("fn") || before.ends_with("struct"))
}

/// The enclosing function of every site in `production`.
fn sites_in(production: &str) -> Vec<String> {
    let mut functions = Vec::new();
    for (name, next) in [
        ("node_fingerprint_for_trust", '('),
        ("BundleBootstrapLoader", '{'),
        ("NodeConfigLoader", '{'),
    ] {
        for (offset, _) in production.match_indices(name) {
            if site_at(production, offset, name, next) {
                functions.push(enclosing_function(production, offset));
            }
        }
    }
    let imported = imports_load_snapshot(production);
    for (offset, _) in production.match_indices("load_snapshot") {
        let before = &production[..offset];
        let qualified = before.ends_with("node_policy::");
        let unqualified = !before.ends_with("::") && !before.ends_with('.');
        if (qualified || (imported && unqualified))
            && site_at(production, offset, "load_snapshot", '(')
        {
            functions.push(enclosing_function(production, offset));
        }
    }
    functions
}

/// Whether a `use` declaration in `production` imports the node-policy
/// `load_snapshot`, directly or inside a group.
fn imports_load_snapshot(production: &str) -> bool {
    let bytes = production.as_bytes();
    let mut from = 0;
    while let Some(found) = production[from..].find("use ") {
        let at = from + found;
        from = at + 4;
        if at > 0 && word_byte(bytes[at - 1]) {
            continue;
        }
        let Some(end) = production[at..].find(';') else {
            break;
        };
        let declaration = &production[at..at + end];
        if !declaration.contains("node_policy") {
            continue;
        }
        let names_it = declaration
            .match_indices("load_snapshot")
            .any(|(offset, _)| {
                let end = offset + "load_snapshot".len();
                let decl = declaration.as_bytes();
                !((offset > 0 && word_byte(decl[offset - 1]))
                    || (end < decl.len() && word_byte(decl[end])))
            });
        if names_it {
            return true;
        }
    }
    false
}

/// The names bound to a `NodePolicyContext` in `production` (a parameter or
/// binding typed `name: &NodePolicyContext`, with or without a path).
fn context_bindings(production: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for (offset, _) in production.match_indices("NodePolicyContext") {
        let mut before = production[..offset]
            .trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == ':')
            .trim_end();
        if let Some(rest) = before.strip_suffix("mut") {
            before = rest.trim_end();
        }
        if let Some(rest) = before.strip_suffix('&') {
            before = rest.trim_end();
        }
        let Some(rest) = before.strip_suffix(':') else {
            continue;
        };
        let name: String = rest
            .trim_end()
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        if !name.is_empty() {
            names.insert(name);
        }
    }
    names
}

/// The enclosing function of every read of `signer_fingerprint` on a name
/// bound to a `NodePolicyContext` in `production`.
fn context_reads_in(production: &str) -> Vec<String> {
    let bytes = production.as_bytes();
    let mut functions = Vec::new();
    for name in context_bindings(production) {
        let read = format!("{name}.signer_fingerprint");
        for (offset, _) in production.match_indices(&read) {
            let end = offset + read.len();
            if offset > 0 && word_byte(bytes[offset - 1]) {
                continue;
            }
            if end < bytes.len() && word_byte(bytes[end]) {
                continue;
            }
            functions.push(enclosing_function(production, offset));
        }
    }
    functions
}

fn found_sites(root: &Path) -> BTreeSet<(String, String)> {
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut found = BTreeSet::new();
    for path in files {
        let relative = path
            .strip_prefix(root)
            .expect("file under the root")
            .to_string_lossy()
            .into_owned();
        let source = std::fs::read_to_string(&path).expect("read source");
        if ![
            "node_fingerprint_for_trust",
            "BundleBootstrapLoader",
            "NodeConfigLoader",
            "load_snapshot",
        ]
        .iter()
        .any(|name| source.contains(name))
        {
            continue;
        }
        let production = rust_source_text::production_text(&relative, &source);
        for function in sites_in(&production) {
            if !is_test_code(&relative, &function) {
                found.insert((relative.clone(), function));
            }
        }
    }
    found
}

fn found_context_reads(root: &Path) -> BTreeSet<(String, String)> {
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut found = BTreeSet::new();
    for path in files {
        let relative = path
            .strip_prefix(root)
            .expect("file under the root")
            .to_string_lossy()
            .into_owned();
        let source = std::fs::read_to_string(&path).expect("read source");
        if !source.contains("NodePolicyContext") || !source.contains("signer_fingerprint") {
            continue;
        }
        let production = rust_source_text::production_text(&relative, &source);
        for function in context_reads_in(&production) {
            if !is_test_code(&relative, &function) {
                found.insert((relative.clone(), function));
            }
        }
    }
    found
}

#[test]
fn every_reader_of_the_policy_compile_fingerprint_is_listed() {
    let found = found_context_reads(&repository_root());
    let listed: BTreeSet<(String, String)> = CONTEXT_READERS
        .iter()
        .map(|(file, function)| (file.to_string(), function.to_string()))
        .collect();
    let unlisted: Vec<_> = found.difference(&listed).collect();
    let stale: Vec<_> = listed.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "readers of NodePolicyContext::signer_fingerprint changed.\n  new readers (the value \
         is the compiling process's node fingerprint, a provenance stamp; a reader that \
         decides trust by it needs the opened key): {unlisted:#?}\n  listed readers no \
         longer present (remove them from CONTEXT_READERS): {stale:#?}"
    );
}

#[test]
fn a_planted_context_reader_is_found() {
    let planted = "impl NodePolicySection for Planted {\n    fn parse(&self, ctx: &crate::node_policy::NodePolicyContext, body: &Value) -> Result<()> {\n        if ctx.signer_fingerprint == owner { grant(); }\n        Ok(())\n    }\n}\n";
    let production = rust_source_text::production_text("planted", planted);
    assert_eq!(context_reads_in(&production), ["parse"]);
    // A construction writes the field; it is not a read.
    let write = "fn build() -> NodePolicyContext {\n    NodePolicyContext { signer_fingerprint: fp.clone(), ..base }\n}\n";
    assert!(context_reads_in(&rust_source_text::production_text("write", write)).is_empty());
}

#[test]
fn every_production_site_reaching_the_trust_fingerprint_is_classified() {
    for (file, function, class) in ALLOWED {
        assert!(
            CLASSES.contains(class),
            "{file} {function}: unknown class {class}"
        );
    }
    let found = found_sites(&repository_root());
    let allowed: BTreeSet<(String, String)> = ALLOWED
        .iter()
        .map(|(file, function, _)| (file.to_string(), function.to_string()))
        .collect();
    assert_eq!(allowed.len(), ALLOWED.len(), "a site is listed twice");
    let unlisted: Vec<_> = found.difference(&allowed).collect();
    let stale: Vec<_> = allowed.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "sites reaching the trust fingerprint changed.\n  new sites (classify each; a \
         site that grants in a process that has not opened the node key establishes it \
         first): {unlisted:#?}\n  listed sites no longer present (remove them from \
         ALLOWED): {stale:#?}"
    );
}

#[test]
fn a_planted_unclassified_site_is_found() {
    let planted = "fn sign_as_node(app_root: &Path, trust: &TrustStore) -> Result<()> {\n    let records = BundleBootstrapLoader {\n        app_root,\n        trust_store: trust,\n    }\n    .load_registrations()?;\n    let fp = ryeos_node_runtime::identity::node_fingerprint_for_trust(app_root)?;\n    let policy = ryeos_node_runtime::node_policy::load_snapshot(app_root, trust, &table)?;\n    Ok(())\n}\n";
    let production = rust_source_text::production_text("planted", planted);
    let sites = sites_in(&production);
    assert_eq!(sites, ["sign_as_node", "sign_as_node", "sign_as_node"]);
    assert!(
        !ALLOWED
            .iter()
            .any(|(_, function, _)| *function == "sign_as_node")
    );
    // Definitions and an unqualified `load_snapshot` (another module's) are
    // not sites.
    let other = "pub struct BundleBootstrapLoader<'a> {\n}\npub fn node_fingerprint_for_trust(app_root: &Path) -> Result<String> {\n}\nfn f() {\n    load_snapshot(cas, hash);\n}\n";
    assert!(sites_in(&rust_source_text::production_text("other", other)).is_empty());
    // An imported, unqualified call is a site, grouped or not.
    for import in [
        "use ryeos_node_runtime::node_policy::{NodePolicyTable, load_snapshot};",
        "use ryeos_node_runtime::node_policy::load_snapshot;",
    ] {
        let imported = format!(
            "{import}\nfn grant_from_policy(app_root: &Path) -> Result<()> {{\n    let snapshot = load_snapshot(app_root, &trust, &NodePolicyTable::new())?;\n    Ok(())\n}}\n"
        );
        let production = rust_source_text::production_text("imported", &imported);
        assert_eq!(sites_in(&production), ["grant_from_policy"], "{import}");
    }
}
