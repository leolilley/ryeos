// Every production call that writes a record binding a public key to a role
// (a signer record, the node's public identity, a remote pin, an
// authorized-key grant, the operator's records, a principal pin)
// is listed here by file and enclosing function. A key entering a role is
// admitted from Lillux's key-role table at these writers or before them, so
// no new writer lands unseen. A listed writer that no longer exists fails too:
// the list is kept exact.
//
// The writers are found by this search, which the list mirrors:
//   git grep -n -E '\b(write_authorized_key_toml\w*|create_authorized_key_toml\w*|
//     reconcile_authorized_key_toml_scopes_for_subject|
//     write_principal_pin|
//     write_remote_pin|pin_remote|write_public_identity\w*|
//     write_named_public_identity\w*|write_renamed_public_identity\w*|
//     write_operator_records\w*|record_init_signers|Change::Pin|Change::Succeed|
//     SignerRecord::new|render_\w*authorized_key_toml\w*)\b' -- crates
// over the production text of each file (the part outside `#[cfg(test)]`
// items), definitions excluded. The last alternative is the render family
// (`render_authorized_key_toml_for_subject`, `render_ending_...`, and any
// `render_new_...` a wrapper adds): a grant is rendered, then put through the
// act applier, so a caller of any of them is a writer, whatever its own
// visibility; a `pub` renderer's callers are listed because every call is.
//
// The search is by name. It is not exact: text built by hand and signed with
// the node key calls none of these. What stands behind it is the read side: a
// grant file that does not verify, or whose key is not admitted for its role,
// is refused when the node loads it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::rust_source_text;

/// Calls that write a role-bearing key record.
const WRITERS: &[&str] = &[
    "write_authorized_key_toml",
    "create_authorized_key_toml",
    "reconcile_authorized_key_toml_scopes_for_subject",
    "write_principal_pin",
    "write_remote_pin",
    "pin_remote",
    "write_public_identity",
    "write_named_public_identity_at",
    "write_renamed_public_identity",
    "write_operator_records",
    "record_init_signers",
    "Change::Pin",
    "Change::Succeed",
    "SignerRecord::new",
];

/// (repository-relative file, enclosing function, writer) of every allowed call.
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "crates/bin/cli/src/offline_apply.rs",
        "pin_remote",
        "pin_remote",
    ),
    (
        "crates/bin/daemon/src/bootstrap.rs",
        "repair_daemon_local",
        "write_public_identity",
    ),
    (
        "crates/bin/daemon/src/offline_host.rs",
        "pin_remote",
        "pin_remote",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/admission_claim.rs",
        "handle",
        "create_authorized_key_toml_for_subject",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/remote_configure.rs",
        "handle",
        "write_remote_pin",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/remote_pin.rs",
        "handle",
        "pin_remote",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/self_enrol.rs",
        "handle",
        "render_new_authorized_key_toml",
    ),
    (
        "crates/daemon/ryeos-api/src/remote/config.rs",
        "pin_remote",
        "write_remote_pin",
    ),
    (
        "crates/daemon/ryeos-api/src/remote/config.rs",
        "rewrite_project_bindings",
        "write_remote_pin",
    ),
    (
        "crates/daemon/ryeos-node/src/init.rs",
        "run_init_under_lock_on_storage",
        "record_init_signers",
    ),
    (
        "crates/daemon/ryeos-node/src/init.rs",
        "run_init_under_lock_on_storage",
        "write_public_identity_keeping_name",
    ),
    (
        "crates/daemon/ryeos-node/src/init/genesis.rs",
        "write_genesis_grant",
        "write_authorized_key_toml",
    ),
    (
        "crates/daemon/ryeos-node/src/key_rotation.rs",
        "rotate",
        "Change::Succeed",
    ),
    (
        "crates/daemon/ryeos-node/src/offline_operation/handlers.rs",
        "principal_pin",
        "write_principal_pin",
    ),
    (
        "crates/daemon/ryeos-node/src/offline_operation/handlers.rs",
        "remote_pin",
        "pin_remote",
    ),
    (
        "crates/daemon/ryeos-node/src/offline_operation/handlers.rs",
        "trust_pin",
        "Change::Pin",
    ),
    (
        "crates/daemon/ryeos-node/src/offline_operation/handlers.rs",
        "trust_succeed",
        "Change::Succeed",
    ),
    (
        "crates/daemon/ryeos-node/src/trust_registry.rs",
        "plan",
        "Change::Pin",
    ),
    (
        "crates/daemon/ryeos-node/src/trust_registry.rs",
        "plan",
        "Change::Succeed",
    ),
    (
        "crates/daemon/ryeos-node/src/trust_registry.rs",
        "plan",
        "SignerRecord::new",
    ),
    // Matches the writer by name but writes nothing: it destructures a
    // succession to see whether a rerun is already recorded. The successor
    // key it reads was admitted from the role table when the succession was
    // applied.
    (
        "crates/daemon/ryeos-node/src/trust_registry.rs",
        "succession_already_recorded",
        "Change::Succeed",
    ),
    (
        "crates/daemon/ryeos-node/src/trust_registry.rs",
        "record_init_signers",
        "Change::Pin",
    ),
    (
        "crates/daemon/ryeos-node/src/trust_registry.rs",
        "refuse_known_public_pin_on_mixed_node",
        "Change::Pin",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/act_applier/rotate.rs",
        "rotate_grant",
        "render_authorized_key_toml_for_subject",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/act_applier/top_up.rs",
        "extend_first_holder_grant",
        "render_authorized_key_toml_for_subject",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/reconcile.rs",
        "plan_authorized_key_reconcile_locked",
        "render_authorized_key_toml_for_subject",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/reconcile.rs",
        "reconcile_authorized_key_toml_scopes",
        "reconcile_authorized_key_toml_scopes_for_subject",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/reconcile.rs",
        "reconcile_authorized_key_toml_scopes_for_subject",
        "reconcile_authorized_key_toml_scopes_for_subject",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/write.rs",
        "write_authorized_key_toml",
        "write_authorized_key_toml_for_subject",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/write.rs",
        "write_authorized_remote_node_key_toml",
        "create_authorized_key_toml_for_subject",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/write.rs",
        "write_authorized_key_toml_for_subject",
        "render_authorized_key_toml_for_subject",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/write.rs",
        "render_authorized_key_toml_for_subject",
        "render_ending_authorized_key_toml_for_subject",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/identity.rs",
        "write_public_identity",
        "write_public_identity",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/identity.rs",
        "write_public_identity",
        "write_public_identity_at",
    ),
    (
        "crates/daemon/ryeos-node/src/init.rs",
        "run_init_under_lock_on_storage",
        "write_named_public_identity_at",
    ),
    (
        "crates/daemon/ryeos-node/src/offline_operation/node_rename.rs",
        "rename_node",
        "write_renamed_public_identity",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/identity.rs",
        "write_public_identity_at",
        "write_named_public_identity_at",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/identity.rs",
        "write_public_identity_keeping_name",
        "write_named_public_identity_at",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/identity.rs",
        "write_public_identity_at",
        "write_public_identity_at",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/operator_identity.rs",
        "install_operator",
        "write_operator_records",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/operator_identity.rs",
        "write_operator_records",
        "write_operator_records",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/operator_identity.rs",
        "write_operator_records",
        "write_operator_records_for_key",
    ),
    (
        "crates/tools/core-tools/src/actions/authorize.rs",
        "<no function>",
        "write_authorized_key_toml",
    ),
    (
        "crates/tools/core-tools/src/actions/authorize.rs",
        "reconcile_client_grant",
        "reconcile_authorized_key_toml_scopes_for_subject",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/authorize_key.rs",
        "handle",
        "render_new_authorized_key_toml",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/end.rs",
        "plan_end_authorized_key_toml",
        "render_ending_authorized_key_toml_for_subject",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/renew.rs",
        "plan_renew_authorized_key_toml",
        "render_ending_authorized_key_toml_for_subject",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/write.rs",
        "create_authorized_key_toml",
        "create_authorized_key_toml_for_subject",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/write.rs",
        "create_authorized_key_toml_for_subject",
        "render_new_authorized_key_toml",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/write.rs",
        "render_new_authorized_key_toml",
        "render_authorized_key_toml_for_subject",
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

/// Test code the source text cannot mark as test-only: a separate test
/// module file, a test-support module, a `*_for_tests` helper or a `test_*`
/// fixture.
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

/// The writer `name` starts at `offset`, as a whole word with any `\w*`
/// suffix, and is a call or a path use rather than its own definition.
fn writer_at(text: &str, offset: usize, name: &str) -> Option<String> {
    let before = &text[..offset];
    if before
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
    {
        return None;
    }
    if before.trim_end().ends_with("fn") {
        return None;
    }
    let suffix: String = text[offset + name.len()..]
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    if name.contains("::") && !suffix.is_empty() {
        return None;
    }
    Some(format!("{name}{suffix}"))
}

/// The render family: a word that starts `render_` and holds
/// `authorized_key_toml`.
const RENDER_PREFIX: &str = "render_";
const RENDER_STEM: &str = "authorized_key_toml";

/// The render-family word at `offset`, when it is a call or a path use rather
/// than its own definition.
fn render_writer_at(text: &str, offset: usize) -> Option<String> {
    let before = &text[..offset];
    if before
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
        || before.trim_end().ends_with("fn")
    {
        return None;
    }
    let word: String = text[offset..]
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    word.contains(RENDER_STEM).then_some(word)
}

fn found_writers(root: &Path) -> BTreeSet<(String, String, String)> {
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
        if !WRITERS.iter().any(|name| source.contains(name)) && !source.contains(RENDER_PREFIX) {
            continue;
        }
        let production = rust_source_text::production_text(&relative, &source);
        for (offset, _) in production.match_indices(RENDER_PREFIX) {
            let Some(writer) = render_writer_at(&production, offset) else {
                continue;
            };
            let function = enclosing_function(&production, offset);
            if !is_test_code(&relative, &function) {
                found.insert((relative.clone(), function, writer));
            }
        }
        for name in WRITERS {
            for (offset, _) in production.match_indices(name) {
                if let Some(writer) = writer_at(&production, offset, name) {
                    let function = enclosing_function(&production, offset);
                    if !is_test_code(&relative, &function) {
                        found.insert((relative.clone(), function, writer));
                    }
                }
            }
        }
    }
    found
}

#[test]
fn every_production_writer_of_a_role_bearing_key_record_is_listed() {
    let found = found_writers(&repository_root());
    let allowed: BTreeSet<(String, String, String)> = ALLOWED
        .iter()
        .map(|(file, function, writer)| {
            (file.to_string(), function.to_string(), writer.to_string())
        })
        .collect();
    let unlisted: Vec<_> = found.difference(&allowed).collect();
    let stale: Vec<_> = allowed.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "role-bearing key record writers changed.\n  new writers (admit the key from \
         the key-role table, then list them): {unlisted:#?}\n  listed writers no longer \
         present (remove them from ALLOWED): {stale:#?}"
    );
}

#[test]
fn a_planted_render_in_the_family_is_found_and_its_definition_is_not() {
    let call = "fn plant() {\n    let b = render_new_authorized_key_toml(a, b);\n}\n";
    let offset = call.find(RENDER_PREFIX).unwrap();
    assert_eq!(
        render_writer_at(call, offset).as_deref(),
        Some("render_new_authorized_key_toml")
    );
    let definition = "pub(crate) fn render_ending_authorized_key_toml_for_subject(\n";
    let offset = definition.find(RENDER_PREFIX).unwrap();
    assert_eq!(render_writer_at(definition, offset), None);
    let other = "fn plant() {\n    render_line(x);\n}\n";
    assert_eq!(
        render_writer_at(other, other.find(RENDER_PREFIX).unwrap()),
        None
    );
}

#[test]
fn a_planted_writer_is_found() {
    let planted = "fn plant() {\n    write_principal_pin(root, key, &stored)?;\n}\n";
    let offset = planted.find("write_principal_pin").unwrap();
    assert_eq!(
        writer_at(planted, offset, "write_principal_pin").as_deref(),
        Some("write_principal_pin")
    );
    assert_eq!(enclosing_function(planted, offset), "plant");
    let definition = "pub fn write_principal_pin(\n";
    let offset = definition.find("write_principal_pin").unwrap();
    assert_eq!(writer_at(definition, offset, "write_principal_pin"), None);
}

/// The principal pin writer, the pin reader and the pin plan each judge a
/// record under its owner's row, read from the node's own signer records,
/// never under a row a caller picks, so a record that pins also reads back
/// and plans the same.
#[test]
fn the_principal_pin_writer_reader_and_plan_judge_by_the_records_owner() {
    let body_of = |relative: &str, start: &str| -> String {
        let source =
            std::fs::read_to_string(repository_root().join(relative)).expect("read the source");
        let production = rust_source_text::production_text(relative, &source);
        let from = production
            .find(start)
            .unwrap_or_else(|| panic!("{start} in {relative}"));
        let body = &production[from..];
        let end = body.find("\n}\n").expect("end of the function");
        body[..end].to_owned()
    };
    let pin = "crates/engine/ryeos-engine/src/authority/trust/principal_pin.rs";
    for (relative, start, loads_facts) in [
        (pin, "pub fn write_principal_pin(", true),
        (pin, "pub fn load_principal_pins(", true),
        (pin, "fn assemble(", false),
        (
            "crates/daemon/ryeos-node/src/offline_operation/handlers.rs",
            "pub fn parse_principal_record(",
            true,
        ),
    ] {
        let body = body_of(relative, start);
        assert!(
            !body.contains(".verify()"),
            "{start} must not verify without the owner facts"
        );
        if loads_facts {
            assert!(
                body.contains("PrincipalOwnerFacts::load("),
                "{start} must load the owner facts"
            );
        }
        if start != "pub fn load_principal_pins(" {
            assert!(
                body.contains(".verify_owned("),
                "{start} must verify with the owner facts"
            );
        }
    }
}

/// No production code verifies a principal record without the owner facts:
/// the plain check is for tests only.
#[test]
fn no_production_code_calls_the_plain_principal_record_verify() {
    let root = repository_root();
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut found = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("file under the root")
            .to_string_lossy()
            .into_owned();
        let source = std::fs::read_to_string(&path).expect("read source");
        if !source.contains("record.verify()") {
            continue;
        }
        let production = rust_source_text::production_text(&relative, &source);
        for (offset, _) in production.match_indices("record.verify()") {
            let function = enclosing_function(&production, offset);
            if !is_test_code(&relative, &function) {
                found.push(format!("{relative}: {function}"));
            }
        }
    }
    assert!(
        found.is_empty(),
        "a principal record is verified without the owner facts (use verify_owned): {found:#?}"
    );
}
