//! Grant, revocation and policy files change by authority acts, and the act
//! applier is where an act is written with its log entry. This guard lists
//! every product file that still calls one of the writers directly, each
//! with why; the sweep fails on any file the list does not name, so a new
//! writer is either routed through the applier or added here on purpose. A
//! file's inline test module plants grants for its tests and is not read.

use std::path::{Path, PathBuf};

/// The writers of grant, tombstone and policy files.
const WRITER_CALLS: &[&str] = &[
    "write_authorized_key_toml(",
    "write_authorized_remote_node_key_toml(",
    "publish_authorized_key_bytes(",
    "revoke_authorized_key_cascade(",
    "revoke_authorized_key(",
    "write_tombstone(",
    "publish_policy_update(",
    "create_authorized_key_toml(",
    "create_authorized_key_toml_for_subject(",
    "renew_authorized_key_toml(",
    "end_authorized_key_toml(",
    "run_authorize_client_with_authority(",
];

/// A file's product text: the file up to its inline test module, which
/// plants grants for its tests and writes nothing a node runs.
fn product_text(path: &Path) -> String {
    // A test module other test files reach (`pub(crate) mod tests`) is a
    // test module all the same.
    let text = std::fs::read_to_string(path)
        .unwrap_or_default()
        .replace("#[cfg(test)]\npub(crate) mod ", "#[cfg(test)]\nmod ");
    without_test_modules(&text)
}

/// `text` with each inline `#[cfg(test)] mod <name> { ... }` removed,
/// braces and all, so product code after a test module is still read.
fn without_test_modules(text: &str) -> String {
    const START: &str = "#[cfg(test)]\nmod ";
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(START) {
        let after = &rest[at + START.len()..];
        let name_len = after
            .find(|c: char| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        let Some(body) = after[name_len..].strip_prefix(" {") else {
            // `mod name;`: the module is its own file, read on its own.
            out.push_str(&rest[..at + START.len()]);
            rest = after;
            continue;
        };
        out.push_str(&rest[..at]);
        match block_end(body) {
            Some(end) => rest = &body[end..],
            // An unclosed module: nothing after it is product code.
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// The byte just past the `}` that closes a block whose `{` came before
/// `body`. Braces in strings, character literals and line comments are not
/// counted.
fn block_end(body: &str) -> Option<usize> {
    let bytes = body.as_bytes();
    let mut depth = 1usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += if bytes[i] == b'\\' { 2 } else { 1 };
                }
            }
            b'\'' if bytes.get(i + 2) == Some(&b'\'') => i += 2,
            b'\'' if bytes.get(i + 1) == Some(&b'\\') && bytes.get(i + 3) == Some(&b'\'') => i += 3,
            b'/' if bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

#[test]
fn product_code_after_a_test_module_is_still_read() {
    let text = "fn a() {}\n#[cfg(test)]\nmod tests;\n#[cfg(test)]\nmod recovery_tests {\n    fn t() { let _ = \"}\"; let _ = '{'; // }\n        write_tombstone(x);\n    }\n}\nfn b() { revoke_authorized_key(y); }\n";
    let product = without_test_modules(text);
    assert!(!calls(&product, "write_tombstone("), "{product}");
    assert!(calls(&product, "revoke_authorized_key("), "{product}");
}

/// Whether `text` calls `call` itself, not a longer name ending in it.
fn calls(text: &str, call: &str) -> bool {
    text.match_indices(call).any(|(at, _)| {
        !text[..at]
            .chars()
            .next_back()
            .is_some_and(|before| before.is_alphanumeric() || before == '_')
    })
}

/// Every product file that calls a writer directly, and why.
const DIRECT_WRITERS: &[(&str, &str)] = &[
    (
        "crates/daemon/ryeos-api/src/handlers/authorize_client.rs",
        "standalone dispatch on the stopped node's own lock writes directly until the offline-operation services are admitted as capabilities; a running node's call goes through the applier",
    ),
    (
        "crates/daemon/ryeos-api/src/handlers/remote_delegation.rs",
        "live delegation revoke; moves with the live grant handlers",
    ),
    (
        "crates/daemon/ryeos-node/src/init.rs",
        "first run and the policy reset; first run is genesis, the reset moves with the policy acts",
    ),
    (
        "crates/daemon/ryeos-node/src/init/genesis.rs",
        "the genesis grants, written before any grant can judge an act",
    ),
    (
        "crates/daemon/ryeos-node/src/signer_grants.rs",
        "signer grants a trust change ends; moves with the live grant handlers",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/end.rs",
        "defines recording, moving and withdrawing a grant's end",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/reconcile.rs",
        "defines the grant reconciler",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/renew.rs",
        "defines the grant renewal",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/revoke.rs",
        "defines the grant revocation writers",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_file/write.rs",
        "defines the grant writers",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/grant_revocation.rs",
        "defines the tombstone writer",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/node_policy/generation.rs",
        "defines the policy publisher",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/remote_delegation.rs",
        "defines the delegation store",
    ),
    (
        "crates/tools/core-tools/src/actions/authorize.rs",
        "defines the client grant reconcile the stopped-node authorize writes; a live call plans it for the act applier",
    ),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "tests" && name != "target" && name != "test_support" {
                rust_files(&path, out);
            }
        } else if name.ends_with(".rs")
            && name != "tests.rs"
            && !name.ends_with("_tests.rs")
            && !name.contains("test_support")
        {
            out.push(path);
        }
    }
}

#[test]
fn only_the_named_files_call_a_grant_or_policy_writer_directly() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    assert!(files.len() > 500, "the sweep found {} files", files.len());
    let mut found: Vec<String> = files
        .iter()
        .filter(|path| {
            let text = product_text(path);
            WRITER_CALLS.iter().any(|call| calls(&text, call))
        })
        .map(|path| {
            path.strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    found.sort();
    let named: Vec<&str> = DIRECT_WRITERS.iter().map(|(file, _)| *file).collect();
    assert_eq!(found, named, "a new direct writer of grant or policy files");
}

/// A node-space role counts only while it is the file the log's head
/// records, so the only write that can leave a role file the node trusts is
/// an act the head records. Every product file naming the role directory is
/// listed with what it does there; the one that writes is the start's edit
/// judgement, which writes through the act applier. A new file naming the
/// directory fails here.
const ROLE_DIRECTORY_NEEDLES: &[&str] = &["node/roles", "NODE_ROLES_DIR"];

const ROLE_DIRECTORY_MENTIONS: &[(&str, &str)] = &[
    (
        "crates/bin/cli/src/node_sign_edit.rs",
        "the sign-edit command; the edit line it writes is trusted only once the start takes it as an act",
    ),
    (
        "crates/daemon/ryeos-bundle/src/preflight.rs",
        "checks the namespaces a bundle may ship; writes nothing in the node's space",
    ),
    (
        "crates/daemon/ryeos-node/src/init.rs",
        "a test tampers with a bundle's role; no product write",
    ),
    (
        "crates/daemon/ryeos-node/src/init/bundle_judge.rs",
        "names the role files a source bundle holds to choose the bundles installed before genesis; reads only",
    ),
    (
        "crates/daemon/ryeos-node/src/init/genesis.rs",
        "reads an installed bundle's role at genesis; writes nothing",
    ),
    (
        "crates/daemon/ryeos-node/src/offline_operation/node_space_edit/mod.rs",
        "takes a holder-signed edit and writes the node-signed file through the act applier",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/act_applier/mod.rs",
        "records the role files an act leaves in the head it signs",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/authority_log/node_roles.rs",
        "defines the directory and reads the node-signed role files a head records",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/bundle_admission/roles.rs",
        "names a bundle's own role directory to list the role files an install changes; reads only",
    ),
    (
        "crates/engine/ryeos-node-runtime/src/role.rs",
        "names the directory roles are read from; reads only",
    ),
];

#[test]
fn only_the_named_files_name_the_node_role_directory() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut found: Vec<String> = files
        .iter()
        .filter(|path| {
            let text = std::fs::read_to_string(path).unwrap_or_default();
            ROLE_DIRECTORY_NEEDLES
                .iter()
                .any(|needle| text.contains(needle))
        })
        .map(|path| {
            path.strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    found.sort();
    let named: Vec<&str> = ROLE_DIRECTORY_MENTIONS
        .iter()
        .map(|(file, _)| *file)
        .collect();
    assert_eq!(found, named, "a new file names the node role directory");
}

/// The revocation ledger's key index points each key at its newest
/// tombstone, so authentication can tell a revoked key's holder why it is
/// refused. Its entries are written with their tombstone, by the tombstone's
/// writers, in the same act. Every product file naming the index is listed
/// with what it does there.
const KEY_INDEX_NEEDLES: &[&str] = &["KEY_INDEX_DIR", "key_index_dir(", "PlannedKeyIndex"];

const KEY_INDEX_MENTIONS: &[(&str, &str)] = &[(
    "crates/engine/ryeos-node-runtime/src/grant_revocation.rs",
    "defines the index; write_tombstone writes an entry with its tombstone and plan_tombstone \
     plans it into the same act",
)];

#[test]
fn only_the_tombstone_writers_name_the_revocation_key_index() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut found: Vec<String> = files
        .iter()
        .filter(|path| {
            let text = product_text(path);
            KEY_INDEX_NEEDLES.iter().any(|needle| text.contains(needle))
        })
        .map(|path| {
            path.strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    found.sort();
    let named: Vec<&str> = KEY_INDEX_MENTIONS.iter().map(|(file, _)| *file).collect();
    assert_eq!(found, named, "a new file names the revocation key index");
}

/// A grant with no identity built from a role the caller chooses is a test
/// fixture's tool: product code holds a keyless grant only through
/// `no_key_grant`, which reads the role the live policy names. No product
/// file outside the role gate names the fixture builder.
#[test]
fn no_product_file_builds_a_keyless_grant_from_a_role_it_chooses() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    assert!(files.len() > 500, "the sweep found {} files", files.len());
    let found: Vec<String> = files
        .iter()
        .filter(|path| {
            std::fs::read_to_string(path)
                .unwrap_or_default()
                .contains("keyless_grant_for_test(")
        })
        .map(|path| {
            path.strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    assert_eq!(
        found,
        vec!["crates/engine/ryeos-node-runtime/src/role_gate.rs".to_owned()],
        "a product file builds a keyless grant from a role it chooses"
    );
}

/// The no-key mark says a context arrived from the none verifier with no
/// key. Only the route code that builds the none verifier's context sets it
/// in product code. The context's own definition and its unit tests, and the
/// test-support builder in `state.rs` (a `cfg(test-support)` module), are the
/// only other places in the sweep that call it; the sweep skips test files
/// and `test_support` files as the other guards here do.
#[test]
fn only_the_route_code_sets_the_no_key_mark() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    assert!(files.len() > 500, "the sweep found {} files", files.len());
    let mut found: Vec<String> = files
        .iter()
        .map(|path| {
            path.strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .filter(|relative| {
            std::fs::read_to_string(root.join(relative))
                .unwrap_or_default()
                .contains(".arriving_without_a_key()")
        })
        .collect();
    found.sort();
    assert_eq!(
        found,
        vec![
            "crates/daemon/ryeos-api/src/routes/invocation.rs".to_owned(),
            "crates/daemon/ryeos-app/src/handler_context.rs".to_owned(),
            "crates/daemon/ryeos-app/src/state.rs".to_owned(),
        ],
        "a new file sets the no-key mark"
    );
    let route =
        std::fs::read_to_string(root.join("crates/daemon/ryeos-api/src/routes/invocation.rs"))
            .unwrap();
    assert_eq!(
        route.matches(".arriving_without_a_key()").count(),
        1,
        "the route code sets the mark at one site"
    );
}

/// `Admission::Gated` and `Admission::OpenContact` make the applier judge
/// nothing, because the caller has judged the act already. Every product file
/// that builds one is listed with the judgement it made; a new file that
/// builds one fails here, so a caller can't skip judging silently.
const UNJUDGED_ADMISSIONS: &[(&str, &[(&str, &str)])] = &[
    (
        "Admission::Gated",
        &[
            (
                "crates/daemon/ryeos-node/src/bundle_install/request.rs",
                "a live install the service gate admitted, judged against the installer's grant",
            ),
            (
                "crates/daemon/ryeos-node/src/init/bundle_judge.rs",
                "init's install, judged against the first holder's grant",
            ),
        ],
    ),
    (
        "Admission::OpenContact",
        &[(
            "crates/daemon/ryeos-api/src/handlers/self_enrol_open.rs",
            "a key's first contact, judged against the open role and its bound",
        )],
    ),
];

#[test]
fn only_the_named_files_build_an_admission_the_applier_does_not_judge() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    for (variant, named) in UNJUDGED_ADMISSIONS {
        let mut found: Vec<String> = files
            .iter()
            .map(|path| {
                path.strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .filter(|path| path != "crates/engine/ryeos-node-runtime/src/act_applier/mod.rs")
            .filter(|path| {
                std::fs::read_to_string(root.join(path))
                    .unwrap_or_default()
                    .contains(variant)
            })
            .collect();
        found.sort();
        let named: Vec<&str> = named.iter().map(|(file, _)| *file).collect();
        assert_eq!(found, named, "a new file builds {variant}");
    }
}

/// The files that may make a live act's admission: only the handler
/// context's record of the call, so no handler states that its call was a
/// fresh act, or names a request digest, itself.
const LIVE_ADMISSION_MAKERS: &[&str] = &["crates/daemon/ryeos-app/src/live_act.rs"];

#[test]
fn only_the_handler_context_makes_a_live_admission() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut found: Vec<String> = files
        .iter()
        .filter(|path| {
            let text = product_text(path);
            calls(&text, "LiveAct::from_gate(") || calls(&text, "EnrolmentAct::from_gate(")
        })
        .map(|path| {
            path.strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    found.sort();
    assert_eq!(found, LIVE_ADMISSION_MAKERS);
}
