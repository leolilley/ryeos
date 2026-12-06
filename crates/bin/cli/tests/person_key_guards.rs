//! Source guards for the person wallet.
//!
//! - Every CLI site that touches a person key goes through the resolver; the
//!   sites that still read a key themselves are named and each unlocks first.
//! - The daemon holds no person key.
//! - The wallet's password and consent paths never read standard input, so
//!   piped input cannot type a password or consent for the person.
//! - Every offline operation marked authority-bearing signs under a step-up
//!   domain, and the domain ids the node and the wallet each name agree.
//!
//! The tests read files only.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ryeos_client_transport::wallet::domains::{
    NOT_STEP_UP, OFFLINE_OPERATION_AUTHORITY_DOMAIN, OFFLINE_OPERATION_DOMAIN, framing_of,
    requires_step_up,
};
use ryeos_node::offline_operation::contract::{
    AUTHORITY_REQUEST_DOMAIN, REQUEST_DOMAIN, REQUEST_SCHEMA, RequestBody,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("repository root above crates/bin/cli")
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("directory entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "target" && !name.starts_with('.') {
                rust_files(&path, out);
            }
        } else if name.ends_with(".rs") {
            out.push(path);
        }
    }
}

/// The production part of a source file: everything before its test module.
/// A single `#[cfg(test)]` item earlier in the file (a test-only constructor)
/// does not end the production text.
fn production_text(path: &Path) -> String {
    let text = std::fs::read_to_string(path).expect("read source");
    match text.find("\n#[cfg(test)]\nmod ") {
        Some(index) => text[..index].to_owned(),
        None => text,
    }
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

/// Files under `dir` (relative to the repo) whose production text contains
/// `needle`, sorted.
fn files_containing(dir: &str, needle: &str) -> Vec<String> {
    let root = repo_root();
    let mut files = Vec::new();
    rust_files(&root.join(dir), &mut files);
    let mut found: Vec<String> = files
        .iter()
        .filter(|path| production_text(path).contains(needle))
        .map(|path| relative(&root, path))
        .collect();
    found.sort();
    found
}

#[test]
fn the_cli_files_that_use_the_person_key_resolver_are_pinned() {
    let needle = ["person_key", "::"].concat();
    assert_eq!(
        files_containing("crates/bin/cli/src", &needle),
        [
            "crates/bin/cli/src/agent.rs",
            "crates/bin/cli/src/client_key.rs",
            "crates/bin/cli/src/lifecycle_bundle_resign.rs",
            "crates/bin/cli/src/lifecycle_bundle_staging.rs",
            "crates/bin/cli/src/lifecycle_commands.rs",
            "crates/bin/cli/src/lifecycle_key_link.rs",
            "crates/bin/cli/src/lifecycle_offline_operation.rs",
            "crates/bin/cli/src/lifecycle_principal_authoring.rs",
            "crates/bin/cli/src/lifecycle_registry.rs",
            "crates/bin/cli/src/lifecycle_trust.rs",
            "crates/bin/cli/src/offline_apply.rs",
            "crates/bin/cli/src/tty/mod.rs",
            "crates/bin/cli/src/tty/onboarding_journal.rs",
        ]
    );
}

#[test]
fn the_cli_never_loads_a_person_key_directly_and_item_signing_has_a_closed_caller_list() {
    // No CLI production code reads a key file with the ordinary loader.
    let needle = ["load_signing", "_key("].concat();
    assert_eq!(
        files_containing("crates/bin/cli/src", &needle),
        Vec::<String>::new()
    );
    // Items are signed in this process only with a key opened after a
    // consent: the opener has no unconsented form left, and the callers of the
    // consented one are pinned.
    let fresh = ["fresh_item_signing", "_key("].concat();
    assert_eq!(
        files_containing("crates/bin/cli/src", &fresh),
        Vec::<String>::new()
    );
    let consented = ["consented_item_signing", "_key("].concat();
    assert_eq!(
        files_containing("crates/bin/cli/src", &consented),
        [
            "crates/bin/cli/src/client_key.rs",
            "crates/bin/cli/src/lifecycle_bundle_resign.rs",
            "crates/bin/cli/src/lifecycle_trust.rs",
            "crates/bin/cli/src/person_key.rs",
        ]
    );
}

#[test]
fn the_transport_and_the_web_client_read_no_key_file_outside_the_wallet() {
    let needle = ["load_signing", "_key"].concat();
    assert_eq!(
        files_containing("crates/clients/transport/src", &needle),
        Vec::<String>::new()
    );
    assert_eq!(
        files_containing("crates/clients/web/src", &needle),
        Vec::<String>::new()
    );
    // The local web client signs through the transport's signer, which is the
    // wallet resolver.
    let web = std::fs::read_to_string(repo_root().join("crates/clients/web/src/bin/web.rs"))
        .expect("read web.rs");
    assert!(web.contains("signing::Signer::load_agent_only("));
    assert!(!web.contains("Signer::load("));
}

#[test]
fn the_daemon_holds_no_person_key() {
    let needles: Vec<String> = [
        "operator_signing_key_path",
        "CLIENT_KEY_ENV",
        "RYEOS_CLIENT_KEY",
        "ryeos_client_transport",
        "wallet_host",
        "PersonSigner",
    ]
    .iter()
    .map(|needle| (*needle).to_owned())
    .collect();
    let root = repo_root();
    for dir in [
        "crates/bin/daemon/src",
        "crates/daemon/ryeos-api/src",
        "crates/daemon/ryeos-app/src",
    ] {
        let mut files = Vec::new();
        rust_files(&root.join(dir), &mut files);
        for file in files {
            let name = relative(&root, &file);
            if name.contains("test_support") || name.ends_with("_tests.rs") {
                continue;
            }
            let text = production_text(&file);
            for needle in &needles {
                assert!(!text.contains(needle.as_str()), "{name} names `{needle}`");
            }
        }
    }
    for manifest in [
        "crates/bin/daemon/Cargo.toml",
        "crates/daemon/ryeos-api/Cargo.toml",
        "crates/daemon/ryeos-app/Cargo.toml",
        "crates/daemon/ryeos-node/Cargo.toml",
        "crates/engine/ryeos-node-runtime/Cargo.toml",
    ] {
        let text = std::fs::read_to_string(root.join(manifest)).expect("read manifest");
        assert!(
            !text.contains("ryeos-client-transport"),
            "{manifest} depends on the client transport, which holds the wallet"
        );
    }
}

fn request_for(operation: &str) -> RequestBody {
    RequestBody {
        schema: REQUEST_SCHEMA.to_owned(),
        node_fingerprint: "a".repeat(64),
        signer_fingerprint: "b".repeat(64),
        signer_grant_digest: None,
        signer_origin_site_id: None,
        operation: operation.to_owned(),
        arguments: serde_json::json!({}),
        inputs: BTreeMap::new(),
        expected_result: BTreeMap::new(),
        precondition: BTreeMap::new(),
        issued_at: "2026-10-28T00:00:00Z".to_owned(),
        not_after: "2026-10-28T01:00:00Z".to_owned(),
    }
}

#[test]
fn the_node_and_the_wallet_name_the_same_offline_operation_domains() {
    assert_eq!(REQUEST_DOMAIN, OFFLINE_OPERATION_DOMAIN);
    assert_eq!(AUTHORITY_REQUEST_DOMAIN, OFFLINE_OPERATION_AUTHORITY_DOMAIN);
    assert!(framing_of(REQUEST_DOMAIN).is_some());
    assert!(framing_of(AUTHORITY_REQUEST_DOMAIN).is_some());
}

#[test]
fn every_authority_bearing_offline_operation_signs_under_a_step_up_domain() {
    let operations = ryeos_node::offline_operation::table::operations();
    assert!(
        operations.iter().any(|spec| spec.authority_bearing),
        "the table marks no operation authority-bearing"
    );
    for spec in operations {
        let domain = request_for(spec.id).signing_domain();
        assert!(
            framing_of(domain).is_some(),
            "{}: {domain} is not a wallet domain",
            spec.id
        );
        if spec.authority_bearing {
            assert!(
                requires_step_up(domain),
                "{} is authority-bearing but signs under the routine domain {domain}",
                spec.id
            );
        } else {
            assert!(
                NOT_STEP_UP.contains(&domain),
                "{} changes no authority but signs under a step-up domain",
                spec.id
            );
        }
    }
    // An operation this build does not know signs under the step-up domain.
    assert!(requires_step_up(
        request_for("not.an.operation").signing_domain()
    ));
}

#[test]
fn signing_without_a_domain_has_a_closed_caller_list() {
    // Attestation testimony and admission claims carry no signing domain, so
    // they are the stated exception: signed in the command's own process after
    // a password prompt, never by the agent.
    let needle = ["sign_undomained", "_in_process"].concat();
    let mut found = files_containing("crates", &needle);
    found.sort();
    assert_eq!(
        found,
        [
            "crates/bin/cli/src/client_handlers.rs",
            "crates/clients/transport/src/signing.rs",
            "crates/clients/transport/src/wallet/resolver.rs",
        ]
    );
}

#[test]
fn a_prompted_password_lives_in_process_memory_only() {
    let root = repo_root();
    let prompt = production_text(&root.join("crates/clients/transport/src/wallet/prompt.rs"));
    for forbidden in [
        "std::fs",
        "File::",
        "env::set_var",
        "env::var",
        "write_all",
        "atomic_write",
    ] {
        assert!(
            !prompt.contains(forbidden),
            "the prompt module must not use `{forbidden}`: a password is never put on disk or in the environment"
        );
    }
    // The only caching is the process unlock, a once-per-process value held in
    // zeroing memory, and only the in-process path installs it.
    let resolver = production_text(&root.join("crates/clients/transport/src/wallet/resolver.rs"));
    assert_eq!(resolver.matches("remember_for_process(").count(), 1);
    // A long-running mode refuses to prompt at all, so it can never cache.
    assert!(resolver.contains("RefusingPrompt"));
    assert!(resolver.contains("resolve_agent_only"));
}

#[test]
fn core_tools_loads_a_person_key_only_through_the_one_prompted_path() {
    // The publisher/operator key for item signing goes through
    // `build_bundle::load_signing_key`, which opens a key file with
    // `lillux::item_signing`. No other production code in core-tools loads a
    // key file with the ordinary loader (the remaining loads are in tests).
    let direct = ["lillux::crypto::load_signing", "_key("].concat();
    assert_eq!(
        files_containing("crates/tools/core-tools/src", &direct),
        Vec::<String>::new()
    );
    let root = repo_root();
    let build = production_text(&root.join("crates/tools/core-tools/src/actions/build_bundle.rs"));
    assert!(build.contains(&["consented_item_signing", "_key_at_terminal("].concat()));
    let dev = ["lillux::crypto::load_signing", "_key("].concat();
    assert!(!build.contains(&dev));
}

/// Files under `dir` (relative to the repo) whose production text calls
/// `name(`: a definition (`fn name(`) is not a call. Sorted.
fn callers_of(dir: &str, name: &str) -> Vec<String> {
    let root = repo_root();
    let mut files = Vec::new();
    rust_files(&root.join(dir), &mut files);
    let mut found: Vec<String> = files
        .iter()
        .filter(|path| text_calls(&production_text(path), name))
        .map(|path| relative(&root, path))
        .collect();
    found.sort();
    found
}

/// Whether `text` calls `name(` anywhere other than a `fn` definition.
fn text_calls(text: &str, name: &str) -> bool {
    let call = format!("{name}(");
    text.match_indices(&call)
        .any(|(at, _)| !text[..at].ends_with("fn "))
}

#[test]
fn a_person_item_key_is_opened_only_through_a_consent() {
    // Opening a key file for item signing without a consent has no production
    // caller but the one core-tools test-build seam; every other opener names
    // the targets, asks at the controlling terminal (or takes the exact
    // --consent-count) and journals the form it was given.
    let seam = ["item_signing_key_with", "_unlock"].concat();
    assert_eq!(
        callers_of("crates", &seam),
        ["crates/tools/core-tools/src/actions/build_bundle.rs"]
    );
    for removed in [
        ["fresh_item_signing", "_key"].concat(),
        ["fresh_signing", "_key"].concat(),
    ] {
        assert_eq!(
            callers_of("crates", &removed),
            Vec::<String>::new(),
            "{removed} opened an item key with no consent"
        );
    }
    let consented = ["consented_item_signing", "_key"].concat();
    assert_eq!(
        callers_of("crates", &consented),
        [
            "crates/bin/cli/src/client_key.rs",
            "crates/bin/cli/src/lifecycle_bundle_resign.rs",
            "crates/bin/cli/src/lifecycle_trust.rs",
            "crates/kernel/lillux/src/item_signing.rs",
        ]
    );
    assert_eq!(
        callers_of("crates", &format!("{consented}_at_terminal")),
        [
            "crates/bin/cli/src/person_key.rs",
            "crates/tools/core-tools/src/actions/build_bundle.rs",
        ]
    );
}

#[test]
fn a_planted_unconsented_opener_is_caught() {
    let name = ["fresh_item_signing", "_key"].concat();
    let planted =
        format!("fn sign() {{ let key = lillux::item_signing::{name}(path, None, ask); }}");
    assert!(text_calls(&planted, &name));
    let definition = format!("pub fn {name}(path: &Path) {{}}");
    assert!(!text_calls(&definition, &name));
    assert!(!text_calls("fn other() {}", &name));
}

/// The wallet's password and consent sources: the terminal reader, the key
/// file and its unlock seams, the consent signer, the wallet client and the
/// CLI's key loaders.
const WALLET_INPUT_FILES: &[&str] = &[
    "crates/kernel/lillux/src/wallet_host.rs",
    "crates/kernel/lillux/src/item_signing.rs",
    "crates/kernel/lillux/src/crypto/key_file.rs",
    "crates/kernel/lillux/src/crypto/test_unlock.rs",
    "crates/clients/transport/src/wallet",
    "crates/bin/cli/src/person_key.rs",
    "crates/bin/cli/src/client_key.rs",
    "crates/bin/cli/src/agent.rs",
];

/// Whether `text` reads this process's standard input: the std handle, the
/// stdin device path, or descriptor 0 taken raw. Configuring a child's stdin
/// (`.stdin(Stdio::null())`) is not a read.
fn reads_stdin(text: &str) -> bool {
    let needles = [
        ["std", "in()"].concat(),
        ["St", "din"].concat(),
        ["Stdin", "Lock"].concat(),
        ["/dev/", "stdin"].concat(),
        ["/proc/self/fd/", "0"].concat(),
        ["STDIN", "_FILENO"].concat(),
        ["from_raw_fd", "(0)"].concat(),
        ["BorrowedFd::borrow_raw", "(0)"].concat(),
    ];
    text.lines().any(|line| {
        let code = line.split("//").next().unwrap_or("");
        needles.iter().any(|needle| code.contains(needle.as_str()))
    })
}

#[test]
fn the_wallet_password_and_consent_paths_never_read_stdin() {
    let root = repo_root();
    let mut files = Vec::new();
    for entry in WALLET_INPUT_FILES {
        let path = root.join(entry);
        assert!(path.exists(), "{entry} is gone; update the list");
        if path.is_dir() {
            rust_files(&path, &mut files);
        } else {
            files.push(path);
        }
    }
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(
            !reads_stdin(&text),
            "{} reads standard input; the wallet reads only the controlling terminal",
            file.strip_prefix(&root).unwrap().display()
        );
    }
}

#[test]
fn a_planted_stdin_read_is_caught() {
    let call = ["std::io::std", "in()"].concat();
    assert!(reads_stdin(&format!(
        "let mut line = String::new(); {call}.read_line(&mut line);"
    )));
    assert!(reads_stdin(&format!(
        "File::open(\"{}\")",
        ["/dev/", "stdin"].concat()
    )));
    assert!(reads_stdin(&format!(
        "unsafe {{ File::{}(0) }}",
        "from_raw_fd"
    )));
    assert!(reads_stdin(&format!(
        "libc::read(libc::{}, buf)",
        ["STDIN", "_FILENO"].concat()
    )));
    assert!(!reads_stdin("command.stdin(Stdio::null());"));
    assert!(!reads_stdin(&format!("// never {call}")));
}

/// The one CLI file that authors principal-record events.
const PRINCIPAL_AUTHORING_FILE: &str = "crates/bin/cli/src/lifecycle_principal_authoring.rs";

/// Whether `text` loads, opens or reads a key file itself, by any of the
/// loaders and readers a key goes through.
fn touches_a_key_file(text: &str) -> bool {
    [
        ["load_signing", "_key"].concat(),
        ["key_file", "::"].concat(),
        ["item_signing", "_key"].concat(),
        ["consented_item", "_signing"].concat(),
        ["open_in", "_process"].concat(),
        ["sign_undomained", "_in_process"].concat(),
        ["PRIVATE", " KEY"].concat(),
        [".p", "em"].concat(),
    ]
    .iter()
    .any(|needle| text.contains(needle.as_str()))
}

#[test]
fn the_principal_event_verbs_sign_only_through_the_wallet_resolver() {
    let root = repo_root();
    let text = production_text(&root.join(PRINCIPAL_AUTHORING_FILE));
    // No loader, key-file reader or item signer is named: the only way to a
    // signature is the resolver.
    assert!(!touches_a_key_file(&text));
    // Exactly one place asks for a signature, through `person_key`, by domain.
    assert_eq!(text.matches(".sign_in_domain(").count(), 1);
    assert_eq!(text.matches("person_key::resolve_with_prompt(").count(), 1);
    assert_eq!(text.matches("person_key::public_of(").count(), 1);
    // The signed bytes are built by the engine from the event body.
    assert!(text.contains("signing_domain_and_payload()"));
    // The call sites of the engine's event signing helpers are pinned: this
    // file is the only CLI code that builds a principal event signature.
    assert_eq!(
        files_containing("crates/bin/cli/src", "signing_domain_and_payload("),
        [PRINCIPAL_AUTHORING_FILE]
    );
    assert_eq!(
        files_containing("crates/bin/cli/src", "PrincipalEventBody {"),
        [PRINCIPAL_AUTHORING_FILE]
    );
    // `SignedPrincipalEvent::sign` takes private keys; the CLI never calls it.
    assert_eq!(
        files_containing("crates/bin/cli/src", "SignedPrincipalEvent::sign("),
        Vec::<String>::new()
    );
}

#[test]
fn a_planted_direct_key_load_in_the_event_verbs_is_caught() {
    let load = ["let key = lillux::crypto::load_signing", "_key(path)?;"].concat();
    assert!(touches_a_key_file(&load));
    let opener = ["key_file", "::open_path(path, &unlock)"].concat();
    assert!(touches_a_key_file(&opener));
    assert!(!touches_a_key_file(
        "let person = crate::person_key::resolve_with_prompt(&path, prompt)?;"
    ));
}

#[test]
fn the_wallet_signs_principal_events_under_the_engines_domain_and_asks_again() {
    use ryeos_client_transport::wallet::domains::{Framing, PRINCIPAL_EVENT_DOMAIN};
    assert_eq!(
        PRINCIPAL_EVENT_DOMAIN,
        ryeos_engine::trust::PRINCIPAL_EVENT_DOMAIN
    );
    assert_eq!(
        framing_of(PRINCIPAL_EVENT_DOMAIN),
        Some(Framing::DigestOfPrefixed)
    );
    assert!(requires_step_up(PRINCIPAL_EVENT_DOMAIN));
    assert!(!NOT_STEP_UP.contains(&PRINCIPAL_EVENT_DOMAIN));
}
