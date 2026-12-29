//! The authority gate table's probes of the two offline-operation caller
//! checks: the envelope's signer admission and a handler's own test that the
//! node's operator signed. Each case is one signer of a request; the answers
//! must equal the check's `today` cells in the gate table.

use super::*;

const GATE_TABLE: &str = "crates/daemon/ryeos-ui/tests/authority_gate_table.yaml";
const ADMIT_SIGNER: &str = "offline_operation::envelope::admit_signer";
const OPERATOR_AUTHORIZED: &str = "offline_operation::HandlerContext::operator_authorized";
const OTHER_SITE: &str = "site:origin-b";

/// The `today` cells the gate table records for `callee`.
fn recorded(callee: &str) -> BTreeMap<String, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join(GATE_TABLE);
    let text = std::fs::read_to_string(&path).unwrap();
    let table: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
    table["probes"]
        .as_sequence()
        .into_iter()
        .flatten()
        .find(|probe| probe["callee"].as_str() == Some(callee))
        .map(|probe| serde_yaml::from_value(probe["today"].clone()).unwrap())
        .unwrap_or_default()
}

fn assert_recorded(callee: &str, live: BTreeMap<String, String>) {
    assert_eq!(
        recorded(callee),
        live,
        "the gate table's cells for {callee} differ; live cells:\n{}",
        serde_yaml::to_string(&live).unwrap()
    );
}

/// The application's answer: `admit` when nothing was refused, else the
/// refusal's reason.
fn outcome(fx: &Fixture) -> String {
    match fx.refusals().first() {
        None => "admit".to_owned(),
        Some(refusal) => format!(
            "refuse:{}",
            serde_json::to_value(refusal.body.reason)
                .unwrap()
                .as_str()
                .unwrap()
        ),
    }
}

fn local_client_grant(fx: &Fixture, key: &Ed25519SigningKey) -> String {
    let fp = fingerprint(key);
    let encoded = base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes());
    let directory = authorized_keys_dir(fx.path());
    reconcile_authorized_key_toml_scopes(
        &directory,
        &fp,
        &encoded,
        &ryeos_node_runtime::identity::GrantContent::for_tests(
            "local client",
            &[RESTART_SCOPE.to_owned()],
        ),
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        &fx.node,
        WildcardPolicy::Reject,
        false,
        None,
        true,
    )
    .unwrap();
    lillux::sha256_hex(&std::fs::read(directory.join(format!("{fp}.toml"))).unwrap())
}

fn remote_node_grant(fx: &Fixture, key: &Ed25519SigningKey) -> String {
    let fp = fingerprint(key);
    let encoded = base64::engine::general_purpose::STANDARD.encode(key.public_key().raw_bytes());
    ryeos_node_runtime::identity::write_authorized_remote_node_key_toml(
        &authorized_keys_dir(fx.path()),
        &fp,
        &encoded,
        &ryeos_node_runtime::identity::GrantContent::for_tests("peer", &[RESTART_SCOPE.to_owned()]),
        "2026-01-01T00:00:00Z",
        &ryeos_node_runtime::identity::GrantTerms::for_tests(),
        SITE,
        fx.node.signing_key(),
    )
    .unwrap();
    lillux::sha256_hex(
        &std::fs::read(authorized_keys_dir(fx.path()).join(format!("{fp}.toml"))).unwrap(),
    )
}

/// One signer case of `node.allow-restart`, applied.
fn signer_case(case: &str) -> String {
    let fx = fixture();
    let operation = "node.allow-restart";
    let request = match case {
        "local_operator" => fx.sign(fx.restart_body()),
        "local_key_naming_an_origin_site" => {
            let mut body = fx.restart_body();
            body.signer_origin_site_id = Some(SITE.to_owned());
            fx.sign(body)
        }
        "remote_principal_exact_scope"
        | "remote_principal_other_origin"
        | "remote_principal_other_grant" => {
            let (key, grant) = fx.remote_principal(&[RESTART_SCOPE], SITE, WildcardPolicy::Reject);
            let (grant, site) = match case {
                "remote_principal_other_origin" => (grant, OTHER_SITE),
                "remote_principal_other_grant" => ("a".repeat(64), SITE),
                _ => (grant, SITE),
            };
            SignedRequest::sign(fx.remote_body(&key, &grant, site, operation), &key).unwrap()
        }
        "remote_node" => {
            let key = lillux::crypto::generate_signing_key();
            let grant = remote_node_grant(&fx, &key);
            SignedRequest::sign(fx.remote_body(&key, &grant, SITE, operation), &key).unwrap()
        }
        "local_client" => {
            let key = lillux::crypto::generate_signing_key();
            let grant = local_client_grant(&fx, &key);
            SignedRequest::sign(fx.remote_body(&key, &grant, SITE, operation), &key).unwrap()
        }
        "unknown_key" => {
            let key = lillux::crypto::generate_signing_key();
            SignedRequest::sign(fx.remote_body(&key, &"a".repeat(64), SITE, operation), &key)
                .unwrap()
        }
        other => panic!("no signer case {other}"),
    };
    fx.drop_request(&request);
    fx.run();
    outcome(&fx)
}

#[test]
fn the_envelopes_signer_admission_answers_as_the_gate_table_records() {
    let cases = [
        "local_operator",
        "local_key_naming_an_origin_site",
        "remote_principal_exact_scope",
        "remote_principal_other_origin",
        "remote_principal_other_grant",
        "remote_node",
        "local_client",
        "unknown_key",
    ];
    let live = cases
        .iter()
        .map(|case| ((*case).to_owned(), signer_case(case)))
        .collect();
    assert_recorded(ADMIT_SIGNER, live);
}

/// A handler's test that the node's operator signed the request it applies.
fn operator_case(fx: &Fixture, signer: &Ed25519SigningKey) -> String {
    let mut body = fx.restart_body();
    body.signer_fingerprint = fingerprint(signer);
    let signed = SignedRequest::sign(body.clone(), signer).unwrap();
    let lock = StateLock::acquire(&default_lock_path(fx.path())).unwrap();
    let inputs = crate::offline_operation::table::VerifiedInputs::new(BTreeMap::new());
    let context = crate::offline_operation::table::HandlerContext {
        app_root: fx.path(),
        state_lock: &lock,
        request: &body,
        signed: &signed,
        request_digest: &"b".repeat(64),
        inputs: &inputs,
        host: &BareHost,
        node: &fx.node,
        arrived_local: false,
        receipt: None,
    };
    match context.operator_authorized() {
        Ok(_) => "admit".to_owned(),
        Err(error) => {
            let text = error.to_string();
            match text.split_once(':') {
                Some((code, _))
                    if !code.is_empty()
                        && code.chars().all(|c| c.is_ascii_lowercase() || c == '_') =>
                {
                    format!("refuse:{code}")
                }
                _ => "refuse:untyped".to_owned(),
            }
        }
    }
}

#[test]
fn the_operator_signed_test_answers_as_the_gate_table_records() {
    let fx = fixture();
    let other = lillux::crypto::generate_signing_key();
    let live = BTreeMap::from([
        (
            "local_operator".to_owned(),
            operator_case(&fx, &fx.operator),
        ),
        ("other_key".to_owned(), operator_case(&fx, &other)),
    ]);
    assert_recorded(OPERATOR_AUTHORIZED, live);
}

/// Every file under `root` with its length, so a refused handler can be shown
/// to have written nothing.
fn tree(root: &Path) -> BTreeMap<String, u64> {
    fn walk(dir: &Path, root: &Path, out: &mut BTreeMap<String, u64>) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, root, out);
            } else if let Ok(meta) = entry.metadata() {
                out.insert(
                    path.strip_prefix(root).unwrap().display().to_string(),
                    meta.len(),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// A key whose grant covers the exact re-anchor scope clears the envelope, but
/// the handler writes a document recording the operator's consent, so it
/// refuses any signer but the node's own operator before anything is written:
/// nothing is left for the chain verify (which resolves signers through the
/// operator lineage) to refuse afterwards.
#[test]
fn a_granted_key_that_is_not_the_operator_is_refused_by_the_reanchor_handler_and_nothing_is_written()
 {
    let fx = fixture();
    let other = lillux::crypto::generate_signing_key();
    let mut body = fx.body("node.capacity.reanchor", json!({"reason": "move"}));
    body.signer_fingerprint = fingerprint(&other);
    let signed = SignedRequest::sign(body.clone(), &other).unwrap();
    let lock = StateLock::acquire(&default_lock_path(fx.path())).unwrap();
    let inputs = crate::offline_operation::table::VerifiedInputs::new(BTreeMap::new());
    let context = crate::offline_operation::table::HandlerContext {
        app_root: fx.path(),
        state_lock: &lock,
        request: &body,
        signed: &signed,
        request_digest: &"c".repeat(64),
        inputs: &inputs,
        host: &BareHost,
        node: &fx.node,
        arrived_local: true,
        receipt: None,
    };
    let before = tree(fx.path());
    let error = crate::offline_operation::handlers::capacity_reanchor(&context)
        .expect_err("a key that is not the operator cannot re-anchor");
    assert!(
        error
            .to_string()
            .starts_with("consent_signer_not_operator:"),
        "{error:#}"
    );
    assert_eq!(tree(fx.path()), before, "the refusal wrote nothing");
}
