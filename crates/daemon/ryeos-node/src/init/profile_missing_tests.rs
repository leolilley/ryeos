//! A fresh node is never given a profile by default: a first initialization
//! that names none is refused with a typed code before it writes any node
//! state. The only file left is the init lock every attempt takes.

use super::*;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .find(|p| p.join("bundles").is_dir())
        .expect("workspace root with bundles/ directory")
        .to_path_buf()
}

fn files_under(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found
}

#[test]
fn a_fresh_root_with_no_profile_is_refused_typed_and_nothing_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let opts = InitOptions {
        app_root: state.clone(),
        bind: None,
        uds_path: None,
        source_dir: workspace_root().join("bundles"),
        trust_files: vec![workspace_root().join(".dev-keys/PUBLISHER_DEV_TRUST.toml")],
        node_profile: None,
        host_class: None,
        substrate_identity: Some(
            SubstrateIdentity::new(format!("sha256:{}", "1".repeat(64)), 1, None, None).unwrap(),
        ),
        replace_node_policy_generation: false,
        policy_carry: Default::default(),
        replace_substrate_identity: false,
        confirm_substrate_identity_replacement: false,
        invalidate_bindings: Vec::new(),
        skip_preflight: true,
    };

    let error = run_init(&opts).expect_err("a fresh root with no profile must be refused");
    let text = format!("{error:#}");
    assert!(
        text.contains("init_node_profile_missing:"),
        "untyped refusal: {text}"
    );
    assert_eq!(
        files_under(&state),
        vec![state.join(".ryeos/state/operator.lock")],
        "a refused first initialization wrote files"
    );
}
