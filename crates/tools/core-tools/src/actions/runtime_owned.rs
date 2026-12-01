//! Runtime-owned path policy for the signing surfaces.
//!
//! Bundle publishing and operator signing both walk `.ryeos/` trees, but they have
//! different ownership boundaries. In a project tree, node runtime state and
//! signing secrets are not authoring source. In a bundle tree, declarative
//! node configuration is authoring source and must be signed by the bundle
//! publisher, while secret keys remain categorically excluded.
//!
//! Both boundaries reuse the sync-policy classifier in
//! `ryeos_state::project_sync`; no path list is duplicated here.

use std::path::Path;

use ryeos_engine::AI_DIR;
use ryeos_state::project_sync::{
    ProjectAiPathClass, classify_floor_path, is_live_execution_denied_only_path,
};

/// True when a `.ryeos/`-relative path is node runtime state or a signing secret,
/// and therefore never a signable authoring source.
///
/// Reuses `classify_floor_path`'s code-enforced floor:
/// - `NodeOwned` — `.ryeos/state`, `.ryeos/node/{schedules,routes,bundles}`;
/// - `NeverDeploySecret` — node identity/auth/vault;
/// - the live-execution-only roots: the node trust registry, operator key
///   material and remote pins.
///
/// The floor is exhaustive: runtime state and retired runtime-output locations
/// are reserved under `.ryeos/state/`, so nothing writes under `.ryeos/knowledge/`
/// at runtime and the whole `.ryeos/knowledge` surface stays authorable.
///
/// The `ignore` matcher is deliberately unused: runtime ownership is a floor,
/// independent of any project ignore file.
pub fn is_runtime_owned_ai_path(ai_rel_path: &str) -> bool {
    classify_floor_path(ai_rel_path).is_some() || is_live_execution_denied_only_path(ai_rel_path)
}

/// True when a `.ryeos/`-relative path is secret key material that must never be
/// signed or published as an item.
///
/// Bundle-owned declarative node configuration under `.ryeos/node/` is authoring
/// source and must be re-signed by the bundle publisher. This narrower policy
/// is therefore used by bundle publication, while project/operator signing
/// continues to use [`is_runtime_owned_ai_path`] to exclude node-owned state.
pub fn is_never_signable_secret_ai_path(ai_rel_path: &str) -> bool {
    matches!(
        classify_floor_path(ai_rel_path),
        Some(ProjectAiPathClass::NeverDeploySecret { .. })
    )
}

/// As [`is_runtime_owned_ai_path`], but taking an absolute file path plus the
/// `.ryeos/` root it lives under. Reconstructs the `.ryeos/<...>` relative form the
/// floor classifier expects. Returns `false` when `file_path` is not under
/// `ai_root` (the caller's walk guarantees it is; this is defensive).
pub fn is_runtime_owned_file(file_path: &Path, ai_root: &Path) -> bool {
    let Ok(rel) = file_path.strip_prefix(ai_root) else {
        return false;
    };
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    is_runtime_owned_ai_path(&format!("{AI_DIR}/{rel_str}"))
}

/// Absolute-path form of [`is_never_signable_secret_ai_path`].
pub fn is_never_signable_secret_file(file_path: &Path, ai_root: &Path) -> bool {
    let Ok(rel) = file_path.strip_prefix(ai_root) else {
        return false;
    };
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    is_never_signable_secret_ai_path(&format!("{AI_DIR}/{rel_str}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_owned_and_secret_paths_are_runtime_owned() {
        for p in [
            ".ryeos/state/threads/abc.json",
            ".ryeos/node/schedules/nightly.yaml",
            ".ryeos/node/routes/inbound.yaml",
            ".ryeos/node/bundles/core/manifest.yaml",
            ".ryeos/node/operator/signing/private_key.pem",
            ".ryeos/node/remotes/origin.yaml",
            ".ryeos/node/trust/signers/abc.yaml",
        ] {
            assert!(is_runtime_owned_ai_path(p), "expected runtime-owned: {p}");
        }
    }

    #[test]
    fn authoring_surfaces_are_not_runtime_owned() {
        for p in [
            ".ryeos/directives/hello.md",
            ".ryeos/tools/ryeos/core/fetch.yaml",
            ".ryeos/graphs/app/flow.yaml",
            ".ryeos/knowledge/app/notes.md",
        ] {
            assert!(!is_runtime_owned_ai_path(p), "expected signable: {p}");
        }
    }

    #[test]
    fn bundle_node_config_is_authoring_source_but_secrets_never_are() {
        for path in [
            ".ryeos/node/routes/execute.yaml",
            ".ryeos/node/schedules/nightly.yaml",
        ] {
            assert!(is_runtime_owned_ai_path(path));
            assert!(!is_never_signable_secret_ai_path(path));
        }
        assert!(!is_never_signable_secret_ai_path(
            ".ryeos/node/commands/start.yaml"
        ));

        for path in [
            ".ryeos/node/identity/private_key.pem",
            ".ryeos/node/auth/private_key.pem",
            ".ryeos/node/vault/private_key.pem",
        ] {
            assert!(is_never_signable_secret_ai_path(path));
        }
    }

    #[test]
    fn retired_runtime_transcript_locations_remain_node_owned_state() {
        // Retired transcript mirrors stay reserved under `.ryeos/state/`; old
        // output cannot silently become signable authored content.
        assert!(is_runtime_owned_ai_path(
            ".ryeos/state/threads/T-abc/transcript.md"
        ));
        assert!(is_runtime_owned_ai_path(
            ".ryeos/state/threads/T-abc/capabilities.md"
        ));
        assert!(is_runtime_owned_ai_path(".ryeos/state/graphs/flow/gr-1.md"));
    }

    #[test]
    fn knowledge_surface_is_entirely_signable() {
        // Nothing writes under `.ryeos/knowledge/` at runtime, so the whole
        // surface is authored source — including subtrees named `state`.
        assert!(!is_runtime_owned_ai_path(".ryeos/knowledge/state/notes.md"));
        assert!(!is_runtime_owned_ai_path(".ryeos/knowledge/state.md"));
        assert!(!is_runtime_owned_ai_path(
            ".ryeos/knowledge/stateful/notes.md"
        ));
    }

    #[test]
    fn absolute_file_form_maps_through_ai_root() {
        let ai_root = Path::new("/bundle/source/.ryeos");
        assert!(is_runtime_owned_file(
            Path::new("/bundle/source/.ryeos/node/schedules/x.yaml"),
            ai_root,
        ));
        assert!(!is_runtime_owned_file(
            Path::new("/bundle/source/.ryeos/directives/x.md"),
            ai_root,
        ));
        // Outside the root → defensively not runtime-owned.
        assert!(!is_runtime_owned_file(
            Path::new("/elsewhere/.ryeos/state/x.json"),
            ai_root,
        ));
    }
}
