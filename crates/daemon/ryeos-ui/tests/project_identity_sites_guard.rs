// The node's revised-item event names a project by identity and never carries
// a checkout path, and a stored checkout path never keys what a session is
// told. The guard reads the event's own source whole and pins the lines that
// would let a path back in, so the shape cannot change without this file
// changing with it.

use std::path::{Path, PathBuf};

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

fn workspace_file(relative: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    std::fs::read_to_string(Path::new(&root).join(relative))
        .unwrap_or_else(|error| panic!("read {relative}: {error}"))
}

/// The body of `pub struct ItemRevised { ... }`: the fields between its braces.
fn item_revised_fields(source: &str) -> Vec<String> {
    let start = source
        .find("pub struct ItemRevised {")
        .expect("ItemRevised is declared in item_revised.rs");
    let body = &source[start..];
    let end = body.find("\n}").expect("ItemRevised struct closes");
    body[..end]
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| line.starts_with("pub "))
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_revised_item_event_names_an_identity_and_carries_no_path() {
    let source = workspace_file("crates/daemon/ryeos-app/src/item_revised.rs");
    assert_eq!(
        item_revised_fields(&source),
        [
            "pub project: Option<ProjectIdentity>,",
            "pub item_ref: String,",
            "pub digest: Option<String>,",
            "pub revision: u64,",
            "pub change_set: Option<String>,",
        ],
        "ItemRevised may carry the project identity and the item's own fields only; a checkout path stays in RevisedAt, which never reaches a subscriber"
    );
}

#[test]
fn the_fan_out_matches_by_identity_and_asks_the_node_at_every_delivery() {
    let source = workspace_file("crates/daemon/ryeos-ui/src/item_hints.rs");
    let production = rust_source_text::production_text("item_hints.rs", &source);
    for required in [
        "authority.may_read(&key, event.project.as_ref())",
        "authority.checkout_identity(Path::new(&checkout)).as_ref() == project",
    ] {
        assert!(
            production.contains(required),
            "the fan-out no longer contains `{required}`"
        );
    }
    for forbidden in [
        "event.project.as_deref()",
        "Some(project.as_str())",
        "registered_project_id",
    ] {
        assert!(
            !production.contains(forbidden),
            "the fan-out compares projects by path or by a stored id again: `{forbidden}`"
        );
    }
}

#[test]
fn the_items_revised_handler_admits_the_checkout_path_before_using_it() {
    // The one request that names a checkout path is `items/revised`; the path
    // is admitted as a live project path before the handler reads anything
    // from it, and the event it produces carries the registry's identity,
    // resolved after admission, never the path it was given.
    let handler = workspace_file("crates/daemon/ryeos-api/src/handlers/items_revised.rs");
    let admit = handler
        .find("admit_handler_live_path(")
        .expect("items/revised admits the path it is given");
    let first_use = handler
        .find("project_root(&work_state, admitted")
        .expect("items/revised reads the checkout only from the admitted path");
    assert!(
        admit < first_use,
        "items/revised uses the checkout before admitting it"
    );
    assert!(
        handler.contains("registered_identity_for_checkout"),
        "items/revised stamps the identity the registry holds for the checkout"
    );
}

/// Production source with all test-only items removed.
fn production(relative: &str) -> String {
    let source = workspace_file(relative);
    rust_source_text::production_text(relative, &source)
}

#[test]
fn every_announcing_producer_takes_the_identity_from_the_registry() {
    // The three producers of a revised-item event: the operator's
    // `items/revised` handler, the runtime author service's announcement
    // (stamped where it is announced, in the daemon's UDS server) and the
    // startup reconcile (resolved in the daemon's main).
    for (file, required) in [
        (
            "crates/daemon/ryeos-api/src/handlers/items_revised.rs",
            "registered_identity_for_checkout",
        ),
        (
            "crates/bin/daemon/src/uds/server.rs",
            "registered_identity_for_checkout",
        ),
        (
            "crates/bin/daemon/src/main.rs",
            "registered_checkout_identities",
        ),
    ] {
        assert!(
            workspace_file(file).contains(required),
            "{file} no longer resolves the announced identity through `{required}`"
        );
    }
}

#[test]
fn no_revision_producer_builds_an_identity_of_its_own() {
    // `endorsed_project` derives the identity an endorsement records; that is
    // not an announced event. Nothing else on the announce path may construct
    // an identity, and the author service and the event module never do.
    for file in [
        "crates/daemon/ryeos-app/src/runtime_item_author_service.rs",
        "crates/daemon/ryeos-app/src/item_revised.rs",
        "crates/daemon/ryeos-ui/src/item_hints.rs",
    ] {
        let source = production(file);
        for forbidden in [
            "ProjectIdentity::new(",
            "ProjectIdentity {",
            "ProjectIdentity::from",
        ] {
            assert!(
                !source.contains(forbidden),
                "{file} builds a project identity with `{forbidden}`; announcements carry only the registry's"
            );
        }
    }
    let handler = production("crates/daemon/ryeos-api/src/handlers/items_revised.rs");
    let constructions = handler.matches("ProjectIdentity::new(").count();
    assert_eq!(
        constructions, 1,
        "items/revised may construct an identity only in endorsed_project"
    );
    let endorsed = handler
        .split("fn endorsed_project")
        .nth(1)
        .expect("endorsed_project exists");
    assert!(
        endorsed.contains("ProjectIdentity::new("),
        "the one identity construction must be inside endorsed_project"
    );
}

fn rust_sources(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap_or_else(|error| {
        panic!("read {}: {error}", directory.display());
    }) {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_sources(&path, found);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            found.push(path);
        }
    }
}

/// Statement chunks of `source` (split after `;`, `{` and `}`, with `//`
/// comments blanked) that mention the operator, call `principal_id()` and
/// compare with `==` or `!=`, each reported at the line where it starts.
fn find_hand_operator_key_comparisons(relative: &str, source: &str) -> Vec<String> {
    let code: String = source
        .split_inclusive('\n')
        .map(|line| match line.find("//") {
            Some(start) => {
                let newline = if line.ends_with('\n') { "\n" } else { "" };
                format!("{}{newline}", &line[..start])
            }
            None => line.to_owned(),
        })
        .collect();
    let mut comparisons = Vec::new();
    let mut offset = 0;
    for statement in code.split_inclusive([';', '{', '}']) {
        let compact: String = statement
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect();
        if compact.contains("operator")
            && compact.contains("principal_id()")
            && (statement.contains("==") || statement.contains("!="))
        {
            let leading = statement.len() - statement.trim_start().len();
            let line = code[..offset + leading]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count()
                + 1;
            comparisons.push(format!(
                "{relative}:{line}: {}",
                statement.split_whitespace().collect::<Vec<_>>().join(" ")
            ));
        }
        offset += statement.len();
    }
    comparisons
}

#[test]
fn the_operator_key_comparison_has_one_home_in_the_workspace() {
    // Whether a key is the configured local operator is decided by
    // `OperatorPublicIdentity::is_key`; no other code compares a key with the
    // operator's principal id by hand. A statement chunk keeps the receiver,
    // method call and comparison operator together even when rustfmt puts them
    // on separate lines.
    let multiline = "if operator\n    .principal_id()\n    == requesting_key\n{\n}\n";
    assert_eq!(
        find_hand_operator_key_comparisons("multiline.rs", multiline).len(),
        1,
        "a comparison split across lines is still one hand comparison"
    );
    let benign = "let id = operator.principal_id();\nif a == b {}\n// the operator's principal_id() == a key is decided\n// by is_key, never by hand\n";
    assert!(
        find_hand_operator_key_comparisons("benign.rs", benign).is_empty(),
        "separate statements do not combine into a comparison"
    );

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let exempt = [
        "crates/engine/ryeos-node-runtime/src/operator_identity.rs",
        "crates/daemon/ryeos-ui/tests/project_identity_sites_guard.rs",
    ];
    let mut files = Vec::new();
    rust_sources(&root.join("crates"), &mut files);
    assert!(files.len() > 100, "the walk found the workspace sources");
    let mut by_hand = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        if exempt.contains(&relative.as_str()) {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap_or_default();
        by_hand.extend(find_hand_operator_key_comparisons(&relative, &source));
    }
    assert!(
        by_hand.is_empty(),
        "a key is compared with the operator's principal id by hand; use OperatorPublicIdentity::is_key:\n{}",
        by_hand.join("\n")
    );
    let authority = workspace_file("crates/daemon/ryeos-app/src/operator_authority.rs");
    assert!(
        authority.matches("operator.is_key(").count() >= 2,
        "require_local_configured_operator and is_operator_key both use is_key"
    );
}

#[test]
fn every_revision_head_and_cursor_is_named_through_the_registry_resolver() {
    // A head or cursor keyed by a path built on the spot would drift from the
    // registration's identity and checkout id: no producer or reader builds
    // heads with the path-keyed default, and none names a checkout by its
    // canonical path.
    for file in [
        "crates/daemon/ryeos-api/src/handlers/items_revised.rs",
        "crates/daemon/ryeos-api/src/handlers/revisions.rs",
        "crates/daemon/ryeos-app/src/item_revised.rs",
        "crates/daemon/ryeos-app/src/runtime_item_author_service.rs",
        "crates/bin/daemon/src/uds/server.rs",
    ] {
        let text = production(file);
        for forbidden in [
            "PathKeys",
            "project_key(",
            "HeadKey::unregistered",
            "fs::canonicalize",
        ] {
            assert!(
                !text.contains(forbidden),
                "{file} names a checkout for the revision heads by `{forbidden}`; use the registry resolver"
            );
        }
        for constructor in ["RevisionHeads::for_reader(", "RevisionHeads::for_writer("] {
            for (at, _) in text.match_indices(constructor) {
                let statement_end = text[at..].find(';').map_or(text.len(), |end| at + end);
                let statement = &text[at..statement_end];
                assert!(
                    statement.contains("with_keys("),
                    "{file}: `{constructor}` is not followed by `.with_keys(` in the same statement"
                );
            }
        }
    }
    let registry = production("crates/daemon/ryeos-app/src/project_registry.rs");
    assert!(
        registry.contains("HeadKey::registered(identity, id)"),
        "the resolver no longer names a registered checkout by identity and checkout id"
    );
}

#[test]
fn the_ui_registry_and_saved_records_name_a_project_by_its_registered_key() {
    // No row of the UI's own id is minted, and no saved record or client type
    // keeps a field named for it. The binding subject's own `local_id` stays
    // with the binding rework.
    for file in [
        "crates/daemon/ryeos-ui/src/handlers/ui_projects.rs",
        "crates/daemon/ryeos-ui/src/handlers/ui_projects/reusable_surface.rs",
        "crates/daemon/ryeos-ui/src/test_support.rs",
        "crates/clients/base/src/surface/saved_surfaces.rs",
        "crates/clients/base/src/surface/view_sets.rs",
        "crates/clients/base/src/ui/dto.rs",
        "crates/clients/base/src/ui/view_model.rs",
    ] {
        let text = production(file);
        for forbidden in ["format!(\"prj_", "\"prj_{", "local_id"] {
            // The loader reads the earlier id only to delete what carries it,
            // and the binding subject keeps its own field.
            let allowed = forbidden == "local_id" && file.ends_with("/ui_projects.rs");
            assert!(
                allowed || !text.contains(forbidden),
                "{file} names a project by `{forbidden}`; rows are keyed by the registered key"
            );
        }
    }
    let rows = production("crates/daemon/ryeos-ui/src/handlers/ui_projects/registry_rows.rs");
    assert!(
        rows.contains("project_not_registered"),
        "adding a folder no node registration holds no longer refuses with `project_not_registered`"
    );
}
