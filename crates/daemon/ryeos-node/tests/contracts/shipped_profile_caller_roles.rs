//! Every shipped init profile names the roles of a caller with no key and of
//! an unknown key on each path, in a section the node accepts, and each role it
//! names is a role item that a bundle the profile installs ships and that
//! reads. The values follow
//! what each profile serves today: the no-key role reaches what its keyless
//! routes reach (the UI's routes only where the profile installs the UI), an
//! admission token is capped at `full` only where the profile admits by token,
//! and no profile enrols listed keys or gives an open first contact a role.

use std::collections::BTreeSet;
use std::path::PathBuf;

use ryeos_node_runtime::node_policy::sections::caller_roles;
use ryeos_node_runtime::role::Role;

fn bundles_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../bundles")
}

fn yaml(path: &std::path::Path) -> serde_yaml::Value {
    let text = std::fs::read_to_string(path).unwrap();
    serde_yaml::from_str(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The bundle that ships each caller role: the UI's no-key role ships with
/// the UI, whose routes it opens, and the public page's with the page.
fn bundle_of(name: &str) -> &'static str {
    match name {
        "no-key-ui" => "ryeos-ui",
        "no-key-public" => "ryeos-public",
        _ => "core",
    }
}

fn core_role(name: &str) -> Role {
    let path = bundles_dir().join(format!("{}/.ryeos/node/roles/{name}.yaml", bundle_of(name)));
    assert!(path.is_file(), "no role item {name} in {}", bundle_of(name));
    Role::parse(name, &yaml(&path)).unwrap_or_else(|error| panic!("role {name}: {error}"))
}

fn names(role: &Role) -> BTreeSet<String> {
    role.capabilities.iter().map(|c| c.name.clone()).collect()
}

const KEYLESS_SERVICES: [&str; 5] = [
    "ryeos.execute.service.health/status",
    "ryeos.execute.service.identity/public_key",
    "ryeos.execute.service.admission/claim",
    "ryeos.execute.service.external-execution/channel-attach",
    "ryeos.execute.service.external-execution/channel-exchange",
];

/// The `/published` read shapes a keyless caller reaches on every shipped
/// profile today; the node descriptor shape is not among them.
const KEYLESS_PUBLISHED: [&str; 4] = [
    "ryeos.read.published.list",
    "ryeos.read.published.index",
    "ryeos.read.published.describe",
    "ryeos.read.published.blob",
];

const KEYLESS_UI: [&str; 3] = [
    "ryeos.execute.service.ui/launch",
    "ryeos.serve.route.ui/index",
    "ryeos.serve.route.ui/assets",
];

const KEYLESS_PUBLIC: [&str; 1] = ["ryeos.serve.route.public/front"];

/// The public page's no-key role is the core no-key role and the page's front
/// route, capability for capability, scope and condition: a capability added
/// to the core role fails here until the page's role follows.
#[test]
fn the_public_page_no_key_role_is_the_core_role_and_the_front_route_only() {
    let core = core_role("no-key");
    let public = core_role("no-key-public");
    let mut held: Vec<_> = public
        .capabilities
        .iter()
        .filter(|c| !KEYLESS_PUBLIC.contains(&c.name.as_str()))
        .collect();
    let mut expected: Vec<_> = core.capabilities.iter().collect();
    held.sort_by(|a, b| a.name.cmp(&b.name));
    expected.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(held, expected, "the core no-key capabilities, unchanged");
    let front: Vec<_> = public
        .capabilities
        .iter()
        .filter(|c| KEYLESS_PUBLIC.contains(&c.name.as_str()))
        .collect();
    assert_eq!(front.len(), KEYLESS_PUBLIC.len());
    assert!(front.iter().all(|c| {
        matches!(c.scope, ryeos_node_runtime::grant_body::GrantScope::Any)
            && !c.pass_on
            && c.conditions.is_empty()
    }));
    assert_eq!(public.capabilities.len(), core.capabilities.len() + 1);
    assert!(!public.expiry_required);
}

#[test]
fn the_no_key_roles_hold_exactly_what_the_keyless_routes_reach() {
    let core: BTreeSet<String> = KEYLESS_SERVICES
        .into_iter()
        .chain(KEYLESS_PUBLISHED)
        .map(str::to_owned)
        .collect();
    assert_eq!(names(&core_role("no-key")), core);
    let ui: BTreeSet<String> = KEYLESS_SERVICES
        .into_iter()
        .chain(KEYLESS_PUBLISHED)
        .chain(KEYLESS_UI)
        .map(str::to_owned)
        .collect();
    assert_eq!(names(&core_role("no-key-ui")), ui);
    for role in ["no-key", "no-key-ui", "no-key-public"].map(core_role) {
        assert!(!role.expiry_required);
        for capability in &role.capabilities {
            assert!(
                !capability.pass_on && capability.conditions.is_empty(),
                "{}: a keyless caller passes nothing on and meets no condition",
                capability.name
            );
        }
    }
}

#[test]
fn every_shipped_profile_names_installed_caller_roles_as_it_serves_today() {
    let mut checked = 0usize;
    let mut release_authority_checked = false;
    let profiles = bundles_dir().join(".ryeos/node/init/profiles");
    for entry in std::fs::read_dir(&profiles).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "yaml") {
            continue;
        }
        let profile = yaml(&path);
        let section = profile["policies"][caller_roles::SECTION_NAME].clone();
        assert!(
            !section.is_null(),
            "{} has no caller_roles section",
            path.display()
        );
        let section: serde_json::Value = serde_json::to_value(section).unwrap();
        let policy = caller_roles::read(&section)
            .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
        let installed: Vec<&str> = profile["exact_bundles"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|bundle| bundle.as_str())
            .collect();
        for (_, role) in policy.named_roles() {
            if role != "full" {
                assert!(
                    installed.contains(&bundle_of(role)),
                    "{}: names {role}, which a bundle it does not install ships",
                    path.display()
                );
                core_role(role);
            }
        }
        let installs_ui = installed.contains(&"ryeos-ui");
        let admits_by_token = profile["policies"]["hosted"]["admission_enabled"]
            .as_bool()
            .unwrap();
        assert_eq!(
            policy.no_key,
            if installs_ui { "no-key-ui" } else { "no-key" },
            "{}",
            path.display()
        );
        assert_eq!(
            policy.unknown_key.token.as_deref(),
            admits_by_token.then_some("full"),
            "{}",
            path.display()
        );
        assert_eq!(policy.unknown_key.listed, None, "{}", path.display());
        assert_eq!(policy.unknown_key.open, None, "{}", path.display());
        // The release node's key signs releases for everyone, so no one-time
        // pass admits a key there.
        if path
            .file_stem()
            .is_some_and(|stem| stem == "release-authority")
        {
            assert!(!admits_by_token, "{}", path.display());
            assert_eq!(policy.unknown_key.token, None, "{}", path.display());
            release_authority_checked = true;
        }
        checked += 1;
    }
    assert!(
        checked >= 16,
        "expected every shipped profile, saw {checked}"
    );
    assert!(
        release_authority_checked,
        "the release-authority profile is shipped"
    );
}
