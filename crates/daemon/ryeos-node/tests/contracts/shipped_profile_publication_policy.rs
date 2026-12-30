//! Every shipped init profile carries a publication policy section the node
//! accepts: it parses through the policy's own strict type (unknown or missing
//! fields refused) and validates. A profile that loses a field fails here
//! rather than at a node's first start.

use std::path::PathBuf;

use ryeos_node_runtime::node_policy::sections::publication::PublicationPolicy;

fn profiles_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../bundles/.ryeos/node/init/profiles")
}

#[test]
fn every_shipped_profile_carries_a_publication_policy_the_node_accepts() {
    let mut checked = 0usize;
    for entry in std::fs::read_dir(profiles_dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "yaml") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let profile: serde_yaml::Value = serde_yaml::from_str(&text)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let section = profile["policies"]["publication"].clone();
        assert!(
            !section.is_null(),
            "{} has no publication policy section",
            path.display()
        );
        let policy: PublicationPolicy = serde_yaml::from_value(section)
            .unwrap_or_else(|error| panic!("{}: publication policy: {error}", path.display()));
        policy
            .validate()
            .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
        assert_eq!(
            policy,
            PublicationPolicy::as_shipped(),
            "{} drifted from the shipped publication policy",
            path.display()
        );
        checked += 1;
    }
    assert!(
        checked >= 15,
        "expected every shipped profile, saw {checked}"
    );
}

/// The keyless routes (`auth: none`) a bundle ships, by route id, with the
/// `concurrent_max` its route file states.
fn keyless_routes_of(bundle: &str) -> Vec<(String, u32)> {
    fn walk(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
        let Ok(read) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in read {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path
                .extension()
                .is_some_and(|extension| extension == "yaml")
            {
                out.push(path);
            }
        }
    }
    let mut files = Vec::new();
    walk(
        &profiles_dir().join(format!("../../../../{bundle}/.ryeos/node/routes")),
        &mut files,
    );
    let mut routes = Vec::new();
    for path in files {
        let route: serde_yaml::Value =
            serde_yaml::from_str(&std::fs::read_to_string(&path).unwrap())
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        if route["auth"].as_str() == Some("none") {
            routes.push((
                route["id"].as_str().unwrap().to_owned(),
                u32::try_from(route["limits"]["concurrent_max"].as_u64().unwrap()).unwrap(),
            ));
        }
    }
    routes
}

/// Every shipped profile's public-routes section names exactly the keyless
/// routes of the bundles it installs, each with no byte limit and its route
/// file's own concurrency, so nothing a visitor sees changes, and no other
/// route.
#[test]
fn every_shipped_profile_names_exactly_its_bundles_keyless_routes() {
    use ryeos_node_runtime::node_policy::sections::public_routes::{
        PublicRouteLimits, PublicRoutesPolicy,
    };

    let mut checked = 0usize;
    for entry in std::fs::read_dir(profiles_dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "yaml") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let profile: serde_yaml::Value = serde_yaml::from_str(&text)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let section = profile["policies"]["public_routes"].clone();
        assert!(
            !section.is_null(),
            "{} has no public_routes policy section",
            path.display()
        );
        let policy: PublicRoutesPolicy = serde_yaml::from_value(section)
            .unwrap_or_else(|error| panic!("{}: public_routes policy: {error}", path.display()));
        policy
            .validate()
            .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
        let mut expected = PublicRoutesPolicy::as_shipped();
        for bundle in profile["exact_bundles"].as_sequence().unwrap() {
            for (id, concurrent_max) in keyless_routes_of(bundle.as_str().unwrap()) {
                expected.routes.insert(
                    id,
                    PublicRouteLimits {
                        daily_bytes: None,
                        concurrent_max,
                    },
                );
            }
        }
        assert!(!expected.routes.is_empty(), "every profile installs core");
        // The node-wide limit is the sum of the profile's own route limits, so
        // it binds only as a backstop; the per-address values are the same
        // starting values in every profile.
        expected.keyless_in_flight_max = expected
            .routes
            .values()
            .map(|limits| limits.concurrent_max)
            .sum();
        expected.per_address_capacity = 100;
        expected.per_address_refill_millis = 500;
        expected.per_address_tracked_max = 4096;
        assert_eq!(policy, expected, "{}", path.display());
        checked += 1;
    }
    assert!(
        checked >= 15,
        "expected every shipped profile, saw {checked}"
    );
}

#[test]
fn every_shipped_profile_carries_the_bundle_staging_bounds() {
    use ryeos_node_runtime::node_policy::sections::bundle_staging::BundleStagingPolicy;

    let mut checked = 0usize;
    for entry in std::fs::read_dir(profiles_dir()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "yaml") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let profile: serde_yaml::Value = serde_yaml::from_str(&text)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        let section = profile["policies"]["bundle_staging"].clone();
        assert!(
            !section.is_null(),
            "{} has no bundle_staging policy section",
            path.display()
        );
        let policy: BundleStagingPolicy = serde_yaml::from_value(section)
            .unwrap_or_else(|error| panic!("{}: bundle_staging policy: {error}", path.display()));
        policy
            .validate()
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(
            (
                policy.max_node_bytes,
                policy.max_node_stages,
                policy.max_owner_bytes,
                policy.max_owner_stages
            ),
            (2 * 1024 * 1024 * 1024, 64, 512 * 1024 * 1024, 16),
            "{} drifted from the shipped bundle_staging bounds",
            path.display()
        );
        checked += 1;
    }
    assert!(
        checked >= 15,
        "expected every shipped profile, saw {checked}"
    );
}
