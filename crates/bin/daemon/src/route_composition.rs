//! The one composition of the node's route table.
//!
//! A running node's routes never change: the table is compiled once at boot
//! from the node's configuration and never replaced. The same composition
//! compiles a candidate configuration for prospective admission (a bundle
//! install or replacement on a stopped node), so a configuration admitted
//! there compiles to the table the node boots with.

use std::sync::Arc;

use anyhow::Result;
use ryeos_api::routes::RouteTable;
use ryeos_app::service_registry::ServiceDescriptor;
use ryeos_engine::kind_registry::KindRegistry;
use ryeos_engine::route_raw::RawRouteSpec;
use ryeos_node_runtime::node_policy::sections::public_routes::PublicRoutesPolicy;

/// Every service compiled into this daemon: the API's and the UI's.
pub fn service_descriptors() -> &'static [ServiceDescriptor] {
    static DESCRIPTORS: std::sync::OnceLock<Vec<ServiceDescriptor>> = std::sync::OnceLock::new();
    DESCRIPTORS
        .get_or_init(|| {
            ryeos_api::handlers::ALL
                .iter()
                .chain(ryeos_ui::handlers::ALL.iter())
                .copied()
                .collect()
        })
        .as_slice()
}

/// A public route the node did not serve, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedRoute {
    pub id: String,
    pub path: String,
    /// Stable code: `public_route_limits_missing`,
    /// `public_route_byte_limit_on_stream` or `route_lends_beyond_no_key_role`.
    pub reason: &'static str,
}

/// The table a node serves, and the public routes it left out.
pub struct ComposedRoutes {
    pub table: RouteTable,
    pub skipped: Vec<SkippedRoute>,
}

/// Compile the route table for a node configuration snapshot under the
/// node's `public_routes` policy.
pub fn compose_route_table(
    snapshot: &ryeos_app::node_config::NodeConfigSnapshot,
    public_routes: &PublicRoutesPolicy,
    no_key_holds: &[String],
    ui: Arc<ryeos_ui::UiState>,
    kinds: &KindRegistry,
) -> Result<ComposedRoutes> {
    compose_route_table_from(&snapshot.routes, public_routes, no_key_holds, ui, kinds)
}

/// Compile the route table for a set of route items, with the response
/// modes, auth types and UI extensions this daemon provides.
///
/// A keyless route (`auth: none`) is served only when `public_routes` names
/// its id with its limits; one it does not name is left out of the table, so
/// its path is answered as any unknown path is, and is returned in `skipped`
/// (`public_route_limits_missing`).
///
/// `no_key_holds` is what the node's no-key role holds, read when the table
/// is composed (at boot, and for a candidate configuration). A keyless route
/// lends its launches authority on behalf of a caller who holds only that
/// role, so a keyless route lending a capability the role lacks is set aside
/// on its own (`route_lends_beyond_no_key_role` in `skipped`), and the rest of
/// the table is served: a role edit never stops a node from booting. While
/// the node runs, the dispatcher judges the same thing against the live role
/// on every request, so a role narrowed under a served route closes it at
/// once.
pub fn compose_route_table_from(
    routes: &[RawRouteSpec],
    public_routes: &PublicRoutesPolicy,
    no_key_holds: &[String],
    ui: Arc<ryeos_ui::UiState>,
    kinds: &KindRegistry,
) -> Result<ComposedRoutes> {
    let mut served: Vec<RawRouteSpec> = Vec::with_capacity(routes.len());
    let mut skipped = Vec::new();
    for raw in routes {
        if ryeos_api::routes::route_authority::lent_beyond_no_key_role(raw, no_key_holds).is_some()
        {
            skipped.push(SkippedRoute {
                id: raw.id.clone(),
                path: raw.path.clone(),
                reason: ROUTE_LENDS_BEYOND_NO_KEY_ROLE,
            });
            continue;
        }
        if raw.auth == "none" && public_routes.limits_for(&raw.id).is_none() {
            skipped.push(SkippedRoute {
                id: raw.id.clone(),
                path: raw.path.clone(),
                reason: PUBLIC_ROUTE_LIMITS_MISSING,
            });
            continue;
        }
        served.push(raw.clone());
    }
    let mut table = build_table(&served, ui.clone(), kinds)?;
    // A byte limit is charged on a body's exact length before it is sent, so
    // a keyless route whose answer streams cannot carry one: it would answer
    // every request 500. Such a route is left out, naming the field.
    let unsized_limited: Vec<String> = table
        .all
        .iter()
        .filter(|route| {
            route.raw_response.auth == "none"
                && route.response_mode.is_streaming()
                && public_routes
                    .limits_for(&route.id)
                    .is_some_and(|limits| limits.daily_bytes.is_some())
        })
        .map(|route| route.id.clone())
        .collect();
    if !unsized_limited.is_empty() {
        served.retain(|raw| {
            if unsized_limited.contains(&raw.id) {
                skipped.push(SkippedRoute {
                    id: raw.id.clone(),
                    path: raw.path.clone(),
                    reason: PUBLIC_ROUTE_BYTE_LIMIT_ON_STREAM,
                });
                false
            } else {
                true
            }
        });
        table = build_table(&served, ui, kinds)?;
    }
    Ok(ComposedRoutes { table, skipped })
}

/// Stable code for a keyless route whose answer streams, left out because
/// the node's `public_routes` policy gives it a `daily_bytes` limit: a
/// streamed body has no exact length to charge before it is sent.
pub const PUBLIC_ROUTE_BYTE_LIMIT_ON_STREAM: &str = "public_route_byte_limit_on_stream";

/// Stable code for a keyless route set aside because it lends a capability
/// the node's no-key role does not hold.
pub const ROUTE_LENDS_BEYOND_NO_KEY_ROLE: &str =
    ryeos_api::routes::route_authority::ROUTE_LENDS_BEYOND_NO_KEY_ROLE;

/// Stable code for a keyless route the node's `public_routes` policy does not
/// name, so it has no limits.
pub const PUBLIC_ROUTE_LIMITS_MISSING: &str = "public_route_limits_missing";

fn build_table(
    routes: &[RawRouteSpec],
    ui: Arc<ryeos_ui::UiState>,
    kinds: &KindRegistry,
) -> Result<RouteTable> {
    let mut mode_registry =
        ryeos_api::routes::response_modes::ResponseModeRegistry::with_api_builtins_from(
            service_descriptors(),
            Arc::new(kinds.clone()),
        );
    let mut extensions = ryeos_api::routes::RouteExtensionRegistry {
        auth: ryeos_api::routes::invokers::AuthInvokerRegistry::with_api_builtins(),
    };
    extensions.auth.register(
        "external_occurrence",
        Arc::new(
            ryeos_api::routes::invokers::external_occurrence_invocation::ExternalOccurrenceAuthFactory,
        ),
    );
    extensions.auth.register(
        "external_channel",
        Arc::new(
            ryeos_api::routes::invokers::external_occurrence_invocation::ExternalChannelAuthFactory,
        ),
    );

    ryeos_ui::register_extensions(&mut extensions, &mut mode_registry, ui);

    ryeos_api::routes::build_route_table_with_extensions(routes, &mode_registry, &extensions)
        .map_err(|errors| {
            let msgs: Vec<String> = errors.iter().map(|e| e.to_string()).collect();
            anyhow::anyhow!(
                "route table build failed ({} error(s)): {}",
                errors.len(),
                msgs.join("; ")
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every route the core and UI bundles ship, read as a node reads them.
    fn shipped_routes() -> Vec<RawRouteSpec> {
        let root = ryeos_engine::test_support::workspace_root();
        let mut routes = Vec::new();
        for bundle in ["core", "ryeos-ui"] {
            let dir = root.join("bundles").join(bundle).join(".ryeos/node/routes");
            let mut files: Vec<_> = std::fs::read_dir(&dir)
                .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
                .collect();
            files.sort();
            for path in files {
                let text = std::fs::read_to_string(&path).unwrap();
                let mut raw: RawRouteSpec = serde_yaml::from_str(&text)
                    .unwrap_or_else(|error| panic!("parse {}: {error}", path.display()));
                raw.source_file = path;
                routes.push(raw);
            }
        }
        assert!(!routes.is_empty(), "no shipped routes found");
        routes
    }

    /// Boot and prospective admission each compose with their own UI state;
    /// the same route items must compile to the same table either way.
    #[test]
    fn the_same_routes_compose_to_the_same_table_fingerprint() {
        let kinds = ryeos_engine::test_support::load_live_kind_registry();
        let routes = shipped_routes();
        let policy = naming_keyless(&routes, &[]);
        let at_boot = compose_route_table_from(
            &routes,
            &policy,
            &[],
            Arc::new(ryeos_ui::UiState::new()),
            &kinds,
        )
        .expect("the shipped routes compose")
        .table;
        let prospective = compose_route_table_from(
            &routes,
            &policy,
            &[],
            Arc::new(ryeos_ui::UiState::new()),
            &kinds,
        )
        .expect("the shipped routes compose")
        .table;
        assert!(!at_boot.fingerprint().is_empty());
        assert_eq!(at_boot.fingerprint(), prospective.fingerprint());
        assert_eq!(at_boot.all.len(), routes.len());
    }

    /// The table is stored once, at boot: `ApiState` holds it as a plain
    /// `Arc`, so nothing can replace it in a running node, and no swap exists.
    #[test]
    fn the_route_table_is_never_replaced_in_a_running_node() {
        let root = ryeos_engine::test_support::workspace_root();
        let api_state =
            std::fs::read_to_string(root.join("crates/daemon/ryeos-api/src/api_state.rs")).unwrap();
        assert!(
            api_state.contains("pub route_table: Arc<RouteTable>,"),
            "ApiState must hold the route table as an immutable Arc"
        );
        let routes =
            std::fs::read_to_string(root.join("crates/daemon/ryeos-api/src/routes/mod.rs"))
                .unwrap();
        assert!(
            !routes.contains("pub fn swap("),
            "a route-table swap was reintroduced; a running node's routes never change"
        );
    }

    fn public_route(id: &str, path: &str) -> RawRouteSpec {
        let mut raw: RawRouteSpec = serde_yaml::from_str(&format!(
            "id: {id}\npath: {path}\nmethods: [GET]\nauth: none\nlimits:\n  body_bytes_max: 0\nresponse:\n  mode: static\n  status: 200\n  content_type: text/plain\n  body_b64: aGVsbG8=\nrequired_caps: [ryeos.serve.route.{id}]\n"
        ))
        .expect("a public route parses");
        raw.source_file = std::path::PathBuf::from(format!("/test/{id}.yaml"));
        raw
    }

    fn naming(ids: &[&str]) -> PublicRoutesPolicy {
        use ryeos_node_runtime::node_policy::sections::public_routes::PublicRouteLimits;
        let mut policy = PublicRoutesPolicy::as_shipped();
        for id in ids {
            policy.routes.insert(
                (*id).to_owned(),
                PublicRouteLimits {
                    daily_bytes: None,
                    concurrent_max: 4,
                },
            );
        }
        policy
    }

    /// A policy naming every keyless route of `routes`, and `also`.
    fn naming_keyless(routes: &[RawRouteSpec], also: &[&str]) -> PublicRoutesPolicy {
        let mut ids: Vec<&str> = routes
            .iter()
            .filter(|raw| raw.auth == "none")
            .map(|raw| raw.id.as_str())
            .collect();
        ids.extend_from_slice(also);
        naming(&ids)
    }

    fn compose(routes: &[RawRouteSpec], policy: &PublicRoutesPolicy) -> ComposedRoutes {
        let kinds = ryeos_engine::test_support::load_live_kind_registry();
        compose_route_table_from(
            routes,
            policy,
            &[],
            Arc::new(ryeos_ui::UiState::new()),
            &kinds,
        )
        .expect("compose")
    }

    #[test]
    fn a_keyless_route_is_served_only_when_the_policy_names_its_limits() {
        let shipped_routes = shipped_routes();
        let shipped_keyless = naming_keyless(&shipped_routes, &[]);
        let mut routes = shipped_routes.clone();
        let shipped = routes.len();
        routes.push(public_route("public/front", "/"));
        routes.push(public_route("public/assets/style", "/assets/style.css"));

        // Named: both served, nothing skipped, every other route still served.
        let named = compose(
            &routes,
            &naming_keyless(&shipped_routes, &["public/front", "public/assets/style"]),
        );
        assert!(named.skipped.is_empty());
        assert_eq!(named.table.all.len(), shipped + 2);

        // Not named: both left out, reported, and the rest of the table compiles.
        let none = compose(&routes, &shipped_keyless);
        assert_eq!(none.table.all.len(), shipped);
        let mut skipped: Vec<&str> = none.skipped.iter().map(|s| s.id.as_str()).collect();
        skipped.sort();
        assert_eq!(skipped, ["public/assets/style", "public/front"]);
        assert!(
            none.skipped
                .iter()
                .all(|s| s.reason == PUBLIC_ROUTE_LIMITS_MISSING)
        );

        // Partly named: the named one served, the other skipped.
        let partly = compose(&routes, &naming_keyless(&shipped_routes, &["public/front"]));
        assert_eq!(partly.table.all.len(), shipped + 1);
        assert_eq!(partly.skipped.len(), 1);
        assert_eq!(partly.skipped[0].id, "public/assets/style");
        assert_eq!(partly.skipped[0].path, "/assets/style.css");

        // A policy naming nothing sets aside every keyless route, shipped ones
        // included, and serves every keyed one.
        let bare = compose(&shipped_routes, &PublicRoutesPolicy::as_shipped());
        let keyless = shipped_routes
            .iter()
            .filter(|raw| raw.auth == "none")
            .count();
        assert!(keyless > 0, "the shipped bundles have keyless routes");
        assert_eq!(bare.skipped.len(), keyless);
        assert_eq!(bare.table.all.len(), shipped - keyless);
    }

    /// A byte limit on a keyless route whose answer streams is refused when
    /// the table is composed, naming the route; the same route with no byte
    /// limit is served, and a byte limit on a sized route is kept.
    #[test]
    fn a_byte_limit_on_a_streaming_keyless_route_leaves_it_out() {
        use ryeos_node_runtime::node_policy::sections::public_routes::PublicRouteLimits;
        let mut routes = shipped_routes();
        routes.push(public_route("public/front", "/"));
        let stream = "external-execution/channel-stream";
        assert!(
            routes
                .iter()
                .any(|raw| raw.id == stream && raw.auth == "none"),
            "the shipped channel stream is keyless"
        );
        let mut policy = naming_keyless(&routes, &[]);
        for id in [stream, "public/front"] {
            policy.routes.insert(
                id.to_owned(),
                PublicRouteLimits {
                    daily_bytes: Some(1 << 20),
                    concurrent_max: 4,
                },
            );
        }
        let composed = compose(&routes, &policy);
        assert_eq!(composed.skipped.len(), 1, "{:?}", composed.skipped);
        assert_eq!(composed.skipped[0].id, stream);
        assert_eq!(
            composed.skipped[0].reason,
            PUBLIC_ROUTE_BYTE_LIMIT_ON_STREAM
        );
        assert!(!composed.table.all.iter().any(|route| route.id == stream));
        assert!(
            composed
                .table
                .all
                .iter()
                .any(|route| route.id == "public/front")
        );
        assert_eq!(composed.table.all.len(), routes.len() - 1);

        let unlimited = compose(&routes, &naming_keyless(&routes, &[]));
        assert!(unlimited.skipped.is_empty(), "{:?}", unlimited.skipped);
        assert!(unlimited.table.all.iter().any(|route| route.id == stream));
    }

    fn keyless_lending_route(capability: &str) -> RawRouteSpec {
        let mut raw: RawRouteSpec = serde_yaml::from_str(&format!(
            "id: hooks/lend\npath: /hooks/lend\nmethods: [POST]\nauth: none\n\
             response:\n  mode: launch\nauthority:\n  capabilities: [{capability}]\n"
        ))
        .expect("a lending route parses");
        raw.source_file = std::path::PathBuf::from("/test/hooks/lend.yaml");
        raw
    }

    /// A keyless route lends on behalf of a caller holding only the no-key
    /// role, so it may lend only what that role holds. A boot under a role
    /// narrowed beneath a lending route starts, and sets aside only that route.
    #[test]
    fn a_boot_under_a_narrowed_no_key_role_sets_aside_only_the_lending_route() {
        let lent = "ryeos.execute.tool.hooks/receive";
        let lending = keyless_lending_route(lent);
        let wide = vec!["ryeos.execute.tool.hooks/*".to_owned()];
        assert_eq!(
            ryeos_api::routes::route_authority::lent_beyond_no_key_role(&lending, &wide),
            None
        );

        let mut routes = shipped_routes();
        let shipped = routes.len();
        routes.push(lending);
        let narrowed = vec!["ryeos.execute.service.health/status".to_owned()];
        let kinds = ryeos_engine::test_support::load_live_kind_registry();
        let composed = compose_route_table_from(
            &routes,
            &naming_keyless(&routes, &[]),
            &narrowed,
            Arc::new(ryeos_ui::UiState::new()),
            &kinds,
        )
        .expect("a narrowed no-key role does not stop the table");
        assert_eq!(
            composed.table.all.len(),
            shipped,
            "every other route is served"
        );
        assert_eq!(
            composed.skipped,
            vec![SkippedRoute {
                id: "hooks/lend".into(),
                path: "/hooks/lend".into(),
                reason: ROUTE_LENDS_BEYOND_NO_KEY_ROLE,
            }]
        );
    }

    #[test]
    fn a_keyed_route_lends_by_its_callers_grant_not_the_no_key_role() {
        let mut route = keyless_lending_route("ryeos.execute.tool.hooks/receive");
        route.auth = "hmac".into();
        assert_eq!(
            ryeos_api::routes::route_authority::lent_beyond_no_key_role(&route, &[]),
            None
        );
    }
}
