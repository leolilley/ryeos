//! The fixed principal a declared handler route runs as, and the node's
//! registry of the ones that may receive the node's own secrets.
//!
//! A handler route runs its tool as `route-handler:<bundle id>:<route id>`.
//! That principal is not a key and no person stands behind it: it is the
//! node's own authority, lent by a signed route declaration. It is built only
//! here, from the bundle and route the route compiler verified, so no key and
//! no request field can name itself one. The routes that declare
//! `authority.operator_vault` are registered; the registry is replaced as a
//! whole each time the route table is built, so a route removed or changed
//! stops matching at once, and delivery reads it at delivery time.

use std::collections::BTreeMap;
use std::sync::RwLock;

/// The prefix of every handler route's principal id, spelled only here.
pub const ROUTE_HANDLER_PRINCIPAL_PREFIX: &str = "route-handler:";

/// The fixed principal of one declared handler route.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RouteHandlerPrincipal {
    bundle_id: String,
    route_id: String,
}

impl RouteHandlerPrincipal {
    /// The principal of the route `route_id` of the installed bundle
    /// `bundle_id`. Only the route compiler calls this, with the bundle id it
    /// derived from the verified bundle root and the route's own id.
    pub fn for_installed_route(bundle_id: &str, route_id: &str) -> Self {
        Self {
            bundle_id: bundle_id.to_owned(),
            route_id: route_id.to_owned(),
        }
    }

    pub fn bundle_id(&self) -> &str {
        &self.bundle_id
    }

    pub fn route_id(&self) -> &str {
        &self.route_id
    }

    /// The principal id the route's executions act as.
    pub fn principal_id(&self) -> String {
        format!(
            "{ROUTE_HANDLER_PRINCIPAL_PREFIX}{}:{}",
            self.bundle_id, self.route_id
        )
    }
}

/// The capability a handler route's tool holds for one directive its signed
/// route declared. It names the declaration only: it is not the execute
/// capability of the directive, so it admits nothing by itself.
pub fn declared_dispatch_cap(directive_ref: &str) -> String {
    let (kind, subject) = directive_ref.split_once(':').unwrap_or(("", directive_ref));
    ryeos_runtime::authorizer::canonical_cap(kind, subject, "dispatch_declared")
}

/// The handler routes that may receive the node's own secrets, keyed by
/// (bundle id, route id).
#[derive(Debug, Default)]
pub struct RouteHandlerRegistry {
    entries: RwLock<BTreeMap<(String, String), String>>,
}

impl RouteHandlerRegistry {
    /// Replace every entry with `routes`. Two routes whose principal ids
    /// format to the same text (a `:` in a bundle or route id can make two
    /// pairs collide) are refused, and the registry is then left empty, so no
    /// route receives a secret through an ambiguous name.
    pub fn replace(&self, routes: Vec<RouteHandlerPrincipal>) -> anyhow::Result<()> {
        let mut entries = BTreeMap::new();
        let mut ids: BTreeMap<String, (String, String)> = BTreeMap::new();
        let mut outcome = Ok(());
        for route in routes {
            let id = route.principal_id();
            let pair = (route.bundle_id, route.route_id);
            if let Some(other) = ids.get(&id)
                && *other != pair
            {
                outcome = Err(anyhow::anyhow!(
                    "route_handler_principal_ambiguous: routes {other:?} and {pair:?} both act as \
                     `{id}`"
                ));
                break;
            }
            ids.insert(id.clone(), pair.clone());
            entries.insert(pair, id);
        }
        let mut current = self
            .entries
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *current = if outcome.is_ok() {
            entries
        } else {
            BTreeMap::new()
        };
        outcome
    }

    /// Whether `principal` is exactly the principal id of a registered route.
    pub fn is_registered(&self, principal: &str) -> bool {
        self.entries
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .any(|id| id == principal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(bundle: &str, id: &str) -> RouteHandlerPrincipal {
        RouteHandlerPrincipal::for_installed_route(bundle, id)
    }

    #[test]
    fn a_declared_directive_has_its_own_capability_name() {
        assert_eq!(
            declared_dispatch_cap("directive:mail/triage"),
            "ryeos.dispatch_declared.directive.mail/triage"
        );
    }

    #[test]
    fn a_registered_route_matches_by_its_whole_principal_only() {
        let registry = RouteHandlerRegistry::default();
        registry.replace(vec![route("mail", "mail.track")]).unwrap();
        assert!(registry.is_registered("route-handler:mail:mail.track"));
        assert!(!registry.is_registered("route-handler:other:mail.track"));
        assert!(!registry.is_registered("route-handler:mail:mail.trac"));
        assert!(!registry.is_registered("route-handler:mail"));
    }

    #[test]
    fn a_replace_drops_every_route_not_in_it() {
        let registry = RouteHandlerRegistry::default();
        registry
            .replace(vec![route("mail", "a"), route("mail", "b")])
            .unwrap();
        registry.replace(vec![route("mail", "b")]).unwrap();
        assert!(!registry.is_registered("route-handler:mail:a"));
        assert!(registry.is_registered("route-handler:mail:b"));
        registry.replace(Vec::new()).unwrap();
        assert!(!registry.is_registered("route-handler:mail:b"));
    }

    #[test]
    fn two_routes_formatting_to_one_principal_are_refused_and_none_is_kept() {
        let registry = RouteHandlerRegistry::default();
        registry.replace(vec![route("mail", "x")]).unwrap();
        let error = registry
            .replace(vec![route("a:b", "c"), route("a", "b:c")])
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("route_handler_principal_ambiguous"),
            "{error}"
        );
        assert!(!registry.is_registered("route-handler:a:b:c"));
        assert!(!registry.is_registered("route-handler:mail:x"));
    }
}
