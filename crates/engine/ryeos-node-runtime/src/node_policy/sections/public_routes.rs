//! The keyless routes of the public page this node serves, by route id.
//!
//! A node serves a keyless route of the public page only when this signed
//! section names the route's id, with the limits the route is held to: the
//! bytes it may send over a rolling 24 hours and the requests it may work on
//! at once. The limits are the node's, keyed by route id, never reset while
//! the node runs, and never defaulted: a route the section does not name is
//! not served. Every shipped profile names none; only the public node's
//! profile names the public page's routes.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "public_routes";
pub const CURRENT_SCHEMA: u32 = 1;
/// Most requests one public route may work on at once.
pub const MAX_CONCURRENT_CEILING: u32 = 1024;
/// Longest route id the section accepts.
pub const MAX_ROUTE_ID_BYTES: usize = 128;
/// Most routes one node may name.
pub const MAX_ROUTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicRoutesPolicy {
    pub schema: u32,
    /// Route id to its limits. A route not named here is not served.
    pub routes: BTreeMap<String, PublicRouteLimits>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicRouteLimits {
    /// Bytes the route may send over a rolling 24 hours.
    pub daily_bytes: u64,
    /// Requests the route may work on at once.
    pub concurrent_max: u32,
}

fn route_id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ROUTE_ID_BYTES
        && id.starts_with(|c: char| c.is_ascii_lowercase())
        && id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'/' | b'-' | b'_')
        })
        && !id.contains("//")
        && !id.ends_with('/')
}

impl PublicRoutesPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != CURRENT_SCHEMA {
            bail!("node public_routes policy schema is not current");
        }
        if self.routes.len() > MAX_ROUTES {
            bail!("node public_routes policy names more than {MAX_ROUTES} routes");
        }
        for (id, limits) in &self.routes {
            if !route_id_ok(id) {
                bail!("node public_routes policy names an invalid route id {id:?}");
            }
            if limits.daily_bytes == 0 {
                bail!("node public_routes policy: route {id} daily_bytes must be positive");
            }
            if limits.concurrent_max == 0 || limits.concurrent_max > MAX_CONCURRENT_CEILING {
                bail!(
                    "node public_routes policy: route {id} concurrent_max must be 1 to {MAX_CONCURRENT_CEILING}"
                );
            }
        }
        Ok(())
    }

    /// The limits for `route_id`, or `None` when the node does not serve it.
    pub fn limits_for(&self, route_id: &str) -> Option<PublicRouteLimits> {
        self.routes.get(route_id).copied()
    }

    /// The section every shipped profile carries: no public route.
    pub fn as_shipped() -> Self {
        Self {
            schema: CURRENT_SCHEMA,
            routes: BTreeMap::new(),
        }
    }
}

impl TypedNodePolicy for PublicRoutesPolicy {
    const SECTION_NAME: &'static str = SECTION_NAME;
}

pub struct PublicRoutesPolicySection;

impl NodePolicySection for PublicRoutesPolicySection {
    fn accepted_schemas(&self) -> &'static [u32] {
        &[CURRENT_SCHEMA]
    }

    fn name(&self) -> &'static str {
        SECTION_NAME
    }

    fn parse(
        &self,
        _context: &NodePolicyContext,
        body: &Value,
    ) -> anyhow::Result<Arc<dyn ErasedNodePolicy>> {
        let record: PublicRoutesPolicy =
            serde_json::from_value(body.clone()).context("parse node public_routes policy")?;
        record.validate()?;
        Ok(Arc::new(record))
    }
}

/// The body as this section's current schema, or `None`.
fn read_current(body: &Value) -> Option<PublicRoutesPolicy> {
    serde_json::from_value::<PublicRoutesPolicy>(body.clone())
        .ok()
        .filter(|policy| policy.schema == CURRENT_SCHEMA)
}

/// Whether `body` reads as the current schema of this section.
pub fn parses(body: &Value) -> bool {
    read_current(body).is_some()
}

/// The body of a section that serves no public route.
pub fn grants_nothing() -> Value {
    serde_json::json!({"schema": CURRENT_SCHEMA, "routes": {}})
}

/// Whether `candidate` serves more than `base`: a route `base` does not name
/// (which turns on keyless access to it), or a route whose daily byte limit or
/// concurrent request limit is raised. A body that does not read as the
/// current schema of this section is judged wider; [`parses`] tells that case
/// apart.
pub fn widens(base: &Value, candidate: &Value) -> bool {
    let (Some(base), Some(candidate)) = (read_current(base), read_current(candidate)) else {
        return true;
    };
    // Every field is named, so a field added to the policy or to a route's
    // limits is a compile error here until it is given a rule or stated to
    // grant nothing. The schema number was checked on reading.
    let PublicRoutesPolicy {
        schema: _,
        routes: base_routes,
    } = &base;
    let PublicRoutesPolicy { schema: _, routes } = &candidate;
    routes.iter().any(|(id, limits)| {
        base_routes.get(id).is_none_or(|known| {
            let PublicRouteLimits {
                daily_bytes: base_daily_bytes,
                concurrent_max: base_concurrent_max,
            } = known;
            let PublicRouteLimits {
                daily_bytes,
                concurrent_max,
            } = limits;
            daily_bytes > base_daily_bytes || concurrent_max > base_concurrent_max
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(id: &str, daily_bytes: u64, concurrent_max: u32) -> PublicRoutesPolicy {
        PublicRoutesPolicy {
            schema: CURRENT_SCHEMA,
            routes: [(
                id.to_owned(),
                PublicRouteLimits {
                    daily_bytes,
                    concurrent_max,
                },
            )]
            .into_iter()
            .collect(),
        }
    }

    #[test]
    fn the_shipped_policy_names_no_route() {
        let shipped = PublicRoutesPolicy::as_shipped();
        shipped.validate().unwrap();
        assert!(shipped.routes.is_empty());
        assert_eq!(shipped.limits_for("public/front"), None);
    }

    #[test]
    fn a_named_route_has_its_limits_and_nothing_else_is_served() {
        let policy = one("public/front", 1 << 20, 8);
        policy.validate().unwrap();
        assert_eq!(
            policy.limits_for("public/front"),
            Some(PublicRouteLimits {
                daily_bytes: 1 << 20,
                concurrent_max: 8
            })
        );
        assert_eq!(policy.limits_for("public/media"), None);
    }

    #[test]
    fn bad_policies_are_refused() {
        let mut wrong_schema = PublicRoutesPolicy::as_shipped();
        wrong_schema.schema = 2;
        assert!(wrong_schema.validate().is_err());
        assert!(one("public/front", 0, 8).validate().is_err());
        assert!(one("public/front", 1, 0).validate().is_err());
        assert!(
            one("public/front", 1, MAX_CONCURRENT_CEILING + 1)
                .validate()
                .is_err()
        );
        for id in [
            "",
            "Public/front",
            "public//front",
            "public/front/",
            "1public",
            "public front",
            "public:front",
        ] {
            assert!(
                one(id, 1, 1).validate().is_err(),
                "route id {id:?} accepted"
            );
        }
        assert!(
            one(&"a".repeat(MAX_ROUTE_ID_BYTES + 1), 1, 1)
                .validate()
                .is_err()
        );
        let too_many = PublicRoutesPolicy {
            schema: CURRENT_SCHEMA,
            routes: (0..=MAX_ROUTES)
                .map(|n| {
                    (
                        format!("public/r{n}"),
                        PublicRouteLimits {
                            daily_bytes: 1,
                            concurrent_max: 1,
                        },
                    )
                })
                .collect(),
        };
        assert!(too_many.validate().is_err());
    }

    #[test]
    fn unknown_fields_are_refused() {
        let body = serde_json::json!({ "schema": 1, "routes": {}, "default": {} });
        assert!(serde_json::from_value::<PublicRoutesPolicy>(body).is_err());
        let body = serde_json::json!({
            "schema": 1,
            "routes": { "public/front": { "daily_bytes": 1, "concurrent_max": 1, "extra": 1 } }
        });
        assert!(serde_json::from_value::<PublicRoutesPolicy>(body).is_err());
    }

    fn body_of(routes: &[(&str, u64, u32)]) -> Value {
        serde_json::json!({
            "schema": 1,
            "routes": routes
                .iter()
                .map(|(id, bytes, max)| (
                    (*id).to_owned(),
                    serde_json::json!({"daily_bytes": bytes, "concurrent_max": max}),
                ))
                .collect::<serde_json::Map<_, _>>()
        })
    }

    #[test]
    fn an_added_route_or_a_raised_limit_is_wider() {
        let base = body_of(&[("public/front", 100, 4)]);
        for (what, candidate) in [
            (
                "route added",
                body_of(&[("public/front", 100, 4), ("public/more", 1, 1)]),
            ),
            ("bytes raised", body_of(&[("public/front", 101, 4)])),
            ("concurrency raised", body_of(&[("public/front", 100, 5)])),
        ] {
            assert!(super::widens(&base, &candidate), "{what}");
        }
    }

    #[test]
    fn a_lowered_or_removed_route_is_not_wider() {
        let base = body_of(&[("public/front", 100, 4), ("public/more", 10, 2)]);
        for (what, candidate) in [
            ("route removed", body_of(&[("public/front", 100, 4)])),
            (
                "bytes lowered",
                body_of(&[("public/front", 50, 4), ("public/more", 10, 2)]),
            ),
            (
                "concurrency lowered",
                body_of(&[("public/front", 100, 1), ("public/more", 10, 2)]),
            ),
            ("all removed", body_of(&[])),
        ] {
            assert!(!super::widens(&base, &candidate), "{what}");
        }
    }

    #[test]
    fn a_same_public_routes_body_is_not_wider() {
        let same = body_of(&[("public/front", 100, 4)]);
        assert!(!super::widens(&same, &same));
        assert!(!super::widens(
            &super::grants_nothing(),
            &super::grants_nothing()
        ));
    }

    #[test]
    fn an_unparsable_public_routes_body_is_not_judged() {
        for unparsable in [
            serde_json::json!({"schema": 1}),
            serde_json::json!({"schema": 2, "routes": {}}),
            serde_json::json!({"schema": 1, "routes": {"public/front": {"daily_bytes": 1}}}),
        ] {
            assert!(!super::parses(&unparsable));
            assert!(super::widens(&super::grants_nothing(), &unparsable));
        }
        assert!(super::parses(&super::grants_nothing()));
    }

    #[test]
    fn a_new_public_routes_section_is_judged_against_an_empty_base() {
        assert!(super::widens(
            &super::grants_nothing(),
            &body_of(&[("public/front", 1, 1)])
        ));
        assert!(!super::widens(&super::grants_nothing(), &body_of(&[])));
    }
}
