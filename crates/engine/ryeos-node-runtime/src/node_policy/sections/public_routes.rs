//! The keyless routes this node serves, by route id, with their limits.
//!
//! A node serves a keyless route (`auth: none`) only when this signed section
//! names the route's id, with the limits the route is held to: the bytes it
//! may send over a rolling 24 hours (`null` for no limit, `0` for none) and
//! the requests it may work on at once. The limits are the node's, keyed by
//! route id, never reset while the node runs, and never defaulted: both
//! fields are required, and a keyless route the section does not name is
//! set aside at route load. Each shipped profile names the keyless routes of
//! the bundles it installs.
//!
//! The route file's own `limits.concurrent_max` is enforced too: a request
//! is held to both, so the lower applies, and a `concurrent_max` here above
//! the route's own changes nothing (doctor's `public_routes` row shows each
//! route where the two differ, with the one that applies). A byte limit is
//! charged on a body's exact length before it is sent, so a keyless route
//! whose answer streams (the channel stream) takes `daily_bytes: null`; one
//! given a number is set aside when the route table is composed,
//! `public_route_byte_limit_on_stream`.
//!
//! Schema 1 (which named only routes signed `public: true`, with a required
//! byte limit) is no longer read: a stored schema 1 section is refused by its
//! number, as every section stored at an older schema is.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context as _, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::node_policy::{ErasedNodePolicy, NodePolicyContext, NodePolicySection, TypedNodePolicy};

pub const SECTION_NAME: &str = "public_routes";
pub const CURRENT_SCHEMA: u32 = 3;

/// Most requests one public route may work on at once.
pub const MAX_CONCURRENT_CEILING: u32 = 1024;
/// Most requests the node may work on at once across all keyless routes.
pub const MAX_KEYLESS_IN_FLIGHT_CEILING: u32 = 65_536;
/// Longest wait, in milliseconds, between one request added back to an
/// address's allowance and the next: a day.
pub const MAX_REFILL_MILLIS: u64 = 86_400_000;
/// Most source addresses the limiter may be told to remember.
pub const MAX_TRACKED_CEILING: u32 = 1_000_000;
/// Longest route id the section accepts.
pub const MAX_ROUTE_ID_BYTES: usize = 128;
/// Most routes one node may name.
pub const MAX_ROUTES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicRoutesPolicy {
    pub schema: u32,
    /// Requests on keyless routes the node works on at once, across all of
    /// them. Each route's own `concurrent_max` still applies.
    pub keyless_in_flight_max: u32,
    /// The most requests one source address may make in a burst.
    pub per_address_capacity: u32,
    /// Milliseconds to add one request back to an address's allowance.
    pub per_address_refill_millis: u64,
    /// How many source addresses the limiter remembers at once.
    pub per_address_tracked_max: u32,
    /// Route id to its limits. A route not named here is not served.
    pub routes: BTreeMap<String, PublicRouteLimits>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicRouteLimits {
    /// Bytes the route may send over a rolling 24 hours, or `None` (stated as
    /// `null`) for no limit. The field is required either way.
    #[serde(deserialize_with = "required_nullable")]
    pub daily_bytes: Option<u64>,
    /// Requests the route may work on at once.
    pub concurrent_max: u32,
}

/// A field that must be present and may be `null`.
fn required_nullable<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<u64>::deserialize(deserializer)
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
        if self.keyless_in_flight_max == 0
            || self.keyless_in_flight_max > MAX_KEYLESS_IN_FLIGHT_CEILING
        {
            bail!(
                "node public_routes policy: keyless_in_flight_max must be 1 to {MAX_KEYLESS_IN_FLIGHT_CEILING}"
            );
        }
        if self.per_address_capacity == 0 {
            bail!("node public_routes policy: per_address_capacity must be at least 1");
        }
        if self.per_address_refill_millis == 0 || self.per_address_refill_millis > MAX_REFILL_MILLIS
        {
            bail!(
                "node public_routes policy: per_address_refill_millis must be 1 to {MAX_REFILL_MILLIS}"
            );
        }
        if self.per_address_tracked_max == 0 || self.per_address_tracked_max > MAX_TRACKED_CEILING {
            bail!(
                "node public_routes policy: per_address_tracked_max must be 1 to {MAX_TRACKED_CEILING}"
            );
        }
        for (id, limits) in &self.routes {
            if !route_id_ok(id) {
                bail!("node public_routes policy names an invalid route id {id:?}");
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

    /// A section that serves no keyless route, at the tightest limits.
    pub fn as_shipped() -> Self {
        Self {
            schema: CURRENT_SCHEMA,
            keyless_in_flight_max: 1,
            per_address_capacity: 1,
            per_address_refill_millis: MAX_REFILL_MILLIS,
            per_address_tracked_max: 1,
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
    serde_json::json!({
        "schema": CURRENT_SCHEMA,
        "keyless_in_flight_max": 1,
        "per_address_capacity": 1,
        "per_address_refill_millis": MAX_REFILL_MILLIS,
        "per_address_tracked_max": 1,
        "routes": {}
    })
}

/// Whether `candidate` serves more than `base`: a route `base` does not name
/// (which turns on keyless access to it), or a route whose daily byte limit or
/// concurrent request limit is raised (no byte limit is above every limit),
/// or the node-wide or per-address allowance is raised or refilled faster. A body that does not read as the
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
        keyless_in_flight_max: base_in_flight,
        per_address_capacity: base_capacity,
        per_address_refill_millis: base_refill,
        per_address_tracked_max: base_tracked,
        routes: base_routes,
    } = &base;
    let PublicRoutesPolicy {
        schema: _,
        keyless_in_flight_max,
        per_address_capacity,
        per_address_refill_millis,
        per_address_tracked_max,
        routes,
    } = &candidate;
    if keyless_in_flight_max > base_in_flight
        || per_address_capacity > base_capacity
        || per_address_refill_millis < base_refill
        || per_address_tracked_max > base_tracked
    {
        return true;
    }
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
            let raised = match (base_daily_bytes, daily_bytes) {
                (None, _) => false,
                (Some(_), None) => true,
                (Some(base), Some(candidate)) => candidate > base,
            };
            raised || concurrent_max > base_concurrent_max
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(id: &str, daily_bytes: Option<u64>, concurrent_max: u32) -> PublicRoutesPolicy {
        PublicRoutesPolicy {
            schema: CURRENT_SCHEMA,
            keyless_in_flight_max: 8,
            per_address_capacity: 4,
            per_address_refill_millis: 500,
            per_address_tracked_max: 100,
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
        let policy = one("public/front", Some(1 << 20), 8);
        policy.validate().unwrap();
        assert_eq!(
            policy.limits_for("public/front"),
            Some(PublicRouteLimits {
                daily_bytes: Some(1 << 20),
                concurrent_max: 8
            })
        );
        assert_eq!(policy.limits_for("public/media"), None);
    }

    #[test]
    fn bad_policies_are_refused() {
        let mut wrong_schema = PublicRoutesPolicy::as_shipped();
        wrong_schema.schema = 1;
        assert!(wrong_schema.validate().is_err());
        assert!(one("public/front", Some(1), 0).validate().is_err());
        assert!(
            one("public/front", Some(1), MAX_CONCURRENT_CEILING + 1)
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
                one(id, Some(1), 1).validate().is_err(),
                "route id {id:?} accepted"
            );
        }
        assert!(
            one(&"a".repeat(MAX_ROUTE_ID_BYTES + 1), Some(1), 1)
                .validate()
                .is_err()
        );
        let too_many = PublicRoutesPolicy {
            routes: (0..=MAX_ROUTES)
                .map(|n| {
                    (
                        format!("public/r{n}"),
                        PublicRouteLimits {
                            daily_bytes: Some(1),
                            concurrent_max: 1,
                        },
                    )
                })
                .collect(),
            ..one("public/front", Some(1), 1)
        };
        assert!(too_many.validate().is_err());
    }

    #[test]
    fn unknown_fields_are_refused() {
        let body = serde_json::json!({ "schema": 3, "routes": {}, "default": {} });
        assert!(serde_json::from_value::<PublicRoutesPolicy>(body).is_err());
        let body = serde_json::json!({
            "schema": 3,
            "routes": { "public/front": { "daily_bytes": 1, "concurrent_max": 1, "extra": 1 } }
        });
        assert!(serde_json::from_value::<PublicRoutesPolicy>(body).is_err());
    }

    fn body_of(routes: &[(&str, Option<u64>, u32)]) -> Value {
        serde_json::json!({
            "schema": 3,
            "keyless_in_flight_max": 8,
            "per_address_capacity": 4,
            "per_address_refill_millis": 500,
            "per_address_tracked_max": 100,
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
        let base = body_of(&[("public/front", Some(100), 4)]);
        for (what, candidate) in [
            (
                "route added",
                body_of(&[("public/front", Some(100), 4), ("public/more", Some(1), 1)]),
            ),
            ("bytes raised", body_of(&[("public/front", Some(101), 4)])),
            (
                "concurrency raised",
                body_of(&[("public/front", Some(100), 5)]),
            ),
        ] {
            assert!(super::widens(&base, &candidate), "{what}");
        }
    }

    #[test]
    fn a_lowered_or_removed_route_is_not_wider() {
        let base = body_of(&[("public/front", Some(100), 4), ("public/more", Some(10), 2)]);
        for (what, candidate) in [
            ("route removed", body_of(&[("public/front", Some(100), 4)])),
            (
                "bytes lowered",
                body_of(&[("public/front", Some(50), 4), ("public/more", Some(10), 2)]),
            ),
            (
                "concurrency lowered",
                body_of(&[("public/front", Some(100), 1), ("public/more", Some(10), 2)]),
            ),
            ("all removed", body_of(&[])),
        ] {
            assert!(!super::widens(&base, &candidate), "{what}");
        }
    }

    #[test]
    fn a_same_public_routes_body_is_not_wider() {
        let same = body_of(&[("public/front", Some(100), 4)]);
        assert!(!super::widens(&same, &same));
        assert!(!super::widens(
            &super::grants_nothing(),
            &super::grants_nothing()
        ));
    }

    #[test]
    fn an_unparsable_public_routes_body_is_not_judged() {
        for unparsable in [
            serde_json::json!({"schema": 3}),
            serde_json::json!({"schema": 2, "routes": {}}),
            serde_json::json!({"schema": 3, "routes": {}}),
            serde_json::json!({"schema": 3, "routes": {"public/front": {"daily_bytes": 1}}}),
            serde_json::json!({"schema": 3, "routes": {"public/front": {"concurrent_max": 1}}}),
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
            &body_of(&[("public/front", Some(1), 1)])
        ));
        // No route and the same minimum allowance grants nothing more; the
        // same empty route list at a higher allowance does.
        assert!(!super::widens(
            &super::grants_nothing(),
            &super::grants_nothing()
        ));
        assert!(super::widens(&super::grants_nothing(), &body_of(&[])));
    }

    #[test]
    fn no_byte_limit_and_a_zero_limit_are_both_stated() {
        let unlimited: PublicRoutesPolicy = serde_json::from_value(serde_json::json!({
            "schema": 3,
            "keyless_in_flight_max": 8,
            "per_address_capacity": 4,
            "per_address_refill_millis": 500,
            "per_address_tracked_max": 100,
            "routes": {"health/status": {"daily_bytes": null, "concurrent_max": 256}}
        }))
        .unwrap();
        unlimited.validate().unwrap();
        assert_eq!(
            unlimited.limits_for("health/status").unwrap().daily_bytes,
            None
        );
        one("public/front", Some(0), 1).validate().unwrap();
    }

    #[test]
    fn removing_the_byte_limit_is_wider_and_setting_one_is_not() {
        let limited = body_of(&[("public/front", Some(100), 4)]);
        let unlimited = body_of(&[("public/front", None, 4)]);
        assert!(super::widens(&limited, &unlimited));
        assert!(!super::widens(&unlimited, &limited));
        assert!(!super::widens(&unlimited, &unlimited));
    }

    #[test]
    fn a_schema_2_section_is_refused_by_its_number() {
        let refused = crate::node_policy::generation::check_section_schema(
            SECTION_NAME,
            PublicRoutesPolicySection.accepted_schemas(),
            &serde_json::json!({"schema": 2, "routes": {}}),
        )
        .expect_err("schema 2 is refused");
        let stale = refused
            .downcast_ref::<crate::node_policy::generation::SectionSchemaStale>()
            .expect("refused by its number");
        assert_eq!(
            (stale.section.as_str(), stale.stored, stale.required),
            (SECTION_NAME, 2, 3)
        );
    }

    #[test]
    fn each_limit_field_is_required_and_bounded() {
        let whole = body_of(&[]);
        for field in [
            "keyless_in_flight_max",
            "per_address_capacity",
            "per_address_refill_millis",
            "per_address_tracked_max",
        ] {
            let mut body = whole.clone();
            body.as_object_mut().unwrap().remove(field);
            assert!(!super::parses(&body), "{field} absent was read");
        }
        for (field, bad) in [
            ("keyless_in_flight_max", 0),
            (
                "keyless_in_flight_max",
                MAX_KEYLESS_IN_FLIGHT_CEILING as u64 + 1,
            ),
            ("per_address_capacity", 0),
            ("per_address_refill_millis", 0),
            ("per_address_refill_millis", MAX_REFILL_MILLIS + 1),
            ("per_address_tracked_max", 0),
            ("per_address_tracked_max", MAX_TRACKED_CEILING as u64 + 1),
        ] {
            let mut body = whole.clone();
            body[field] = serde_json::json!(bad);
            let policy: PublicRoutesPolicy = serde_json::from_value(body).unwrap();
            assert!(policy.validate().is_err(), "{field} = {bad} accepted");
        }
    }

    #[test]
    fn a_looser_node_wide_or_per_address_limit_is_wider() {
        let base = body_of(&[]);
        for (field, looser, tighter) in [
            ("keyless_in_flight_max", 9, 7),
            ("per_address_capacity", 5, 3),
            ("per_address_refill_millis", 499, 501),
            ("per_address_tracked_max", 101, 99),
        ] {
            let mut wide = base.clone();
            wide[field] = serde_json::json!(looser);
            let mut narrow = base.clone();
            narrow[field] = serde_json::json!(tighter);
            assert!(super::widens(&base, &wide), "{field} looser");
            assert!(!super::widens(&base, &narrow), "{field} tighter");
        }
    }
}
