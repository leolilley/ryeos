//! The thread act each route of a structured-session worker is, as a worker
//! execution item signs it.
//!
//! A worker execution item maps every route of its route set to one word in
//! `route_acts`. A service item's capability clause reads that word for the
//! route a request names and maps it to a capability; Rust names no act. The
//! shape is closed and bounded here, once, and one check judges the map
//! against the admitted profile, for the launch preparer, the daemon's
//! session start and the worker itself. The route selection the check uses is
//! the one the daemon's command surface uses, so both read one rule.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, anyhow, bail};
use serde_json::Value;

/// A route of the item's route set has no word.
pub const SESSION_ROUTE_ACT_MISSING: &str = "session_route_act_missing";
/// The map names a route outside the item's route set.
pub const SESSION_ROUTE_ACT_UNKNOWN: &str = "session_route_act_unknown";
/// The most routes one map may name.
pub const MAX_ROUTE_ACT_ROUTES: usize = 128;
/// The longest route id or word, in bytes.
const MAX_WORD_BYTES: usize = 128;

/// Route id to the word that route's act is.
pub type RouteActs = BTreeMap<String, String>;

/// Decode and bound an item's `route_acts` value. This judges only the
/// closed shape; [`check_route_acts_against_profile`] judges it against the
/// admitted profile.
pub fn parse_route_acts(value: &Value) -> Result<RouteActs> {
    let routes = value
        .as_object()
        .filter(|routes| !routes.is_empty())
        .ok_or_else(|| anyhow!("route_acts must be a non-empty object"))?;
    if routes.len() > MAX_ROUTE_ACT_ROUTES {
        bail!("route_acts names more than {MAX_ROUTE_ACT_ROUTES} routes");
    }
    let mut parsed = RouteActs::new();
    for (route_id, word) in routes {
        if !portable_word(route_id) {
            bail!("route_acts route id `{route_id}` is not a canonical route identifier");
        }
        let word = word
            .as_str()
            .filter(|word| portable_word(word))
            .ok_or_else(|| anyhow!("route_acts word for `{route_id}` is not one identifier"))?;
        parsed.insert(route_id.clone(), word.to_owned());
    }
    Ok(parsed)
}

fn portable_word(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= MAX_WORD_BYTES
        && word.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        })
}

/// The route ids of `route_set` in the admitted profile contract.
pub fn admitted_route_set<'a>(contract: &'a Value, route_set: &str) -> Result<BTreeSet<&'a str>> {
    Ok(contract
        .get("route_sets")
        .and_then(|sets| sets.get(route_set))
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("admitted structured-session route set disappeared"))?
        .iter()
        .filter_map(Value::as_str)
        .collect())
}

/// The route `route_id` of the admitted profile, when `route_set` admits it;
/// none when it does not. A set or route table the contract lacks is an
/// error: the admitted contract is not what was compiled.
pub fn select_route<'a>(
    contract: &'a Value,
    route_set: &str,
    route_id: &str,
) -> Result<Option<&'a Value>> {
    if !admitted_route_set(contract, route_set)?.contains(route_id) {
        return Ok(None);
    }
    contract
        .get("routes")
        .and_then(Value::as_array)
        .and_then(|routes| {
            routes
                .iter()
                .find(|route| route.get("id").and_then(Value::as_str) == Some(route_id))
        })
        .map(Some)
        .ok_or_else(|| anyhow!("admitted structured-session route is undefined"))
}

/// Judge an item's `route_acts` against the admitted profile and the route
/// set the item selects: every route of the set has exactly one word, and no
/// word names a route outside it. Each refusal names the route.
pub fn check_route_acts_against_profile(
    contract: &Value,
    route_set: &str,
    acts: &RouteActs,
) -> Result<()> {
    let admitted = admitted_route_set(contract, route_set)?;
    if let Some(route) = admitted.iter().find(|route| !acts.contains_key(**route)) {
        bail!(
            "{SESSION_ROUTE_ACT_MISSING}: route `{route}` of route set `{route_set}` has no word in route_acts"
        );
    }
    if let Some(route) = acts.keys().find(|route| !admitted.contains(route.as_str())) {
        bail!(
            "{SESSION_ROUTE_ACT_UNKNOWN}: route_acts names route `{route}` outside route set `{route_set}`"
        );
    }
    Ok(())
}

#[cfg(test)]
#[path = "route_acts_tests.rs"]
mod tests;
