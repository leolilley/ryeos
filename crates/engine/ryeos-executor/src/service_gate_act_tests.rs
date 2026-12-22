//! The thread acts at the gate: on each path that carries interrupt,
//! follow-up or decline, the shipped item's clause adds the act's capability,
//! and the one check judges it with the service's own at the thread's owner.

use std::collections::HashMap;

use axum::http::StatusCode;
use ryeos_app::service_capability_clause::{CapabilityByValue, extract_capability_by_value};
use ryeos_runtime::grant_check::{EntrySource, GrantEntry, Judged, Owner, Scope};
use ryeos_state::principal_id::PrincipalId;
use serde_json::{Value, json};

use super::*;

const INTERRUPT: &str = "ryeos.act.thread.interrupt";
const FOLLOWUP: &str = "ryeos.act.thread.followup";
const DECLINE: &str = "ryeos.act.thread.decline";

fn bundles() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles")
}

/// A shipped signed item's top-level fields, as the engine reads them.
fn shipped(path: &str) -> HashMap<String, Value> {
    let text = std::fs::read_to_string(bundles().join(path)).unwrap();
    let value: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
    serde_json::from_value(serde_json::to_value(value).unwrap()).unwrap()
}

struct Path {
    service_ref: &'static str,
    base: &'static str,
    clause: CapabilityByValue,
}

fn path(service: &'static str) -> Path {
    let item = shipped(&format!("core/.ryeos/services/{service}.yaml"));
    let clause = extract_capability_by_value(&item)
        .unwrap()
        .expect("the item declares its act clause");
    let caps = item["required_caps"].as_array().unwrap();
    assert_eq!(caps.len(), 1, "{service}");
    let base: &'static str = Box::leak(caps[0].as_str().unwrap().to_owned().into_boxed_str());
    let service_ref: &'static str = Box::leak(format!("service:{service}").into_boxed_str());
    Path {
        service_ref,
        base,
        clause,
    }
}

/// One act line: the path, the request it sends and the act it carries.
struct Line {
    path: Path,
    params: Value,
    act: Option<&'static str>,
}

fn lines() -> Vec<Line> {
    let mut lines = Vec::new();
    for (command_type, act) in [
        ("interrupt", Some(INTERRUPT)),
        ("continue", Some(FOLLOWUP)),
        ("cancel", None),
        ("kill", None),
    ] {
        lines.push(Line {
            path: path("commands/submit"),
            params: json!({"thread_id": "T-1", "command_type": command_type}),
            act,
        });
    }
    for (intent, act) in [
        (json!("interrupt"), INTERRUPT),
        (json!("steer"), FOLLOWUP),
        (Value::Null, FOLLOWUP),
    ] {
        lines.push(Line {
            path: path("threads/input"),
            params: json!({"input": "x", "target": {"thread_id": "T-1"}, "intent": intent}),
            act: Some(act),
        });
    }
    for (accept, act) in [(false, Some(DECLINE)), (true, None)] {
        lines.push(Line {
            path: path("worker-executions/resolve-approval"),
            params: json!({"chain_root_id": "T-1", "accept": accept}),
            act,
        });
    }
    lines
}

fn pid(digit: char) -> PrincipalId {
    format!("pid:v1:{}", digit.to_string().repeat(64))
        .parse()
        .unwrap()
}

fn entry(capability: &str, scope: Scope) -> GrantEntry {
    GrantEntry {
        capability: capability.to_owned(),
        scope,
        resources: None,
        conditions: Judged::Met,
        source: EntrySource::Direct,
    }
}

fn grant(identity: &PrincipalId, entries: Vec<GrantEntry>) -> CallerGrant {
    CallerGrant {
        identity: Some(identity.clone()),
        entries,
    }
}

/// A shipped role's entries, its conditions taken as met.
fn role(name: &str) -> Vec<GrantEntry> {
    let item = shipped(&format!("core/.ryeos/node/roles/{name}.yaml"));
    item["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|capability| {
            let scope = match capability["scope"].as_str() {
                Some("own") => Scope::Own,
                Some("any") | None => Scope::Any,
                other => panic!("unexpected scope {other:?}"),
            };
            entry(capability["name"].as_str().unwrap(), scope)
        })
        .collect()
}

fn owned_by(owner: &PrincipalId) -> Target {
    Target {
        owner: Owner::Known(owner.clone()),
        resource: Some("T-1".to_owned()),
    }
}

/// The gate's answer for `grant` on `line`, at a thread `owner` holds.
fn judged(line: &Line, grant: &CallerGrant, owner: &PrincipalId) -> Result<Proof, DispatchError> {
    let needed = needed_under(
        Some(&line.path.clause),
        &line.params,
        true,
        &[line.path.base.to_owned()],
    )?;
    // The context carries a grant's unnarrowed entries as bare names.
    judge_grant(
        &Authorizer::new(),
        Some(grant),
        &grant.unnarrowed_names(),
        line.path.service_ref,
        &needed,
        &owned_by(owner),
        Some(NonOwnerRefusal::NotFound),
    )
}

fn holding(line: &Line, scope: Scope) -> Vec<GrantEntry> {
    let mut entries = vec![entry(line.path.base, scope.clone())];
    entries.extend(line.act.map(|act| entry(act, scope)));
    entries
}

#[test]
fn each_act_line_is_judged_with_its_act_capability_at_the_threads_owner() {
    let (me, other) = (pid('a'), pid('b'));
    for line in lines() {
        let what = format!("{} {}", line.path.service_ref, line.params);
        // At scope own, on the caller's own thread.
        judged(&line, &grant(&me, holding(&line, Scope::Own)), &me)
            .unwrap_or_else(|error| panic!("{what}: {error:?}"));
        // At scope any, on another identity's thread.
        judged(&line, &grant(&me, holding(&line, Scope::Any)), &other)
            .unwrap_or_else(|error| panic!("{what}: {error:?}"));
        // A scope that does not cover the thread: no such record.
        let outside = judged(&line, &grant(&me, holding(&line, Scope::Own)), &other).unwrap_err();
        assert!(
            matches!(outside, DispatchError::NotFound),
            "{what}: {outside:?}"
        );
        // The service's own capability without the act's: refused, naming it.
        let base_only = grant(&me, vec![entry(line.path.base, Scope::Any)]);
        match (line.act, judged(&line, &base_only, &me)) {
            (None, Ok(_)) => {}
            (
                Some(act),
                Err(DispatchError::ServiceCapDenied {
                    ref required,
                    reason_code,
                    ..
                }),
            ) => {
                assert!(required.contains(act), "{what}: {required}");
                assert_eq!(reason_code, "capability_missing", "{what}");
            }
            (act, answer) => panic!("{what}: act {act:?} answered {answer:?}"),
        }
    }
}

#[test]
fn the_shipped_roles_full_passes_every_line_and_the_others_none() {
    let (me, other) = (pid('a'), pid('b'));
    for line in lines() {
        let what = format!("{} {}", line.path.service_ref, line.params);
        judged(&line, &grant(&me, role("full")), &other)
            .unwrap_or_else(|error| panic!("full: {what}: {error:?}"));
        for name in ["mcp-server", "node-own"] {
            let refused = judged(&line, &grant(&me, role(name)), &me).unwrap_err();
            assert_eq!(
                refused.http_status(),
                StatusCode::FORBIDDEN,
                "{name}: {what}"
            );
        }
    }
}

/// A fresh launch names no thread: it is judged on the service's own
/// capability, whatever intent it carries, and the launch path ignores the
/// intent, so a fresh "interrupt" interrupts nothing.
#[test]
fn a_fresh_launch_needs_the_services_own_capability_only() {
    let line = path("threads/input");
    let needed = needed_under(
        Some(&line.clause),
        &json!({"input": "x", "target": {"kind": "fresh"}, "intent": "interrupt"}),
        false,
        &[line.base.to_owned()],
    )
    .unwrap();
    assert_eq!(needed, [line.base]);
}

#[test]
fn a_value_the_clause_does_not_admit_is_refused_naming_the_field_only() {
    let line = path("commands/submit");
    for params in [
        json!({"thread_id": "T-1", "command_type": "detach"}),
        json!({"thread_id": "T-1"}),
    ] {
        let refused =
            needed_under(Some(&line.clause), &params, true, &[line.base.to_owned()]).unwrap_err();
        assert_eq!(refused.http_status(), StatusCode::BAD_REQUEST);
        assert_eq!(refused.code(), "request_value_not_admitted");
        let text = format!("{refused:?}");
        assert!(
            text.contains("command_type") && !text.contains("detach"),
            "{text}"
        );
    }
}

/// A chain whose placement carries no owner stamp is owned by no identity,
/// as an unowned thread is: a grant at scope own does not reach it, and the
/// answer hides that it exists.
#[test]
fn an_unowned_chain_is_not_reached_at_scope_own() {
    let me = pid('a');
    let line = lines()
        .into_iter()
        .find(|line| line.path.service_ref == "service:worker-executions/resolve-approval")
        .unwrap();
    let held = grant(&me, holding(&line, Scope::Own));
    let needed = needed_under(
        Some(&line.path.clause),
        &line.params,
        true,
        &[line.path.base.to_owned()],
    )
    .unwrap();
    let refused = judge_grant(
        &Authorizer::new(),
        Some(&held),
        &held.unnarrowed_names(),
        line.path.service_ref,
        &needed,
        &Target {
            owner: Owner::NoneDeclared,
            resource: Some("T-1".to_owned()),
        },
        Some(NonOwnerRefusal::NotFound),
    )
    .unwrap_err();
    assert!(matches!(refused, DispatchError::NotFound), "{refused:?}");
}
