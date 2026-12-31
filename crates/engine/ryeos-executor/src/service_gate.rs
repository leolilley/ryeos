//! The service gate: the one authority check at `execute_service_verified`.
//!
//! The gate judges the caller's grant, as [`CallerGrant::at_gate`] builds it
//! from the context, against the service's required capabilities and the
//! owner of what the service acts on, through [`Authorizer::check`]. A
//! refusal of the grant is `ServiceCapDenied` (403) with the check's typed
//! reason; a refusal of the node's own (it could not work out the owner) is
//! `AuthorityUnavailable` (503).

use ryeos_app::owner_resolvers::{OwnerResolvers, RecordOwner};
use ryeos_app::service_gate::{GateRefusal, GateTerms, decide};
use ryeos_app::service_owner::{
    NonOwnerRefusal, ServiceOwner, WhenAbsent, WhenRecordAbsent, extract_service_owner,
};
use ryeos_app::service_registry::FRESH_REQUEST_REQUIRED;
use ryeos_app::state::AppState;
use ryeos_runtime::authorizer::Authorizer;
use ryeos_runtime::grant_check::{CallerGrant, GrantRefusalReason, Owner, Proof, Refusal, Target};
use serde_json::Value;

use crate::dispatch_error::DispatchError;
use crate::executor::ExecutionContext;

/// What the service acts on, and how a caller the owner check turns away is
/// answered, as the service's signed item declares them.
pub(crate) struct Acts {
    pub target: Target,
    /// The targets of the other records a request names, each judged too, so
    /// a grant narrowed to one record's resource id does not reach another's.
    pub more: Vec<Target>,
    pub non_owner: Option<NonOwnerRefusal>,
    /// Whether the request named the record the owner block declares.
    pub record_named: bool,
}

fn refusal_400(code: &str, message: String) -> DispatchError {
    DispatchError::StructuredService {
        code: code.to_owned(),
        status: 400,
        body: serde_json::json!({ "code": code, "error": message }),
    }
}

/// The request value at `path`, kept when it is `null`: what a `present`
/// clause reads, since a field that exists counts whatever it holds.
fn field_present<'a>(params: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = params;
    for segment in path.split('.') {
        current = current.get(segment)?;
    }
    Some(current)
}

/// The request's value at `path`, a dotted path of named fields; `None` when
/// any step is absent or null.
fn field_at<'a>(params: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = params;
    for segment in path.split('.') {
        current = current.get(segment)?;
    }
    (!current.is_null()).then_some(current)
}

/// Every request value at `path`, which may carry one `*` segment standing for
/// each element of the list found there. `None` when any step is absent or
/// null on any branch, or a `*` meets something that is not a list, so a list
/// element that lacks the field is never skipped.
fn fields_at<'a>(params: &'a Value, path: &str) -> Option<Vec<&'a Value>> {
    let mut found = vec![params];
    for segment in path.split('.') {
        let mut next = Vec::with_capacity(found.len());
        for value in found {
            if segment == "*" {
                next.extend(value.as_array()?.iter());
            } else {
                next.push(value.get(segment).filter(|value| !value.is_null())?);
            }
        }
        found = next;
    }
    Some(found)
}

/// The record id a request field carries: a non-empty string or an integer.
fn record_id(path: &str, value: &Value) -> Result<String, DispatchError> {
    match value {
        Value::String(text) if !text.is_empty() => Ok(text.clone()),
        Value::Number(number) if number.is_i64() || number.is_u64() => Ok(number.to_string()),
        _ => Err(refusal_400(
            "request_field_invalid",
            format!(
                "request field `{path}` must name a record by a non-empty string or an integer"
            ),
        )),
    }
}

/// The identity the caller's grant speaks for.
fn caller_owner(ctx: &ExecutionContext) -> Owner {
    CallerGrant::at_gate(ctx.caller_grant.as_ref(), &ctx.caller_scopes)
        .identity
        .map_or(Owner::NoneDeclared, Owner::Known)
}

/// The owner the gate judges a named record at. A record the request
/// creates is judged at the caller's own identity only when it does not
/// exist; one that exists with no owner stays scope any only, so a create
/// cannot claim it, and an absent record of an item that does not create
/// answers as another's would.
fn found_owner(
    record: RecordOwner,
    when_record_absent: WhenRecordAbsent,
    caller: impl FnOnce() -> Owner,
) -> Owner {
    match record {
        RecordOwner::Owned(principal) => Owner::Known(principal),
        RecordOwner::Absent if when_record_absent == WhenRecordAbsent::Creates => caller(),
        RecordOwner::Unowned | RecordOwner::Absent => Owner::NoneDeclared,
    }
}

/// What the service acts on. The item declares the owner of what it acts on:
/// none (a node-wide service), the record its request names (read through
/// the resolver registered for the record's kind), or a collection of the
/// caller's records, which every scope that names an owner reaches and the
/// service narrows to the admitted scope. A record that is absent or owned
/// by no identity answers as one owned by someone else would: only a
/// scope-any entry admits it, so a caller cannot tell the two apart.
pub(crate) fn target_of(
    verified: &ryeos_engine::contracts::VerifiedItem,
    params: &Value,
    ctx: &ExecutionContext,
    state: &AppState,
    service_ref: &str,
) -> Result<Acts, DispatchError> {
    let unavailable = |cause: String| DispatchError::AuthorityUnavailable {
        service_ref: service_ref.to_owned(),
        cause,
    };
    let declared = extract_service_owner(&verified.resolved.metadata.extra)
        .map_err(|refusal| unavailable(format!("{}: {refusal}", refusal.code())))?;
    if let ServiceOwner::Records {
        records,
        non_owner_refusal,
    } = &declared
    {
        return records_acts(records, *non_owner_refusal, params, state, service_ref);
    }
    let (record_kind, fields, when_absent, when_record_absent, non_owner) = match declared {
        ServiceOwner::None => {
            return Ok(Acts {
                target: Target::undeclared(),
                more: Vec::new(),
                non_owner: None,
                record_named: false,
            });
        }
        ServiceOwner::Collection { .. } => {
            return Ok(Acts {
                target: Target::reachable(),
                more: Vec::new(),
                non_owner: None,
                record_named: false,
            });
        }
        ServiceOwner::Records { .. } => unreachable!("the records form returned above"),
        ServiceOwner::Record {
            record_kind,
            request_fields,
            when_absent,
            when_record_absent,
            non_owner_refusal,
        } => (
            record_kind,
            request_fields,
            when_absent,
            when_record_absent,
            non_owner_refusal,
        ),
    };
    let mut ids = Vec::new();
    for path in &fields {
        match field_at(params, path) {
            // A list of records: each is judged, and records of different
            // owners reach only a scope-any entry.
            Some(Value::Array(items)) => {
                for item in items {
                    ids.push(record_id(path, item)?);
                }
            }
            Some(value) => ids.push(record_id(path, value)?),
            None => {}
        }
    }
    if ids.is_empty() {
        let owner = match when_absent {
            None | Some(WhenAbsent::Refused) => {
                return Err(refusal_400(
                    "request_field_missing",
                    format!(
                        "the request must name a record in `{}`",
                        fields.join("`, `")
                    ),
                ));
            }
            Some(WhenAbsent::Collection) => Owner::Reachable,
            Some(WhenAbsent::Creates) => caller_owner(ctx),
            Some(WhenAbsent::NodeWide) => Owner::NoneDeclared,
        };
        return Ok(Acts {
            target: Target {
                owner,
                resource: None,
            },
            more: Vec::new(),
            non_owner: Some(non_owner),
            record_named: false,
        });
    }
    let resolve = state
        .extensions
        .get::<OwnerResolvers>()
        .and_then(|resolvers| resolvers.get(&record_kind))
        .ok_or_else(|| unavailable(format!("no owner resolver for record kind `{record_kind}`")))?;
    let mut owner: Option<Owner> = None;
    for id in &ids {
        let found = match resolve(state, id) {
            Ok(record) => found_owner(record, when_record_absent, || caller_owner(ctx)),
            Err(cause) => {
                return Ok(Acts {
                    target: Target {
                        owner: Owner::Unresolved { cause },
                        resource: None,
                    },
                    more: Vec::new(),
                    non_owner: Some(non_owner),
                    record_named: true,
                });
            }
        };
        owner = Some(match owner {
            None => found,
            Some(kept) if kept == found => kept,
            // Records of different owners: only a scope-any entry reaches
            // them all.
            Some(_) => Owner::NoneDeclared,
        });
    }
    let owner = owner.unwrap_or(Owner::NoneDeclared);
    let mut targets = ids.into_iter().map(|id| Target {
        owner: owner.clone(),
        resource: Some(id),
    });
    let target = targets.next().expect("at least one record id");
    Ok(Acts {
        target,
        more: targets.collect(),
        non_owner: Some(non_owner),
        record_named: true,
    })
}

/// The capabilities the gate requires of this request: the item's own, and
/// every one its `capability_by_value` clauses add for the request's values.
/// A clause the node cannot read is the node's refusal (503).
pub(crate) fn required_for(
    verified: &ryeos_engine::contracts::VerifiedItem,
    params: &Value,
    acts: &Acts,
    service_ref: &str,
    required_caps: &[String],
) -> Result<Vec<String>, DispatchError> {
    let clauses = ryeos_app::service_capability_clause::extract_capability_by_value(
        &verified.resolved.metadata.extra,
    )
    .map_err(|refusal| DispatchError::AuthorityUnavailable {
        service_ref: service_ref.to_owned(),
        cause: format!("{}: {refusal}", refusal.code()),
    })?;
    needed_under(&clauses, params, acts.record_named, required_caps)
}

/// [`required_for`] once the clause is read. A value the clause refuses is
/// answered 400 naming the field, never the value.
fn needed_under(
    clauses: &[ryeos_app::service_capability_clause::CapabilityByValue],
    params: &Value,
    record_named: bool,
    required_caps: &[String],
) -> Result<Vec<String>, DispatchError> {
    use ryeos_app::service_capability_clause::Applies;
    let mut needed = required_caps.to_vec();
    for clause in clauses {
        if clause.applies == Applies::RecordNamed && !record_named {
            continue;
        }
        // A word a record declares is read only once the caller is judged
        // for that record: see `declared_for`.
        if clause.declared_by.is_some() {
            continue;
        }
        let value = if clause.present.is_some() {
            field_present(params, &clause.request_field)
        } else {
            field_at(params, &clause.request_field)
        };
        add_required(clause, value, &mut needed)?;
    }
    Ok(needed)
}

/// Add what `clause` requires for `value` to `needed`; a value the clause
/// refuses is answered 400 naming the field, never the value.
fn add_required(
    clause: &ryeos_app::service_capability_clause::CapabilityByValue,
    value: Option<&Value>,
    needed: &mut Vec<String>,
) -> Result<(), DispatchError> {
    use ryeos_app::service_capability_clause::Requires;
    match clause.requires(value) {
        Requires::Nothing => {}
        Requires::Capability(added) => {
            if !needed.contains(&added.capability) {
                needed.push(added.capability.clone());
            }
        }
        Requires::Refused => {
            return Err(refusal_400(
                "request_value_not_admitted",
                format!(
                    "the value of request field `{}` is not one this service admits",
                    clause.request_field
                ),
            ));
        }
    }
    Ok(())
}

/// What a clause whose word a record declares adds to `needed`, read once
/// the caller has passed the gate for that record with `needed`: the
/// resolver reads another identity's admitted data, so a caller the owner
/// check turns away never learns what it holds. `None` when the item has no
/// such clause, or it does not apply. A resolver the node does not register,
/// or one that cannot read the record, is the node's refusal (503).
pub(crate) fn declared_for(
    verified: &ryeos_engine::contracts::VerifiedItem,
    params: &Value,
    acts: &Acts,
    state: &AppState,
    service_ref: &str,
    needed: &[String],
) -> Result<Option<(Vec<String>, Option<String>)>, DispatchError> {
    use ryeos_app::service_capability_clause::Applies;
    let unavailable = |cause: String| DispatchError::AuthorityUnavailable {
        service_ref: service_ref.to_owned(),
        cause,
    };
    let clauses = ryeos_app::service_capability_clause::extract_capability_by_value(
        &verified.resolved.metadata.extra,
    )
    .map_err(|refusal| unavailable(format!("{}: {refusal}", refusal.code())))?;
    // An item has at most one clause whose word a record declares: it
    // resolves one record, the one the gate has judged.
    let Some((clause, source)) = clauses
        .iter()
        .find_map(|clause| clause.declared_by.as_ref().map(|source| (clause, source)))
    else {
        return Ok(None);
    };
    if clause.applies == Applies::RecordNamed && !acts.record_named {
        return Ok(None);
    }
    let resolve = state
        .extensions
        .get::<ryeos_app::value_resolvers::ValueResolvers>()
        .and_then(|resolvers| resolvers.get(&source.resolver))
        .ok_or_else(|| unavailable(format!("no value resolver named `{}`", source.resolver)))?;
    let resolved = match (
        field_at(params, &source.record_field).and_then(Value::as_str),
        field_at(params, &clause.request_field).and_then(Value::as_str),
    ) {
        (Some(record), Some(value)) => resolve(state, record, value).map_err(unavailable)?,
        _ => Default::default(),
    };
    let mut more = needed.to_vec();
    add_required(clause, resolved.word.map(Value::String).as_ref(), &mut more)?;
    Ok(Some((more, resolved.at)))
}

/// The targets of an item that names several records of different kinds:
/// each is read through its own kind's resolver and judged at its own owner,
/// so a scope that reaches one record and not another refuses the call. A
/// missing field, or a record that does not exist, answers as one owned by
/// someone else would.
fn records_acts(
    records: &[(String, String)],
    non_owner: NonOwnerRefusal,
    params: &Value,
    state: &AppState,
    service_ref: &str,
) -> Result<Acts, DispatchError> {
    let unavailable = |cause: String| DispatchError::AuthorityUnavailable {
        service_ref: service_ref.to_owned(),
        cause,
    };
    let mut targets = Vec::with_capacity(records.len());
    for (kind, path) in records {
        let values = fields_at(params, path).unwrap_or_default();
        if values.is_empty() {
            return Err(refusal_400(
                "request_field_missing",
                format!("the request must name a record in `{path}`"),
            ));
        }
        for value in values {
            let id = record_id(path, value)?;
            let resolve = state
                .extensions
                .get::<OwnerResolvers>()
                .and_then(|resolvers| resolvers.get(kind))
                .ok_or_else(|| {
                    unavailable(format!("no owner resolver for record kind `{kind}`"))
                })?;
            let owner = match resolve(state, &id) {
                Ok(record) => found_owner(record, WhenRecordAbsent::Hidden, || Owner::NoneDeclared),
                Err(cause) => Owner::Unresolved { cause },
            };
            targets.push(Target {
                owner,
                resource: Some(id),
            });
        }
    }
    let mut targets = targets.into_iter();
    let target = targets.next().expect("records is never empty");
    Ok(Acts {
        target,
        more: targets.collect(),
        non_owner: Some(non_owner),
        record_named: true,
    })
}

/// Judge the context's caller for a service whose item states `terms`.
pub(crate) fn judge(
    authorizer: &Authorizer,
    ctx: &ExecutionContext,
    service_ref: &str,
    terms: &GateTerms,
    fresh_act: bool,
    acts: &Acts,
) -> Result<Proof, DispatchError> {
    let mut proofs = Vec::new();
    for target in std::iter::once(&acts.target).chain(&acts.more) {
        proofs.push(judge_grant(
            authorizer,
            ctx.caller_grant.as_ref(),
            &ctx.caller_scopes,
            service_ref,
            terms,
            fresh_act,
            target,
            acts.non_owner,
        )?);
    }
    Ok(Proof::join(proofs))
}

/// [`judge`] over the context's two authority fields, so the gate's rule is
/// tested without an engine.
fn judge_grant(
    authorizer: &Authorizer,
    caller_grant: Option<&CallerGrant>,
    caller_scopes: &[String],
    service_ref: &str,
    terms: &GateTerms,
    fresh_act: bool,
    target: &Target,
    non_owner: Option<NonOwnerRefusal>,
) -> Result<Proof, DispatchError> {
    let grant = CallerGrant::at_gate(caller_grant, caller_scopes);
    decide(authorizer, &grant, fresh_act, terms, target).map_err(|refusal| {
        let refusal = match refusal {
            GateRefusal::NotFresh => {
                return DispatchError::LaunchPolicyForbidden {
                    code: FRESH_REQUEST_REQUIRED.to_owned(),
                    message: format!(
                        "refusing to run `{service_ref}`: it is only the person's own signed \
                         request, not a call made from inside a run"
                    ),
                    binding: None,
                };
            }
            GateRefusal::Check(refusal) => refusal,
        };
        match refusal {
            // A caller turned away because the record is another's, where the
            // item hides that the record exists, is told no such record.
            Refusal::Grant(ref grant)
                if non_owner == Some(NonOwnerRefusal::NotFound)
                    && matches!(grant.reason, GrantRefusalReason::ScopeOutside { .. }) =>
            {
                DispatchError::NotFound
            }
            // A capability the item declares must be named, with a refusal
            // code of its own, is answered with that code.
            Refusal::Grant(ref grant)
                if terms.named.iter().any(|added| {
                    added.refusal_code.is_some() && grant.required == [added.capability.clone()]
                }) =>
            {
                let named = terms
                    .named
                    .iter()
                    .find(|added| grant.required == [added.capability.clone()])
                    .expect("matched above")
                    .refusal();
                DispatchError::StructuredService {
                    code: named.code,
                    status: named.status,
                    body: named.body,
                }
            }
            Refusal::Grant(_) => DispatchError::ServiceCapDenied {
                service_ref: service_ref.to_owned(),
                required: terms.required_caps.join(", "),
                caller_scopes: caller_scopes.to_vec(),
                reason_code: refusal.code(),
                reason: refusal.to_string(),
            },
            Refusal::Machine(machine) => DispatchError::AuthorityUnavailable {
                service_ref: service_ref.to_owned(),
                cause: machine.cause,
            },
        }
    })
}

#[cfg(test)]
#[path = "service_gate_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "service_gate_act_tests.rs"]
mod act_tests;
