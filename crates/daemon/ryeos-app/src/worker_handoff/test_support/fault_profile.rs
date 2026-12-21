//! The declared fault profile of the explicit handoff: the crash points the
//! design claims to survive, each with the state expected after recovery, for
//! each workload profile the suite qualifies. The data file drives the run;
//! the equality test below ties it to the executable acceptance matrix both
//! ways, field by field, so neither can drift from the other.

use super::{HANDOFF_ACCEPTANCE_MATRIX, HandoffAcceptanceCase};
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::Value;

const FAULT_PROFILE: &str = include_str!("fault-profile.yaml");
const SCHEMA: &str = "ryeos.handoff_fault_profile.v1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaultProfile {
    pub schema: String,
    /// The handoff workloads the suite qualifies, by `workload_profile_id`.
    pub workload_profiles: Vec<String>,
    /// One entry per crash point: the matrix case it names, with that case's
    /// boundary, node, request outcome, recovery, cut and recovered state.
    pub points: Vec<Value>,
}

pub fn load() -> Result<FaultProfile> {
    let profile: FaultProfile =
        serde_yaml::from_str(FAULT_PROFILE).context("the fault profile parses")?;
    anyhow::ensure!(
        profile.schema == SCHEMA,
        "the fault profile's schema is `{}`, not `{SCHEMA}`",
        profile.schema
    );
    anyhow::ensure!(
        !profile.workload_profiles.is_empty(),
        "the fault profile names no workload profile"
    );
    Ok(profile)
}

/// The case a profile entry names, from the matrix.
pub fn case_named(case_id: &str) -> Result<&'static HandoffAcceptanceCase> {
    HANDOFF_ACCEPTANCE_MATRIX
        .iter()
        .find(|case| case.case_id == case_id)
        .with_context(|| {
            format!("the fault profile names case `{case_id}`, which the matrix lacks")
        })
}

fn case_id_of(point: &Value) -> Result<&str> {
    point
        .get("case_id")
        .and_then(Value::as_str)
        .context("a fault profile entry has no `case_id`")
}

/// The (workload profile, case id) pairs one qualifying run must run: every
/// profile against every entry, in file order.
pub fn pairs(profile: &FaultProfile) -> Result<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    for workload in &profile.workload_profiles {
        for point in &profile.points {
            pairs.push((workload.clone(), case_id_of(point)?.to_owned()));
        }
    }
    Ok(pairs)
}

/// Compare one entry with the matrix case it names, field by field.
fn compare(point: &Value, case: &HandoffAcceptanceCase) -> Result<()> {
    let expected = serde_json::to_value(case).context("the matrix case serializes")?;
    let (Some(point), Some(expected)) = (point.as_object(), expected.as_object()) else {
        anyhow::bail!("a fault profile entry or a matrix case is not an object");
    };
    for field in expected.keys() {
        let found = point
            .get(field)
            .with_context(|| format!("case `{}`: the profile lacks `{field}`", case.case_id))?;
        anyhow::ensure!(
            found == &expected[field],
            "case `{}`: `{field}` is {found} in the profile and {} in the matrix",
            case.case_id,
            expected[field]
        );
    }
    for field in point.keys() {
        anyhow::ensure!(
            expected.contains_key(field),
            "case `{}`: the profile carries `{field}`, which the matrix does not",
            case.case_id
        );
    }
    Ok(())
}

/// The profile and the matrix name the same cases in the same order, and each
/// entry equals its case in every field.
pub fn assert_equals_matrix(profile: &FaultProfile) -> Result<()> {
    let listed: Vec<&str> = profile
        .points
        .iter()
        .map(case_id_of)
        .collect::<Result<_>>()?;
    let matrix: Vec<&str> = HANDOFF_ACCEPTANCE_MATRIX
        .iter()
        .map(|case| case.case_id)
        .collect();
    anyhow::ensure!(
        listed == matrix,
        "the fault profile lists {listed:?} and the matrix {matrix:?}"
    );
    for point in &profile.points {
        compare(point, case_named(case_id_of(point)?)?)?;
    }
    Ok(())
}

/// The data file the matrix implies, as YAML. With
/// `RYEOS_PRINT_FAULT_PROFILE=1 cargo test -p ryeos-app --lib fault_profile -- --nocapture`
/// the equality test prints it first, to regenerate the file after a matrix change.
#[cfg(test)]
fn generated_profile_yaml() -> String {
    let points: Vec<Value> = HANDOFF_ACCEPTANCE_MATRIX
        .iter()
        .map(|case| serde_json::to_value(case).expect("the case serializes"))
        .collect();
    let document = serde_json::json!({
        "schema": SCHEMA,
        "workload_profiles": ["worker:handoff-fixture/portable"],
        "points": points,
    });
    serde_yaml::to_string(&document).expect("the profile serializes")
}

#[test]
fn the_fault_profile_equals_the_acceptance_matrix_both_ways() {
    if std::env::var_os("RYEOS_PRINT_FAULT_PROFILE").is_some() {
        println!(
            "FAULT_PROFILE_BEGIN\n{}FAULT_PROFILE_END",
            generated_profile_yaml()
        );
    }
    let profile = load().expect("the fault profile loads");
    assert_equals_matrix(&profile).expect("the profile and the matrix agree");
}

#[test]
fn a_drifted_profile_is_refused_in_each_direction() {
    let mut profile = load().expect("the fault profile loads");
    // A matrix case with no entry.
    let dropped = profile.points.pop().expect("the profile has entries");
    assert!(assert_equals_matrix(&profile).is_err());
    profile.points.push(dropped);
    // An entry whose recovered state differs from its case.
    let mut drifted = profile.points.clone();
    drifted[0]["after_recovery"]["workspace"] = Value::String("planted".to_owned());
    let drifted = FaultProfile {
        schema: SCHEMA.to_owned(),
        workload_profiles: profile.workload_profiles.clone(),
        points: drifted,
    };
    let error = assert_equals_matrix(&drifted).unwrap_err().to_string();
    assert!(error.contains("after_recovery"), "{error}");
    // An entry the matrix has no case for.
    let mut extra = profile.points.clone();
    extra[0]["case_id"] = Value::String("no_such_case".to_owned());
    let extra = FaultProfile {
        schema: SCHEMA.to_owned(),
        workload_profiles: profile.workload_profiles.clone(),
        points: extra,
    };
    assert!(assert_equals_matrix(&extra).is_err());
}
