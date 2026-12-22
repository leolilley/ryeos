//! A recorded graph node whose directly named callee declares a shared
//! writable workspace compiles with an advisory finding; the dispatch refusal
//! stays the decision. The graphs and tools are signed fixtures read through
//! the live core bundles' registries.

use std::collections::BTreeMap;

use anyhow::Result;
use ryeos_app::thread_lifecycle::*;
use ryeos_engine::{
    contracts::*,
    effective_program::*,
    recorded_callee_findings::{
        EffectiveFinding, RECORDED_NODE_CALLEE_DECLARES_WRITES, RECORDED_NODE_CALLEE_UNRESOLVED,
    },
};
use serde_json::json;

use super::evaluator_contract_tests::Fixture;

/// Validate one fixture graph and read the findings for its recorded callees.
fn findings_for(fixture: &Fixture, graph: &str) -> Result<(Vec<EffectiveFinding>, usize)> {
    let engine = &fixture.state.engine;
    let context = PlanContext {
        logical_project: LogicalProject::Absent(LogicalProjectAbsence::Projectless),
        requested_by: EffectivePrincipal::Local(Principal {
            fingerprint: fixture.state.identity.principal_id(),
            scopes: vec!["*".into()],
        }),
        project_context: ProjectContext::None,
        subject_resolution_authority: SubjectResolutionAuthority::Projectless,
        current_site_id: "site:test".into(),
        origin_site_id: "site:test".into(),
        execution_hints: ExecutionHints::default(),
        scheduled_fire: None,
        validate_only: false,
    };
    let binding = AdmittedProjectBinding::explicit_projectless(engine, &context)?;
    let item_ref = format!("graph:evaluator-fixture/{graph}");
    let admission = preflight_root_execution(ResolveRootExecutionParams {
        engine,
        plan_context: context,
        project_binding: binding,
        node_history_policy:
            &ryeos_engine::history_policy::ResolvedNodeThreadHistoryPolicy::test_policy(),
        item_ref: &item_ref,
        ref_bindings: BTreeMap::new(),
        product_selections: vec![],
        launch_mode: "wait",
        parameters: json!({}),
        usage_subject: None,
        usage_subject_asserted_by: None,
        creates_chain_root: true,
    })?
    .root_admission;
    let mut resolution = admission.resolution_output().clone();
    let roots = engine.resolution_roots(
        None,
        LogicalProject::Absent(LogicalProjectAbsence::Projectless),
    );
    ryeos_app::effective_program_preparation::prepare_preselection_effective_program(
        engine,
        &admission.verified_subject().resolved,
        &mut resolution,
        &roots,
        &engine.trust_store,
        None,
        ryeos_app::runtime_capability_admission::ProjectMint::NoProjectMint,
    )?;
    let _ = take_recovered_effective_program_derived(&mut resolution);
    let validation = engine.effective_validators.validate("graph", &resolution)?;
    let named = validation.recorded_callees().len();
    Ok((engine.recorded_callee_findings(&roots, &validation), named))
}

#[test]
fn a_durable_node_with_a_writing_callee_reports_a_finding_and_compiles() -> Result<()> {
    ryeos_engine::skip_without_live_bundles!(Ok(()));
    let fixture = Fixture::new()?;
    let (findings, named) = findings_for(&fixture, "writer-caller")?;
    assert_eq!(named, 1);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, RECORDED_NODE_CALLEE_DECLARES_WRITES);
    assert_eq!(findings[0].node, "call");
    assert_eq!(findings[0].callee_ref, "tool:evaluator-fixture/writer");
    assert!(
        findings[0]
            .detail
            .contains("durable_node_callee_writes_beyond_result"),
        "{}",
        findings[0].detail
    );

    // A callee that only reads the workspace is no finding.
    let (control, named) = findings_for(&fixture, "declared-caller")?;
    assert_eq!(named, 1);
    assert!(control.is_empty(), "{control:?}");
    Ok(())
}

#[test]
fn an_unresolved_callee_is_reported_and_does_not_fail_the_compile() -> Result<()> {
    ryeos_engine::skip_without_live_bundles!(Ok(()));
    let fixture = Fixture::new()?;
    let (findings, named) = findings_for(&fixture, "missing-caller")?;
    assert_eq!(named, 1);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].code, RECORDED_NODE_CALLEE_UNRESOLVED);
    assert_eq!(findings[0].callee_ref, "tool:evaluator-fixture/absent");
    Ok(())
}

#[test]
fn a_graph_with_no_recorded_node_has_no_callees_and_no_findings() -> Result<()> {
    ryeos_engine::skip_without_live_bundles!(Ok(()));
    let fixture = Fixture::new()?;
    let (findings, named) = findings_for(&fixture, "check")?;
    assert_eq!(named, 0);
    assert!(findings.is_empty());
    Ok(())
}
