//! The synthetic lifecycle adapter's tests, in one binary: its protocol and
//! routed-verifier scenarios (protocol), the runtime qualification fixtures
//! on a live node (qualification_fixture), the capability report reader
//! (capability_report_reader) and the local-route worker control
//! (local_route_worker). Run one by name with
//! `cargo test -p ryeos-synthetic-external-lifecycle-adapter --test adapter <module>::`.
//!
//! The external-execution support modules are declared here, at the crate
//! root, because they name each other by `crate::` paths.

#![recursion_limit = "256"]

#[path = "../../../support/admitted_worker_evidence.rs"]
#[allow(dead_code)]
mod admitted_worker_evidence;
#[path = "../../../support/candidate_authoring.rs"]
#[allow(dead_code)]
mod candidate_authoring;
#[path = "../../../support/candidate_operation_sources.rs"]
#[allow(dead_code)]
mod candidate_operation_sources;
#[path = "../../../support/candidate_requirement.rs"]
#[allow(dead_code)]
mod candidate_requirement;
#[path = "../../../support/independent_verifier_scenario.rs"]
#[allow(dead_code)]
mod independent_verifier_scenario;
#[path = "../../../support/node_capability_report.rs"]
#[allow(dead_code)]
mod node_capability_report;
#[path = "../../../support/qualification_fixture_node.rs"]
#[allow(dead_code)]
mod qualification_fixture_node;
#[path = "../../../support/qualification_node.rs"]
#[allow(dead_code)]
mod qualification_node;
#[path = "../../../support/runtime_qualification.rs"]
#[allow(dead_code)]
mod runtime_qualification;
#[path = "../../../support/runtime_qualification_fixture.rs"]
#[allow(dead_code)]
mod runtime_qualification_fixture;
#[path = "../../../support/runtime_qualification_placement.rs"]
#[allow(dead_code)]
mod runtime_qualification_placement;
#[path = "../../../support/signed_bundle.rs"]
#[allow(dead_code)]
mod signed_bundle;

mod capability_report_reader;
mod local_route_worker;
mod protocol;
mod qualification_fixture;
