//! The two daemon-process tests of the signed synthetic external adapter: its
//! admission across a real restart and retained-runtime production
//! (external_adapter_restart_e2e), and leased-session startup after hard
//! deaths (leased_session_startup_e2e). Both run the daemon as a process; most
//! of their tests are ignored until the synthetic adapter binaries or a pinned
//! rig are present (tests/development/ignored-tests.tsv). Run one by name with
//! `cargo test -p ryeosd --test external_adapter <module>::`.
//!
//! The external-execution support modules are declared here, at the crate
//! root, because they name each other by `crate::` paths.

#![recursion_limit = "256"]

use ryeosd::test_support as common;

#[path = "../../../../../tests/e2e/external-execution/support/admitted_worker_evidence.rs"]
mod admitted_worker_evidence;
#[path = "../../../../../tests/e2e/external-execution/support/candidate_authoring.rs"]
#[allow(dead_code)]
mod candidate_authoring;
#[path = "../../../../../tests/e2e/external-execution/support/candidate_requirement.rs"]
mod candidate_requirement;
#[path = "../../../../../tests/e2e/external-execution/support/codex_runtime_producer.rs"]
mod codex_runtime_producer;
#[cfg(all(unix, feature = "handoff-test-support"))]
#[path = "../../../../../tests/e2e/external-execution/support/guest_runtime_flow.rs"]
#[allow(dead_code)]
mod guest_runtime_flow;
#[path = "../../../../../tests/e2e/external-execution/support/guest_runtime_producer.rs"]
#[allow(dead_code)]
mod guest_runtime_producer;
#[path = "../host_backed_qualification/mod.rs"]
mod host_backed_qualification;
#[cfg(all(unix, feature = "handoff-test-support"))]
#[path = "../../../../../tests/e2e/external-execution/support/independent_verifier_race.rs"]
mod independent_verifier_race;
#[path = "../../../../../tests/e2e/external-execution/support/independent_verifier_scenario.rs"]
mod independent_verifier_scenario;
#[path = "../../../../../tests/e2e/external-execution/support/native_evaluation.rs"]
mod native_evaluation;
#[path = "../../../../../tests/e2e/external-execution/support/offline_runtime_input.rs"]
mod offline_runtime_input;
#[path = "../../../../../tests/e2e/external-execution/support/ordinary_direct.rs"]
#[allow(dead_code)]
mod ordinary_direct;
#[path = "../../../../../tests/e2e/external-execution/support/ordinary_fixture.rs"]
mod ordinary_fixture;
#[path = "../../../../../tests/e2e/external-execution/support/public_enrollment.rs"]
mod public_enrollment;
#[path = "../../../../../tests/e2e/external-execution/support/public_enrollment_flow.rs"]
mod public_enrollment_flow;
#[path = "../../../../../tests/e2e/external-execution/support/public_launch.rs"]
mod public_launch;
#[path = "../../../../../tests/e2e/external-execution/support/public_native_evaluation_flow.rs"]
mod public_native_evaluation_flow;
#[path = "../../../../../tests/e2e/external-execution/support/public_native_mechanism_flow.rs"]
mod public_native_mechanism_flow;
#[path = "../../../../../tests/e2e/external-execution/support/public_qualification.rs"]
mod public_qualification;
#[path = "../../../../../tests/e2e/external-execution/support/public_verifier_input_flow.rs"]
mod public_verifier_input_flow;
#[path = "../../../../../tests/e2e/external-execution/support/qualification_fixture_node.rs"]
#[allow(dead_code)]
mod qualification_fixture_node;
#[path = "../../../../../tests/e2e/external-execution/support/qualification_node.rs"]
#[allow(dead_code)]
mod qualification_node;
#[path = "../../../../../tests/e2e/external-execution/support/retained_runtime_producer.rs"]
mod retained_runtime_producer;
#[path = "../../../../../tests/e2e/external-execution/support/runtime_qualification.rs"]
#[allow(dead_code)]
mod runtime_qualification;
#[path = "../../../../../tests/e2e/external-execution/support/signed_bundle.rs"]
mod signed_bundle;

// The support modules name these by `crate::` paths, and ordinary_fixture
// takes them all with `use crate::*`.
#[cfg(all(unix, feature = "handoff-test-support"))]
use host_backed_qualification::QualificationEndpoint;

use public_qualification::production_service;

use ordinary_fixture::*;

use std::path::{Path, PathBuf};

use anyhow::Context as _;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use common::DaemonHarness;
use ryeos_app::execution_policy::{ExecutionPolicy, ExecutionResponse};
use ryeos_state::external_content::products::ProductCaptureEvidence;
use serde_json::{Value, json};

mod external_adapter_restart_e2e;
mod leased_session_startup_e2e;
