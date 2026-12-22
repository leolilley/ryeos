#![recursion_limit = "512"]
//! A synthetic guest runtime qualified through the daemon's public services
//! and selected by a signed placement binding.
//!
//! The verifier runtime tree, the guest owner tree and the authored sources
//! are fixture setup before the daemon starts; every identity the binding
//! carries afterwards comes from the daemon's answers to the public services.

use ryeosd::test_support as common;

#[path = "../../../../tests/e2e/external-execution/support/candidate_authoring.rs"]
mod candidate_authoring;
#[path = "../../../../tests/e2e/external-execution/support/candidate_requirement.rs"]
mod candidate_requirement;
#[path = "../../../../tests/e2e/external-execution/support/qualification_fixture_node.rs"]
mod qualification_fixture_node;
#[path = "../../../../tests/e2e/external-execution/support/qualification_node.rs"]
mod qualification_node;
#[path = "../../../../tests/e2e/external-execution/support/runtime_qualification.rs"]
mod runtime_qualification;
