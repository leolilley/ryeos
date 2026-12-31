//! ryeos-node integration tests: shipped-profile policies, the host-class matrix and a caller guard.
//!
//! One test binary for these former test files, each kept as a module so its
//! tests are named `<module>::<test>`. They set no process-global state, so they
//! share a process; a test that does stays its own binary with its reason in
//! `Cargo.toml`.

#[path = "../../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

mod completion_document_readers_guard;
mod completion_reseal_callers_guard;
mod composition_host_class_matrix;
mod first_holder_top_up_callers_guard;
mod shipped_profile_authority_change_policy;
mod shipped_profile_caller_roles;
mod shipped_profile_candidate_integration_policy;
mod shipped_profile_client_address_section;
mod shipped_profile_every_section;
mod shipped_profile_hosted_section;
mod shipped_profile_key_custody_policy;
mod shipped_profile_publication_lane_policy;
mod shipped_profile_publication_policy;
