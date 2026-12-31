//! Remote node operations.
//!
//! Outbound HTTP client, remotes config, and CAS push pipeline for
//! communicating with remote ryEOS nodes. Used by the daemon's service
//! handlers (`remote_configure`, `remote_list`, etc.).

pub mod bundle_set_stage;
pub mod bundle_set_update;
pub mod bundle_set_update_start;
pub mod client;
pub mod config;
pub mod descriptor;
pub mod descriptor_fetch;
pub mod forward;
pub mod import;
pub(crate) mod move_job;
pub mod product_push;
pub mod profiles_member;
pub mod public_key_answer;
pub mod pull;
pub mod push;
pub mod qualification_testimony_push;
mod request_body;
pub mod result_attestation;
#[cfg(feature = "test-support")]
pub mod test_publication;
