//! Shared node foundations, independent of App's domain service container.
//!
//! The complete foundation extraction is being assembled. Registry primitives
//! already have one owner shared by composition readers and App mutations.

/// Owner token carried by the secure temporaries this crate publishes.
pub(crate) const NODE_RUNTIME_TEMP_PURPOSE: lillux::TempPurpose =
    lillux::TempPurpose::new("node-runtime");

pub mod registry;

pub mod calibration_policy;

pub mod act_applier;
pub mod admission_token;
pub mod authority_log;
pub mod bundle_admission;
pub mod bundle_bootstrap;
pub mod node_config_source;
pub mod node_document;
pub mod node_genesis;

pub mod condition;
pub mod config;
pub mod disclosure;

pub mod engine_init;

pub mod grant_body;
mod grant_file;
pub mod grant_revocation;
pub mod identity;
pub mod in_place_roots;
pub mod issued_grant_lifetime;
pub mod issuer_chain;
pub mod issuer_chain_source;
pub mod item_revision;
pub mod launch_trust_admit;
pub mod node_name;
pub mod operator_identity;
pub mod own_bundle_limits;
pub mod own_bundle_registrations;

pub mod remote_delegation;
pub mod role;
pub mod role_gate;
mod service_item;

pub mod node_policy;
pub mod offline_admission;
pub mod offline_limits;

pub mod startup_refusal;
pub mod state_lock;
