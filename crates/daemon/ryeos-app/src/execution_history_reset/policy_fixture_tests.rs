//! The first policy generation a reset test runs under. It stands in for the
//! generation init's first run publishes, before any authority act exists.

use ryeos_node_runtime::config::Config;

use super::tests::acquire_state_lock;
use ryeos_node_runtime::state_lock::default_lock_path;

pub(super) fn install_offline_policy(
    config: &Config,
    identity: &ryeos_node_runtime::identity::NodeIdentity,
    enabled: bool,
) {
    use ryeos_node_runtime::node_policy::generation::{
        NodeInitProfile, NodePolicyUpdate, publish_policy_update,
    };
    let source = ryeos_engine::test_support::workspace_root()
        .join("bundles/.ryeos/node/init/profiles/core.yaml");
    let raw = std::fs::read_to_string(&source).unwrap();
    let mut profile: NodeInitProfile =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw)).unwrap();
    if !enabled {
        profile.policies.get_mut("maintenance").unwrap()["offline_reset"] = serde_json::Value::Null;
    }
    let generation = profile
        .for_host_class("local")
        .unwrap()
        .validated_generation(
            &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
            &source,
        )
        .unwrap();
    let trust = ryeos_engine::trust::TrustStore::from_registry(
        identity.verifying_key().clone(),
        Vec::new(),
    )
    .unwrap();
    // Validating the quota reads the process-wide native state, which a
    // concurrent host's install or teardown moves through windows that
    // refuse as an inherited process. Hold the serial for the publish;
    // callers must not already hold it.
    let _serial = lillux_sqlite::test_host::serial();
    let lock = acquire_state_lock(&default_lock_path(&config.app_root)).unwrap();
    publish_policy_update(
        &config.app_root,
        &NodePolicyUpdate::initial(generation),
        identity,
        &trust,
        &lock,
    )
    .unwrap();
}
