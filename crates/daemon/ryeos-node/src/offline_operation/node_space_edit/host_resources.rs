//! Host setup's numbers recorded as the node's own policy.
//!
//! `ryeos node host setup` records the four numbers it derived in the
//! `host_resources` section before it provisions the host service. The
//! record is a `node.policy-apply` request signed by the key host setup is
//! given and judged by the one check when it is delivered, like any policy
//! edit, so a key the node does not let change policy is refused there and
//! nothing is provisioned. The node applies the request at its next start.

use std::path::Path;

use anyhow::{Context as _, Result};
use ryeos_node_runtime::node_policy::sections::host_resources::{
    HostResourcesPolicy, RecordedHostResources, SECTION_NAME,
};

use super::policy::{NODE_POLICIES_DIR, PolicyEdit, QueuedPolicyEdit, queue_policy_edit};

/// Why host setup recorded nothing, or provisioned nothing after recording.
#[derive(Debug)]
pub enum HostResourcesRefusal {
    /// The node was initialised before its policy had a `host_resources`
    /// member, and a policy-apply request replaces only a member that is
    /// there: nothing was recorded or provisioned.
    MemberMissing { file: String },
    /// The record was queued and accepted, and provisioning then failed:
    /// the node takes the numbers at its next start all the same.
    ProvisionFailed {
        request_digest: String,
        cause: String,
    },
}

impl HostResourcesRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::MemberMissing { .. } => "host_resources_member_missing",
            Self::ProvisionFailed { .. } => "host_resources_provision_failed",
        }
    }
}

impl std::fmt::Display for HostResourcesRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MemberMissing { file } => write!(
                f,
                "{}: the node's policy has no `{SECTION_NAME}` member ({file}); it was initialised before host setup recorded its numbers. Nothing was recorded or provisioned: stop the node and run `ryeos node reset policy-generation --node-profile <profile> --host-class <class> --confirm`, then run host setup. Sections you applied with `ryeos node policy-apply` carry forward; on an older node the command names any section that differs from the profile and asks for `--keep-section` or `--reset-section` for each. The reset also removes any bundle the profile does not name; install those again afterwards with `ryeos bundle install`. If a binding pins one, the reset refuses and names it; pass `--invalidate-binding <section>/<id>` to go ahead",
                self.code()
            ),
            Self::ProvisionFailed {
                request_digest,
                cause,
            } => write!(
                f,
                "{}: recorded {request_digest}, which the node takes at its next start; provisioning failed: {cause}. Fix the cause and run host setup again",
                self.code()
            ),
        }
    }
}

impl std::error::Error for HostResourcesRefusal {}

/// Queue `recorded` as the node's `host_resources` section, signed by
/// `key`, then run `provision` only once the node has accepted the request.
pub fn record_host_resources_then<T>(
    app_root: &Path,
    recorded: &RecordedHostResources,
    key: &lillux::crypto::Ed25519SigningKey,
    provision: impl FnOnce(&QueuedPolicyEdit) -> Result<T>,
) -> Result<(QueuedPolicyEdit, T)> {
    let policy = HostResourcesPolicy::recording(recorded.clone());
    policy.validate()?;
    // Through JSON first, so each derivation is a plain mapping rather than
    // a YAML enum tag the policy input parser does not read.
    let body = serde_yaml::to_string(&serde_json::to_value(&policy)?)
        .context("serialize the host_resources policy")?;
    let file = app_root
        .join(NODE_POLICIES_DIR)
        .join(format!("{SECTION_NAME}.yaml"));
    if !file.is_file() {
        return Err(HostResourcesRefusal::MemberMissing {
            file: format!("{NODE_POLICIES_DIR}/{SECTION_NAME}.yaml"),
        }
        .into());
    }
    let edit = PolicyEdit {
        file,
        section: SECTION_NAME.to_owned(),
        body: body.into_bytes(),
    };
    let queued = queue_policy_edit(app_root, &edit, key)
        .context("record the host numbers as the node's host_resources policy")?;
    let provisioned =
        provision(&queued).map_err(|error| HostResourcesRefusal::ProvisionFailed {
            request_digest: queued.request_digest.clone(),
            cause: format!("{error:#}"),
        })?;
    Ok((queued, provisioned))
}
