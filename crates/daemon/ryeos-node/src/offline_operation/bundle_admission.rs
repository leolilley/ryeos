//! Who installs for a stopped-node operation that installs a bundle: the
//! signer of its request, judged by the one check on its grant for the
//! operation's exact scope. The install judges that signer from the source
//! tree before it copies a byte and writes the node's admission record for the
//! bundle as the signer's act, so the operation admits nothing on its own.

use std::path::PathBuf;

use anyhow::{Context as _, Result};
use ryeos_node_runtime::authority_log::trim::Retention;
use ryeos_node_runtime::bundle_admission::{CommandRegistrationPolicy, Installer};
use ryeos_node_runtime::identity::VerifiedAuthorizedKeyGrant;
use ryeos_node_runtime::node_policy::sections::authority_log::AuthorityLogPolicy;
use ryeos_node_runtime::node_policy::sections::command_registration::CommandRegistrationAuthority;

use super::table::{HandlerContext, lookup};
use crate::bundle_install::{AdmissionMode, InstallAdmission};

/// What an install admits as for one operation: the signer's installer
/// standing, the policy that judges command claims, and the grant the act is
/// admitted by.
pub(super) struct OfflineInstaller<'a> {
    ctx: &'a HandlerContext<'a>,
    installer: Installer,
    policy: CommandRegistrationPolicy,
    retention: Option<Retention>,
    keys_dir: PathBuf,
    grant: VerifiedAuthorizedKeyGrant,
    scope: String,
}

impl<'a> OfflineInstaller<'a> {
    pub(super) fn of(ctx: &'a HandlerContext<'a>) -> Result<Self> {
        let policy =
            CommandRegistrationAuthority::load_offline(ctx.app_root, ctx.node)?.runtime_policy();
        let installer = ryeos_node_runtime::bundle_admission::installer_for_key(
            ctx.app_root,
            ctx.node,
            &ctx.request.signer_fingerprint,
            ctx.arrived_local,
        )?;
        let keys_dir = super::envelope::authorized_keys_dir(ctx.app_root);
        let spec = lookup(&ctx.request.operation)
            .with_context(|| format!("no operation `{}`", ctx.request.operation))?;
        let grant = ryeos_node_runtime::identity::load_verified_authorized_key(
            &ctx.request.signer_fingerprint,
            &keys_dir,
            ctx.node,
        )?
        .with_context(|| {
            format!(
                "{} holds no grant on this node",
                ctx.request.signer_fingerprint
            )
        })?;
        // An act carries the window the log's head states, so a node whose
        // policy generation does not load still applies it.
        let retention = AuthorityLogPolicy::load_offline(ctx.app_root, ctx.node)
            .ok()
            .map(|policy| policy.retention());
        Ok(Self {
            ctx,
            installer,
            policy,
            retention,
            keys_dir,
            grant,
            scope: spec.scope(),
        })
    }

    pub(super) fn admission(&self) -> InstallAdmission<'_> {
        InstallAdmission {
            installer: &self.installer,
            policy: &self.policy,
            retention: self.retention.as_ref(),
            admission: AdmissionMode::Offline {
                authorized_keys_dir: &self.keys_dir,
                node: self.ctx.node,
                grant: &self.grant,
                scope: &self.scope,
                local_socket: self.ctx.arrived_local,
            },
            // A signed replace carries no schedules.
            schedules: None,
        }
    }
}
