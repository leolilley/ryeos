//! The authority log's repair through the one applier: under the act lock,
//! the signer judged again by the one check, then the log truncated at the
//! break the request names with its repair entry written there.

use super::{ActRefusal, Admission, Applier, act_lock};
use crate::authority_log::Envelope;
use crate::authority_log::repair::{RepairExpect, RepairRefusal};

/// A repair refused: by the judge, or by what the scan found.
#[derive(Debug)]
pub enum LogRepairRefusal {
    Judged(ActRefusal),
    Repair(RepairRefusal),
}

impl std::fmt::Display for LogRepairRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Judged(refusal) => write!(f, "{refusal}"),
            Self::Repair(refusal) => write!(f, "{refusal}"),
        }
    }
}

impl std::error::Error for LogRepairRefusal {}

impl Applier<'_> {
    /// Repair the log as `expect` names, as the signer `admission` judges, by
    /// the signer whose grant is `signer_key` at `signer_digest`, recording
    /// `act` (the signed request it rests on) in the repair entry. A request
    /// whose repair entry already stands, `request_digest`, returns that
    /// entry and changes nothing.
    #[allow(clippy::too_many_arguments)]
    pub fn repair_log(
        &self,
        admission: Admission<'_>,
        expect: &RepairExpect,
        actor: crate::grant_body::PrincipalId,
        signer_key: &str,
        signer_digest: &str,
        request_digest: &str,
        act: serde_json::Value,
    ) -> Result<Envelope, LogRepairRefusal> {
        self.held
            .ensure_protects_app_root(self.app_root)
            .map_err(|error| LogRepairRefusal::Judged(ActRefusal::Failed(error)))?;
        let _held = act_lock::take(self.app_root)
            .map_err(|error| LogRepairRefusal::Judged(ActRefusal::Failed(error)))?;
        // The repair is a stopped-node act: only a signed offline request
        // is judged for it, by the one check for its exact scope.
        if !matches!(admission, Admission::Offline { .. }) {
            return Err(LogRepairRefusal::Judged(ActRefusal::Refused {
                code: "authority_log_repair_offline_only",
                detail: "the authority log is repaired only by a signed stopped-node request"
                    .to_owned(),
            }));
        }
        self.judge(&admission, &mut [])
            .map_err(LogRepairRefusal::Judged)?;
        if let Some(made) = crate::authority_log::repair::recorded(self.app_root, request_digest)
            .map_err(|error| {
                LogRepairRefusal::Repair(crate::authority_log::repair::RepairRefusal::Failed(
                    std::sync::Arc::new(error),
                ))
            })?
        {
            return Ok(made);
        }
        crate::authority_log::repair::repair(
            self.app_root,
            self.node_key,
            expect,
            actor,
            signer_key,
            signer_digest,
            act,
            self.now,
        )
        .map_err(LogRepairRefusal::Repair)
    }
}
