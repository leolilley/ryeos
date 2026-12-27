//! A recorded position in the log, judged against what the log still holds.
//!
//! A document that stands for a grant records where in the log the grant's
//! digest stood: the entry's sequence and its envelope hash. Retention later
//! removes the body, then the envelope behind a checkpoint, so a reader judges
//! the position by what is left, and never re-judges the grant itself.

use super::{AuthorityLog, CHECKPOINT_KIND, Checkpoint};

/// Why a recorded position does not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PositionRefusal {
    /// The position is past the log's newest entry: the log never had it.
    PastHead,
    /// The envelope at the position is not the one recorded.
    EnvelopeDiffers,
    /// The body is still held and its digest is not the grant's.
    GrantDiffers,
    /// The entry is gone and no checkpoint covers the position.
    NotCovered,
}

impl std::fmt::Display for PositionRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::PastHead => "the recorded authority-log position is past the log's head",
            Self::EnvelopeDiffers => {
                "the envelope at the recorded authority-log position is not the one recorded"
            }
            Self::GrantDiffers => {
                "the entry at the recorded authority-log position does not hold the grant digest"
            }
            Self::NotCovered => {
                "the recorded authority-log position is neither held nor covered by a checkpoint"
            }
        })
    }
}

impl std::error::Error for PositionRefusal {}

impl AuthorityLog {
    /// Whether the position `seq` with `envelope_hash` holds `grant_digest`:
    /// - the body still held: its `after` must be the grant digest, and the
    ///   envelope hash must match;
    /// - only the envelope held: its hash must match the recorded one;
    /// - the entry dropped behind a checkpoint: the checkpoint must cover
    ///   `seq` (`trimmed_through >= seq`). That case is the node's own word
    ///   about its own log, which the log's signed head and chain keep honest
    ///   (the chain verifies through `trimmed_hash`); it cannot be checked
    ///   against an envelope that is no longer there.
    ///
    /// Nothing about the grant is judged again.
    pub fn position_holds(
        &self,
        seq: u64,
        envelope_hash: &str,
        grant_digest: &str,
    ) -> Result<(), PositionRefusal> {
        let head = self
            .entries()
            .iter()
            .map(|entry| entry.envelope.seq)
            .max()
            .unwrap_or(0);
        if seq > head {
            return Err(PositionRefusal::PastHead);
        }
        if let Some(entry) = self.entries().iter().find(|e| e.envelope.seq == seq) {
            if entry.envelope.hash().ok().as_deref() != Some(envelope_hash) {
                return Err(PositionRefusal::EnvelopeDiffers);
            }
            return match &entry.body {
                Some(body) if body.after.as_deref() != Some(grant_digest) => {
                    Err(PositionRefusal::GrantDiffers)
                }
                _ => Ok(()),
            };
        }
        // A grant the newest checkpoint retained is judged against what it kept.
        if let Some(item) = super::store::newest_checkpoint(self.entries())
            .and_then(|checkpoint| checkpoint.retained.into_iter().find(|item| item.seq == seq))
        {
            if item.envelope_hash != envelope_hash {
                return Err(PositionRefusal::EnvelopeDiffers);
            }
            if item.after != grant_digest {
                return Err(PositionRefusal::GrantDiffers);
            }
            return Ok(());
        }
        let covered = self
            .entries()
            .iter()
            .filter(|entry| entry.envelope.kind == CHECKPOINT_KIND)
            .filter_map(|entry| entry.body.as_ref())
            .filter_map(|body| serde_json::from_value::<Checkpoint>(body.act.clone()).ok())
            .map(|checkpoint| checkpoint.trimmed_through)
            .max();
        if covered.is_some_and(|through| through >= seq) {
            Ok(())
        } else {
            Err(PositionRefusal::NotCovered)
        }
    }

    /// Where the log holds the grant whose file digest is `grant_digest`: the
    /// newest live entry that issued it, else the entry the newest checkpoint
    /// retained for it. Found without reading any body once the body is gone.
    pub fn grant_position(&self, grant_digest: &str) -> anyhow::Result<Option<(u64, String)>> {
        if let Some(entry) = self.entries().iter().rev().find(|entry| {
            entry
                .body
                .as_ref()
                .is_some_and(|body| body.after.as_deref() == Some(grant_digest))
        }) {
            return Ok(Some((entry.envelope.seq, entry.envelope.hash()?)));
        }
        Ok(super::store::newest_checkpoint(self.entries())
            .and_then(|checkpoint| {
                checkpoint
                    .retained
                    .into_iter()
                    .find(|item| item.after == grant_digest)
            })
            .map(|item| (item.seq, item.envelope_hash)))
    }

    /// Where the log holds the policy generation `generation`: the newest
    /// live `policy_change` entry whose act names it. A generation no entry
    /// wrote (the one initialization wrote from its profile) or whose entry
    /// has lost its body has none.
    pub fn policy_position(&self, generation: &str) -> Option<(u64, String)> {
        self.entries()
            .iter()
            .rev()
            .find(|entry| {
                entry.envelope.kind == "policy_change"
                    && entry.body.as_ref().is_some_and(|body| {
                        body.act.get("generation").and_then(|value| value.as_str())
                            == Some(generation)
                    })
            })
            .and_then(|entry| Some((entry.envelope.seq, entry.envelope.hash().ok()?)))
    }
}
