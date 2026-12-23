//! Who a bundle-event chain belongs to.
//!
//! The owner is the first segment of every chain and idempotency ref name,
//! so two owners running items of one bundle never share a chain and a scan
//! of one owner's prefix never lists another's.

use anyhow::{Result, bail};

use crate::principal_id::PrincipalId;

/// The ref segment of the daemon's own history (admission events). It cannot
/// be a principal storage component: those are `pid-v1-` and 64 hex digits.
const DAEMON_SEGMENT: &str = "daemon";

/// The owner of a bundle-event chain.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BundleEventOwner {
    /// An identity's run.
    Principal(PrincipalId),
    /// History the daemon authors about itself, reachable by no capability.
    Daemon,
}

impl BundleEventOwner {
    /// The one place an owner becomes a ref-name segment. A principal's
    /// segment has a fixed length and shape, so no owner's `<segment>/`
    /// prefix matches another's.
    pub fn ref_segment(&self) -> String {
        match self {
            Self::Principal(owner) => owner.storage_component(),
            Self::Daemon => DAEMON_SEGMENT.to_owned(),
        }
    }

    /// The owner a ref segment names.
    pub fn from_ref_segment(segment: &str) -> Result<Self> {
        if segment == DAEMON_SEGMENT {
            return Ok(Self::Daemon);
        }
        match PrincipalId::from_storage_component(segment) {
            Ok(owner) => Ok(Self::Principal(owner)),
            Err(_) => bail!(
                "bundle event owner segment is neither a principal nor the daemon: {segment:?}"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(seed: &str) -> PrincipalId {
        format!("pid:v1:{}", lillux::cas::sha256_hex(seed.as_bytes()))
            .parse()
            .unwrap()
    }

    #[test]
    fn a_segment_round_trips_and_no_segment_prefixes_another() {
        let a = BundleEventOwner::Principal(principal("a"));
        let b = BundleEventOwner::Principal(principal("b"));
        let daemon = BundleEventOwner::Daemon;
        for owner in [&a, &b, &daemon] {
            assert_eq!(
                &BundleEventOwner::from_ref_segment(&owner.ref_segment()).unwrap(),
                owner
            );
        }
        let segments = [a.ref_segment(), b.ref_segment(), daemon.ref_segment()];
        for (i, left) in segments.iter().enumerate() {
            for (j, right) in segments.iter().enumerate() {
                if i != j {
                    assert!(
                        !format!("{right}/").starts_with(&format!("{left}/")),
                        "{left} prefixes {right}"
                    );
                }
            }
        }
        assert_eq!(a.ref_segment().len(), b.ref_segment().len());
    }

    #[test]
    fn a_made_up_segment_is_refused() {
        for bad in ["", "pid-v1-short", "Daemon", "pid-v1-".to_owned().as_str()] {
            assert!(BundleEventOwner::from_ref_segment(bad).is_err(), "{bad}");
        }
    }
}
