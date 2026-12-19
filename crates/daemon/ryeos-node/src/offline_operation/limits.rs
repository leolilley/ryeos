//! The offline limits the node holds, read from its signed init completion.
//! The completion is the one home: nothing here supplies a number.

use std::path::Path;

use anyhow::{Context, Result};
use ryeos_node_runtime::offline_limits::OfflineLimits;

use super::contract::{Refusal, RefusalReason};

/// The limits the node's init completion records, read from a document whose
/// integrity is proven (signed by this node's operator, for this node) and
/// whose match with the live policy, bundles and capacity is not asked: the
/// operations that repair a drifted node are requests judged by these limits.
/// `None` is a node whose completion records none (or has none): it judges no
/// offline request. A record that cannot be proven is an error, which callers
/// treat as a failed read, not as a refusal.
pub fn read(app_root: &Path) -> Result<Option<OfflineLimits>> {
    #[cfg(test)]
    if let Some(limits) = test_limits::get() {
        return Ok(limits);
    }
    crate::init::sealed_offline_limits(app_root)
        .context("prove the init completion that records the offline limits")
}

/// The refusal for a node with no recorded limits, with its cure.
pub fn unconfigured() -> Refusal {
    Refusal::new(
        RefusalReason::OfflineLimitsUnconfigured,
        "offline_limits_unconfigured: this node's init completion records no offline limits; \
         run `ryeos init` on it again, which records the limits its profile names",
    )
}

/// The limits a facts report carries. A report without them is a node that
/// records none: the signer refuses rather than guess.
pub fn from_report(report: &serde_json::Value) -> Result<OfflineLimits> {
    let limits = report
        .get("offline_limits")
        .with_context(|| unconfigured().detail)?;
    let limits: OfflineLimits = serde_json::from_value(limits.clone())
        .context("the facts report's offline limits do not parse")?;
    limits.validate()?;
    Ok(limits)
}

/// What the unit tests of this module's neighbours judge against, in place of
/// a signed completion they do not build. Set per test thread.
#[cfg(test)]
pub(crate) mod test_limits {
    use std::cell::Cell;

    use ryeos_node_runtime::offline_limits::OfflineLimits;

    thread_local! {
        static LIMITS: Cell<Option<Option<OfflineLimits>>> = const { Cell::new(None) };
    }

    pub(crate) const FIXTURE: OfflineLimits = OfflineLimits {
        max_inbox_requests: 16,
        max_request_lifetime_secs: 24 * 60 * 60,
        default_request_lifetime_secs: 60 * 60,
    };

    pub(crate) fn set(limits: Option<OfflineLimits>) {
        LIMITS.with(|cell| cell.set(Some(limits)));
    }

    pub(super) fn get() -> Option<Option<OfflineLimits>> {
        LIMITS.with(Cell::get)
    }
}
