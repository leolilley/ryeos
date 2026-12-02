//! A fire refused at launch admission for a reason the schedule's owner can
//! cure (a missing content binding, a launch with no project identity).

/// The refusal a fire records as its outcome. `code` is one fixed token from
/// the launch layer's closed set of owner-curable refusals, never text taken
/// from an error; `detail` goes to the daemon log only and is never stored on
/// the fire. Unlike a refusal of the schedule's own authority, it does not
/// pause the schedule: the owner cures it and the next boundary may run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledLaunchRefusal {
    code: &'static str,
    detail: String,
}

impl ScheduledLaunchRefusal {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }

    /// The fixed code the fire records.
    pub fn code(&self) -> &'static str {
        self.code
    }

    /// The typed refusal anywhere in an error's chain, if the error is one.
    pub fn find(error: &anyhow::Error) -> Option<&Self> {
        error.chain().find_map(|cause| cause.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for ScheduledLaunchRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "scheduled launch refused ({}): {}",
            self.code, self.detail
        )
    }
}

impl std::error::Error for ScheduledLaunchRefusal {}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context as _;

    #[test]
    fn refusal_is_found_through_added_context_and_keeps_only_its_code() {
        let error = Err::<(), _>(anyhow::Error::new(ScheduledLaunchRefusal::new(
            "external_content_binding_unavailable",
            "no active operator binding for manifest abc",
        )))
        .context("admit scheduler fire")
        .unwrap_err();
        let refusal = ScheduledLaunchRefusal::find(&error).expect("typed refusal");
        assert_eq!(refusal.code(), "external_content_binding_unavailable");
        assert!(ScheduledLaunchRefusal::find(&anyhow::anyhow!("io")).is_none());
    }
}
