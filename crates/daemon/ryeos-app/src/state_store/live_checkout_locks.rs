//! Holds on live checkouts: one live writer per checkout.
use super::*;

impl StateStore {
    pub fn take_live_checkout_lock(
        &self,
        take: &runtime_db::LiveCheckoutLockTake<'_>,
    ) -> Result<runtime_db::LiveCheckoutLockOutcome> {
        let _permit = self.acquire_write_permit()?;
        let g = self.lock()?;
        g.runtime_db.take_live_checkout_lock(take)
    }

    pub fn release_live_checkout_lock(&self, holder_id: &str) -> Result<usize> {
        let _permit = self.acquire_write_permit()?;
        let g = self.lock()?;
        g.runtime_db.release_live_checkout_lock(holder_id)
    }

    pub fn release_live_checkout_locks_of_thread(&self, thread_id: &str) -> Result<usize> {
        let _permit = self.acquire_write_permit()?;
        let g = self.lock()?;
        g.runtime_db
            .release_live_checkout_locks_of_thread(thread_id)
    }

    pub fn live_checkout_holders(
        &self,
        checkout_key: &str,
    ) -> Result<Vec<runtime_db::LiveCheckoutHolder>> {
        let g = self.lock()?;
        g.runtime_db.live_checkout_holders(checkout_key)
    }

    pub fn live_checkout_locks(&self) -> Result<Vec<runtime_db::LiveCheckoutHolder>> {
        let g = self.lock()?;
        g.runtime_db.live_checkout_locks()
    }
}
