//! The parked-run index, through the store's write permit and lock.
use super::*;

impl StateStore {
    pub fn record_run_authority_wait(&self, wait: &runtime_db::RunAuthorityWait) -> Result<()> {
        let _permit = self.acquire_write_permit()?;
        let g = self.lock()?;
        g.runtime_db.record_run_authority_wait(wait)
    }

    pub fn run_authority_wait(
        &self,
        thread_id: &str,
    ) -> Result<Option<runtime_db::RunAuthorityWait>> {
        let g = self.lock()?;
        g.runtime_db.run_authority_wait(thread_id)
    }

    pub fn move_run_authority_wait(
        &self,
        thread_id: &str,
        successor_thread_id: &str,
    ) -> Result<()> {
        let _permit = self.acquire_write_permit()?;
        let g = self.lock()?;
        g.runtime_db
            .move_run_authority_wait(thread_id, successor_thread_id)
    }

    pub fn run_authority_waits(&self) -> Result<Vec<runtime_db::RunAuthorityWait>> {
        let g = self.lock()?;
        g.runtime_db.run_authority_waits()
    }

    pub fn clear_run_authority_wait(&self, thread_id: &str) -> Result<bool> {
        let _permit = self.acquire_write_permit()?;
        let g = self.lock()?;
        g.runtime_db.clear_run_authority_wait(thread_id)
    }
}
