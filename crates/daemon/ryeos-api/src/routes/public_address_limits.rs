//! A token bucket per source address for the node's keyless routes.
//!
//! Each remembered address holds a bucket of up to `per_address_capacity`
//! requests; every request takes one, and one is added back each
//! `per_address_refill_millis`. The table never holds more than
//! `per_address_tracked_max` addresses. At that size only buckets that have
//! refilled to capacity are dropped, since a full bucket is the same as an
//! address never seen; a drained bucket is never dropped, so an address that
//! is limited stays limited however many other addresses arrive. When no
//! bucket is full, a new address is refused rather than remembered.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Why an address was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressRefusal {
    /// The address has spent its burst; it may try again after the wait.
    Drained { retry_after: Duration },
    /// The table is at `per_address_tracked_max` with no full bucket to drop.
    TableFull,
}

struct Bucket {
    /// Credit in milliseconds: one request costs one refill period.
    credit_millis: u64,
    at: Instant,
}

pub struct AddressLimiter {
    capacity_millis: u64,
    refill_millis: u64,
    tracked_max: usize,
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
}

impl AddressLimiter {
    pub fn new(capacity: u32, refill_millis: u64, tracked_max: u32) -> Self {
        Self {
            capacity_millis: u64::from(capacity).saturating_mul(refill_millis),
            refill_millis,
            tracked_max: tracked_max as usize,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Take one request from `address`'s bucket at `now`.
    pub fn take(&self, address: IpAddr, now: Instant) -> Result<(), AddressRefusal> {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !buckets.contains_key(&address) && buckets.len() >= self.tracked_max {
            let capacity = self.capacity_millis;
            buckets.retain(|_, bucket| refilled(bucket, now, capacity) < capacity);
            if buckets.len() >= self.tracked_max {
                return Err(AddressRefusal::TableFull);
            }
        }
        let capacity = self.capacity_millis;
        let bucket = buckets.entry(address).or_insert(Bucket {
            credit_millis: capacity,
            at: now,
        });
        bucket.credit_millis = refilled(bucket, now, capacity);
        bucket.at = now;
        match bucket.credit_millis.checked_sub(self.refill_millis) {
            Some(left) => {
                bucket.credit_millis = left;
                Ok(())
            }
            None => Err(AddressRefusal::Drained {
                retry_after: Duration::from_millis(self.refill_millis - bucket.credit_millis),
            }),
        }
    }

    /// How many addresses are remembered.
    pub fn tracked(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

fn refilled(bucket: &Bucket, now: Instant, capacity_millis: u64) -> u64 {
    let elapsed = now.saturating_duration_since(bucket.at).as_millis();
    let elapsed = u64::try_from(elapsed).unwrap_or(u64::MAX);
    bucket
        .credit_millis
        .saturating_add(elapsed)
        .min(capacity_millis)
}

#[cfg(test)]
#[path = "public_address_limits_tests.rs"]
mod tests;
