use std::{sync::Arc, time::Duration};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

pub(crate) const UNIT_BYTES: usize = 1024;
const DEFAULT_MULTIPLIER: usize = 8;
const MAX_RETRY_DELAY: Duration = Duration::from_millis(50);
/// Largest fraction of the budget that `reserve_until` leaves to new requests.
const HEADROOM_DIVISOR: usize = 8;

#[derive(Clone)]
pub(crate) struct InspectionMemory {
    permits: Arc<Semaphore>,
    capacity: usize,
}

impl InspectionMemory {
    pub fn new(max_bytes: usize) -> Self {
        let capacity = max_bytes / UNIT_BYTES;
        Self {
            permits: Arc::new(Semaphore::new(capacity)),
            capacity,
        }
    }

    pub fn reserve(&self, bytes: usize) -> Result<OwnedSemaphorePermit, ()> {
        self.reserve_with_multiplier(bytes, DEFAULT_MULTIPLIER)
    }

    /// Like `reserve`, but keeps retrying until `deadline` for capacity to be
    /// released, and only succeeds while headroom remains for new requests.
    /// Headroom never exceeds the reservation itself, so small responses still
    /// fit after large ones have taken their share.
    /// It polls instead of queueing on the semaphore: a queued waiter would
    /// claim every released permit and make unrelated `reserve` calls fail.
    pub async fn reserve_until(
        &self,
        bytes: usize,
        deadline: Instant,
    ) -> Result<OwnedSemaphorePermit, ()> {
        let needed = units(bytes, DEFAULT_MULTIPLIER);
        // A reservation too large to leave full headroom may still use the budget.
        let probe = needed
            .saturating_add(needed.min(self.capacity / HEADROOM_DIVISOR))
            .min(self.capacity.max(needed));
        let probe = u32::try_from(probe).map_err(|_| ())?;
        let mut delay = Duration::from_millis(1);
        loop {
            if let Ok(mut permit) = self.permits.clone().try_acquire_many_owned(probe) {
                // Taken together so the check is atomic; the headroom goes straight back.
                Self::shrink(&mut permit, bytes);
                return Ok(permit);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(());
            }
            tokio::time::sleep(delay.min(deadline - now)).await;
            delay = (delay * 2).min(MAX_RETRY_DELAY);
        }
    }

    /// Returns the part of a `reserve` permit that `bytes` no longer needs.
    pub fn shrink(permit: &mut OwnedSemaphorePermit, bytes: usize) {
        let keep = units(bytes, DEFAULT_MULTIPLIER);
        if let Some(excess) = permit.num_permits().checked_sub(keep) {
            drop(permit.split(excess));
        }
    }

    pub fn reserve_buffer(&self, bytes: usize) -> Result<OwnedSemaphorePermit, ()> {
        self.reserve_with_multiplier(bytes, 1)
    }

    pub fn reserve_message_with_tunnel_buffer(
        &self,
        bytes: usize,
    ) -> Result<OwnedSemaphorePermit, ()> {
        self.reserve_with_multiplier(bytes, DEFAULT_MULTIPLIER - 1)
    }

    fn reserve_with_multiplier(
        &self,
        bytes: usize,
        multiplier: usize,
    ) -> Result<OwnedSemaphorePermit, ()> {
        let permits = u32::try_from(units(bytes, multiplier)).map_err(|_| ())?;
        self.permits
            .clone()
            .try_acquire_many_owned(permits)
            .map_err(|_| ())
    }
}

fn units(bytes: usize, multiplier: usize) -> usize {
    bytes.saturating_mul(multiplier).div_ceil(UNIT_BYTES).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn soon(millis: u64) -> Instant {
        Instant::now() + Duration::from_millis(millis)
    }

    #[tokio::test]
    async fn a_waiting_reservation_does_not_starve_smaller_ones_and_gets_released_capacity() {
        let memory = InspectionMemory::new(64 * UNIT_BYTES);
        let held = memory.reserve(6 * UNIT_BYTES).unwrap(); // 48 of 64 units
        let waiting = {
            let memory = memory.clone();
            tokio::spawn(async move { memory.reserve_until(4 * UNIT_BYTES, soon(5_000)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!waiting.is_finished());
        drop(
            memory
                .reserve(UNIT_BYTES)
                .expect("free capacity stays usable"),
        );
        drop(held);
        assert_eq!(waiting.await.unwrap().unwrap().num_permits(), 32);
    }

    #[tokio::test]
    async fn waiting_reservations_leave_headroom_but_a_lone_large_one_still_fits() {
        let memory = InspectionMemory::new(64 * UNIT_BYTES);
        let mut held = Vec::new();
        while let Ok(permit) = memory.reserve_until(UNIT_BYTES, soon(10)).await {
            held.push(permit);
        }
        assert_eq!(held.len(), 7); // 56 of 64 units
        assert!(memory.reserve(UNIT_BYTES).is_ok());
        let small = memory.reserve_until(128, soon(10)).await;
        assert_eq!(small.unwrap().num_permits(), 1);
        drop(held);
        let whole = memory.reserve_until(8 * UNIT_BYTES, soon(10)).await;
        assert_eq!(whole.unwrap().num_permits(), 64);
    }

    #[tokio::test]
    async fn waiting_gives_up_at_the_deadline() {
        let memory = InspectionMemory::new(8 * UNIT_BYTES);
        let _held = memory.reserve(UNIT_BYTES).unwrap();
        assert!(memory.reserve_until(UNIT_BYTES, soon(30)).await.is_err());
    }

    #[test]
    fn shrinking_returns_only_the_unused_capacity() {
        let memory = InspectionMemory::new(64 * UNIT_BYTES);
        let mut permit = memory.reserve(8 * UNIT_BYTES).unwrap();
        InspectionMemory::shrink(&mut permit, 2 * UNIT_BYTES);
        assert_eq!(permit.num_permits(), 16);
        assert!(memory.reserve(6 * UNIT_BYTES).is_ok());
        InspectionMemory::shrink(&mut permit, 32 * UNIT_BYTES); // never grows
        assert_eq!(permit.num_permits(), 16);
    }
}
