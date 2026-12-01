use std::sync::Arc;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) const UNIT_BYTES: usize = 1024;
const DEFAULT_MULTIPLIER: usize = 8;

#[derive(Clone)]
pub(crate) struct InspectionMemory {
    permits: Arc<Semaphore>,
}

impl InspectionMemory {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(max_bytes / UNIT_BYTES)),
        }
    }

    pub fn reserve(&self, bytes: usize) -> Result<OwnedSemaphorePermit, ()> {
        self.reserve_with_multiplier(bytes, DEFAULT_MULTIPLIER)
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
        let permits = bytes.saturating_mul(multiplier).div_ceil(UNIT_BYTES).max(1);
        let permits = u32::try_from(permits).map_err(|_| ())?;
        self.permits
            .clone()
            .try_acquire_many_owned(permits)
            .map_err(|_| ())
    }
}
