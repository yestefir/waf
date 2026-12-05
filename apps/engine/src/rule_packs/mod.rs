use std::{sync::OnceLock, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::{sync::Mutex, time::Instant};

pub mod nextjs;

#[derive(Clone, Copy, Debug, Deserialize, Hash, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Pack {
    Nextjs,
}

#[derive(Debug)]
pub struct ProbeUnavailable;

/// Keeps the selected packs for the lifetime of this site's runtime.
#[derive(Default)]
pub struct Detection {
    selected: OnceLock<Vec<Pack>>,
    retry_after: Mutex<Option<Instant>>,
}

impl Detection {
    pub async fn select<'a>(
        &'a self,
        configured: Option<&'a [Pack]>,
        client: &reqwest::Client,
        upstream: &str,
        host: Option<&str>,
    ) -> Result<&'a [Pack], ProbeUnavailable> {
        if let Some(configured) = configured {
            return Ok(configured);
        }
        if let Some(selected) = self.selected.get() {
            return Ok(selected);
        }
        let mut retry_after = self.retry_after.lock().await;
        if let Some(selected) = self.selected.get() {
            return Ok(selected);
        }
        if retry_after.is_some_and(|deadline| Instant::now() < deadline) {
            return Err(ProbeUnavailable);
        }
        let Some(detected) = nextjs::detect(client, upstream, host).await else {
            *retry_after = Some(Instant::now() + Duration::from_secs(5));
            return Err(ProbeUnavailable);
        };
        Ok(self.selected.get_or_init(|| {
            if detected {
                vec![Pack::Nextjs]
            } else {
                Vec::new()
            }
        }))
    }
}

#[cfg(test)]
mod tests;
