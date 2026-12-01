//! Site settings that the management API edits.
//!
//! A published revision is what the proxy runs. An edit becomes a draft first;
//! publishing validates it, applies it to the running proxy and records it as
//! the next revision, so any earlier revision can be restored.

use serde::{Deserialize, Serialize};

use crate::config::Site;

mod diff;
mod manager;
pub mod pages;
mod store;

pub use diff::{Change, changes};
pub use manager::{Applier, ApplyReport, Failure, Manager};
pub use store::Store;

/// A complete set of sites as it was published.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    pub revision: u64,
    pub updated_at: u64,
    #[serde(default)]
    pub note: String,
    pub sites: Vec<Site>,
    /// The page files that were live with these sites; absent when pages were
    /// not managed, in which case restoring leaves the live pages alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages: Option<pages::Tree>,
}

/// Edits that are saved but not live.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    /// The published revision this draft was started from.
    pub base_revision: u64,
    pub updated_at: u64,
    pub sites: Vec<Site>,
    /// A complete page set once any page was edited; absent means unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pages: Option<pages::Tree>,
}

pub(crate) fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

#[cfg(test)]
mod tests;
