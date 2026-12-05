use serde::{Deserialize, Serialize};

/// Settings for the Next.js rule pack.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub image_hosts: Option<Vec<String>>,
    pub max_action_bytes: Option<u64>,
}
