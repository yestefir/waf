use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap, HashMap, VecDeque},
    fmt::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::alphabet::Alphabet;
use base64::{
    Engine,
    engine::{
        DecodePaddingMode,
        general_purpose::{GeneralPurpose, GeneralPurposeConfig},
    },
};
use ring::{
    digest::{Context, SHA256, digest},
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::{
    Deserialize, Serialize,
    de::{Deserializer, Error as DeError, MapAccess, Visitor},
};
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use waf::{module::CallContext, redis_state};

use crate::{page_assets, path_policy::AllowedPaths, postgres::Database};

pub(crate) mod adaptive;
mod grants;
mod risk;
pub mod rpc;
mod sites;
mod storage;
use adaptive::Decision;
pub(crate) use adaptive::Observation;
pub(crate) use sites::valid_site_id;
use sites::{SiteOverrides, SitePolicy, SiteState};
use storage::Storage;

mod scope;
use scope::*;
mod setup;
mod submission;
#[cfg(test)]
use setup::load_template;
mod issue;
mod policy;
mod verify;
pub use verify::automated_client;
mod assessment;
mod support;
use support::*;

pub const VERIFY_PATH: &str = "/__waf/challenge";
const COOKIE: &str = "__waf_clearance";
const FRESH_MS: i64 = 300_000;
const SKEW_MS: i64 = 60_000;
const REPLAY_TTL: Duration = Duration::from_secs(360);
const MAX_LOCAL_RISK: usize = 10_000;
const MAX_PAGE_BYTES: usize = 256 * 1024;
const PAGE_SCRIPTS: [&str; 3] = ["src/runtime.js", "src/pow.js", "src/app.js"];
const BUILTIN_PAGE: page_assets::Builtin = &[
    ("index.html", include_str!("../pages/challenge/index.html")),
    (
        "src/styles.css",
        include_str!("../pages/challenge/src/styles.css"),
    ),
    (
        "src/runtime.js",
        include_str!("../pages/challenge/src/runtime.js"),
    ),
    ("src/pow.js", include_str!("../pages/challenge/src/pow.js")),
    ("src/app.js", include_str!("../pages/challenge/src/app.js")),
];
/// A file of the built-in challenge page, as an editor's starting point.
pub fn builtin_file(name: &str) -> Option<&'static str> {
    page_assets::builtin_text(BUILTIN_PAGE, name)
}

const URL_SAFE_ALPHABET: Alphabet =
    match Alphabet::new("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") {
        Ok(alphabet) => alphabet,
        Err(_) => panic!("invalid base64 alphabet"),
    };
const BUCKETS: [u64; 9] = [100, 500, 1000, 2000, 5000, 10_000, 30_000, 60_000, 300_000];
const GO_RAW_URL: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE_ALPHABET,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

fn default_on_null<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum ProofMode {
    #[default]
    Pow,
    Interactive,
}

impl ProofMode {
    fn label(self) -> &'static str {
        match self {
            Self::Pow => "pow",
            Self::Interactive => "interactive",
        }
    }
    fn parse(value: &str) -> Option<Self> {
        match value {
            "pow" => Some(Self::Pow),
            "interactive" => Some(Self::Interactive),
            _ => None,
        }
    }
    fn satisfies(self, required: Self) -> bool {
        self == required || self == Self::Interactive
    }
}

#[derive(Deserialize)]
#[serde(default)]
pub struct Config {
    enabled: bool,
    always_challenge: bool,
    pages_dir: Option<PathBuf>,
    /// Per-host page directories found below the top-level `pages_dir`.
    #[serde(skip)]
    host_pages: BTreeMap<String, PathBuf>,
    difficulty: u32,
    mode: ProofMode,
    ttl_seconds: i64,
    trust_seconds: i64,
    #[serde(deserialize_with = "default_on_null")]
    max_replay_entries: usize,
    allow_local_replay_storage: bool,
    exempt_paths: Option<AllowedPaths>,
    sites: BTreeMap<String, SitePolicy>,
    site_overrides_file: PathBuf,
    adaptive: adaptive::Config,
    risk: risk::Config,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            always_challenge: true,
            pages_dir: None,
            host_pages: BTreeMap::new(),
            difficulty: 15,
            mode: ProofMode::Pow,
            ttl_seconds: 86_400,
            trust_seconds: 1_800,
            max_replay_entries: 100_000,
            allow_local_replay_storage: false,
            exempt_paths: None,
            sites: BTreeMap::new(),
            site_overrides_file: "site-overrides.json".into(),
            adaptive: adaptive::Config::default(),
            risk: risk::Config::default(),
        }
    }
}

impl Challenge {
    /// Takes over what the previous generation remembers locally, so that tokens
    /// it accepted cannot be replayed after new settings were applied.
    pub fn adopt(&self, previous: &Challenge) {
        let mut mine = self.local.lock().expect("challenge state");
        let mut theirs = previous.local.lock().expect("challenge state");
        std::mem::swap(&mut *mine, &mut *theirs);
    }
}

impl Config {
    pub fn set_host_pages(&mut self, dirs: BTreeMap<String, PathBuf>) {
        self.host_pages = dirs;
    }

    pub fn resolve(&mut self, base: &Path) {
        self.pages_dir = page_assets::resolve_dir(self.pages_dir.take(), base, "pages/challenge");
        for site in self.sites.values_mut() {
            if let Some(dir) = &mut site.pages_dir {
                *dir = base.join(&*dir);
            }
        }
        if self.site_overrides_file.is_relative() {
            self.site_overrides_file = base.join(&self.site_overrides_file);
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Drops the settings of sites that no longer exist.
    pub fn retain_sites(&mut self, names: &std::collections::HashSet<&str>) {
        self.sites.retain(|name, _| names.contains(name.as_str()));
    }
}

pub struct Challenge {
    key: hmac::Key,
    prefix: String,
    template: setup::Page,
    site_templates: BTreeMap<String, setup::Page>,
    /// Pages of one host name, or of a site without hosts (`@<site>`).
    host_templates: BTreeMap<String, setup::Page>,
    /// Host names of each site, shown to the page as `site.hosts`.
    site_hosts: BTreeMap<String, Vec<String>>,
    difficulty: u32,
    mode: ProofMode,
    ttl: i64,
    trust_ttl: i64,
    always: bool,
    exempt_paths: AllowedPaths,
    use_static_paths: bool,
    sites: BTreeMap<String, SitePolicy>,
    overrides: SiteOverrides,
    adaptive: Option<adaptive::Controller>,
    risk_based: bool,
    risky_ttl: i64,
    clean_difficulty_cap: Option<u32>,
    reputation: Option<risk::Provider>,
    max_entries: usize,
    redis: Option<Storage>,
    pending_risk: Arc<Semaphore>,
    local: Mutex<Local>,
    pages: AtomicU64,
    attempts: AtomicU64,
    verified: AtomicU64,
    storage_errors: AtomicU64,
    nonce_retry_at: AtomicU64,
    rejected: Mutex<BTreeMap<String, u64>>,
    solve_sum_ns: AtomicU64,
    solve_buckets: [AtomicU64; 9],
}

#[derive(Default)]
struct Local {
    used: HashMap<[u8; 32], Instant>,
    expiry: BinaryHeap<Reverse<(Instant, [u8; 32])>>,
    risk: HashMap<String, i64>,
    risk_order: VecDeque<String>,
    revoked_before: i64,
}

impl Local {
    fn record_risk(&mut self, ip: &str, now: i64) {
        if let Some(previous) = self.risk.get_mut(ip) {
            *previous = (*previous).max(now);
            return;
        }
        if self.risk.len() >= MAX_LOCAL_RISK
            && let Some(evicted) = self.risk_order.pop_front()
            && let Some(risk) = self.risk.remove(&evicted)
        {
            self.revoked_before = self.revoked_before.max(risk);
        }
        self.risk_order.push_back(ip.to_owned());
        self.risk.insert(ip.to_owned(), now);
    }
}

pub struct Scope {
    site: String,
    fingerprint: String,
    origin: Option<(String, String)>,
    secure: bool,
    ip: IpAddr,
    raw_ip: String,
}

pub(crate) struct Assessment {
    signal: RiskSignal,
    level: risk::Level,
    difficulty: u32,
    mode: ProofMode,
}

struct RiskSignal {
    observed_at: i64,
    risk_at: i64,
    revoked_before: i64,
    vouched_at: i64,
    banned: bool,
}

impl RiskSignal {
    fn cutoff(&self) -> i64 {
        self.observed_at.max(self.revoked_before)
    }
}

#[derive(Default)]
struct Behavior {
    elapsed_ms: i64,
    visible_ms: i64,
    pointer_events: i64,
    pointer_travel: i64,
    touch_events: i64,
    target_hits: i64,
    focus_changes: i64,
    viewport: String,
    interaction_mode: String,
    webdriver: bool,
    screen_w: i64,
    screen_h: i64,
    _plugins: i64,
    _languages: i64,
    _concurrency: i64,
}

#[derive(Default)]
struct BehaviorPatch {
    elapsed_ms: Option<i64>,
    visible_ms: Option<i64>,
    pointer_events: Option<i64>,
    pointer_travel: Option<i64>,
    touch_events: Option<i64>,
    target_hits: Option<i64>,
    focus_changes: Option<i64>,
    viewport: Option<String>,
    interaction_mode: Option<String>,
    webdriver: Option<bool>,
    screen_w: Option<i64>,
    screen_h: Option<i64>,
    plugins: Option<i64>,
    languages: Option<i64>,
    concurrency: Option<i64>,
}

#[derive(Default)]
struct Submission {
    token: String,
    nonce: String,
    target_id: String,
    behavior: Behavior,
}

impl Challenge {}

struct Rejection(StatusCode, &'static str, &'static str);

#[cfg(test)]
mod tests;
