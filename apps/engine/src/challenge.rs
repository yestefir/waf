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

impl Config {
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
}

pub struct Challenge {
    key: hmac::Key,
    prefix: String,
    template: String,
    site_templates: BTreeMap<String, String>,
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

impl Scope {
    pub fn new(
        site: &str,
        scheme: &str,
        authority: &str,
        headers: &HeaderMap,
        ip: IpAddr,
        raw_ip: &str,
    ) -> Self {
        let origin = Some((scheme.to_owned(), canonical_authority(authority, scheme)));
        let host = origin
            .as_ref()
            .map_or_else(String::new, |(_, host)| host.clone());
        let ua = headers
            .get(header::USER_AGENT)
            .map_or(&[][..], HeaderValue::as_bytes);
        let mut hash = Context::new(&SHA256);
        for value in [site, scheme, &host] {
            hash.update(value.as_bytes());
            hash.update(b"\0");
        }
        hash.update(ua);
        Self {
            site: site.to_owned(),
            fingerprint: hex(hash.finish().as_ref()),
            origin,
            secure: scheme.eq_ignore_ascii_case("https"),
            ip,
            raw_ip: raw_ip.to_owned(),
        }
    }

    fn allows_origin(&self, headers: &HeaderMap) -> bool {
        let mut fetch_sites = headers.get_all("sec-fetch-site").iter();
        if let Some(fetch_site) = fetch_sites.next()
            && (fetch_sites.next().is_some() || fetch_site.as_bytes() == b"cross-site")
        {
            return false;
        }
        let mut origins = headers.get_all(header::ORIGIN).iter();
        let Some(origin) = origins.next() else {
            return true;
        };
        if origins.next().is_some() {
            return false;
        }
        let Some(origin) = origin.to_str().ok() else {
            return false;
        };
        let Some((scheme, authority)) = origin.split_once("://") else {
            return false;
        };
        let Some((expected_scheme, expected_authority)) = self.origin.as_ref() else {
            return false;
        };
        if scheme != expected_scheme
            || authority.is_empty()
            || authority.contains(['/', '?', '#', '@'])
        {
            return false;
        }
        canonical_authority(authority, scheme) == *expected_authority
    }
}

fn canonical_authority(authority: &str, scheme: &str) -> String {
    let normalized = authority.trim().to_ascii_lowercase();
    let Ok(authority) = normalized.parse::<http::uri::Authority>() else {
        return normalized.trim_end_matches('.').to_owned();
    };
    let host = authority.host().trim_end_matches('.');
    let port = authority.port().map(|port| port.as_str().to_owned());
    match port.as_deref() {
        Some("80") if scheme == "http" => host.to_owned(),
        Some("443") if scheme == "https" => host.to_owned(),
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

fn max_cookie_count() -> Option<usize> {
    static LIMIT: OnceLock<Option<usize>> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        let mut limit = Some(3_000);
        for setting in std::env::var("GODEBUG").unwrap_or_default().split(',') {
            if let Some(("httpcookiemaxnum", value)) = setting.split_once('=') {
                limit = match value.parse::<usize>() {
                    Ok(0) => None,
                    Ok(value) => Some(value),
                    Err(_) => Some(3_000),
                };
            }
        }
        limit
    })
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

impl BehaviorPatch {
    fn apply(self, behavior: &mut Behavior) {
        macro_rules! update {
            ($($field:ident),+ $(,)?) => { $(
                if let Some(value) = self.$field {
                    behavior.$field = value;
                }
            )+ };
        }
        update!(
            elapsed_ms,
            visible_ms,
            pointer_events,
            pointer_travel,
            touch_events,
            target_hits,
            focus_changes,
            viewport,
            interaction_mode,
            webdriver,
            screen_w,
            screen_h,
        );
        if let Some(value) = self.plugins {
            behavior._plugins = value;
        }
        if let Some(value) = self.languages {
            behavior._languages = value;
        }
        if let Some(value) = self.concurrency {
            behavior._concurrency = value;
        }
    }
}

impl<'de> Deserialize<'de> for BehaviorPatch {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BehaviorVisitor;

        impl<'de> Visitor<'de> for BehaviorVisitor {
            type Value = BehaviorPatch;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a challenge behavior object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<BehaviorPatch, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut patch = BehaviorPatch::default();
                while let Some(key) = map.next_key::<String>()? {
                    let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                    if raw.get().trim() == "null" {
                        continue;
                    }
                    macro_rules! decode {
                        ($field:ident, $type:ty) => {
                            patch.$field = Some(
                                serde_json::from_str::<$type>(raw.get())
                                    .map_err(A::Error::custom)?,
                            )
                        };
                    }
                    let field = BEHAVIOR_FIELDS
                        .iter()
                        .find(|field| waf::module::go_json_field_eq(&key, field));
                    match field.copied() {
                        Some("elapsed_ms") => decode!(elapsed_ms, i64),
                        Some("visible_ms") => decode!(visible_ms, i64),
                        Some("pointer_events") => decode!(pointer_events, i64),
                        Some("pointer_travel") => decode!(pointer_travel, i64),
                        Some("touch_events") => decode!(touch_events, i64),
                        Some("target_hits") => decode!(target_hits, i64),
                        Some("focus_changes") => decode!(focus_changes, i64),
                        Some("viewport") => decode!(viewport, String),
                        Some("interaction_mode") => decode!(interaction_mode, String),
                        Some("webdriver") => decode!(webdriver, bool),
                        Some("screen_w") => decode!(screen_w, i64),
                        Some("screen_h") => decode!(screen_h, i64),
                        Some("plugins_len") => decode!(plugins, i64),
                        Some("languages") => decode!(languages, i64),
                        Some("hardware_concurrency") => decode!(concurrency, i64),
                        _ => return Err(A::Error::unknown_field(&key, BEHAVIOR_FIELDS)),
                    }
                }
                Ok(patch)
            }
        }

        deserializer.deserialize_map(BehaviorVisitor)
    }
}

const BEHAVIOR_FIELDS: &[&str] = &[
    "elapsed_ms",
    "visible_ms",
    "pointer_events",
    "pointer_travel",
    "touch_events",
    "target_hits",
    "focus_changes",
    "viewport",
    "interaction_mode",
    "webdriver",
    "screen_w",
    "screen_h",
    "plugins_len",
    "languages",
    "hardware_concurrency",
];

impl Behavior {
    fn valid(&self) -> bool {
        [self.screen_w, self.screen_h]
            .iter()
            .all(|value| *value == 0 || *value >= 200)
            && (500..=FRESH_MS).contains(&self.elapsed_ms)
            && (250..=FRESH_MS).contains(&self.visible_ms)
            && self.visible_ms <= self.elapsed_ms + 100
            && self.visible_ms * 3 >= self.elapsed_ms
            && (1..=2).contains(&self.target_hits)
            && (0..=5).contains(&self.pointer_travel)
            && (0..=10000).contains(&self.pointer_events)
            && (0..=100).contains(&self.touch_events)
            && (0..=100).contains(&self.focus_changes)
            && matches!(self.viewport.as_str(), "small" | "large")
            && match self.interaction_mode.as_str() {
                "pointer" => self.pointer_events > 0,
                "touch" => self.touch_events > 0 || self.pointer_events > 0,
                "keyboard" => true,
                _ => false,
            }
    }
}

#[derive(Default)]
struct Submission {
    token: String,
    nonce: String,
    target_id: String,
    behavior: Behavior,
}

impl<'de> Deserialize<'de> for Submission {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SubmissionVisitor;

        impl<'de> Visitor<'de> for SubmissionVisitor {
            type Value = Submission;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a challenge proof object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Submission, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut submission = Submission::default();
                while let Some(key) = map.next_key::<String>()? {
                    let field = ["token", "nonce", "target_id", "behavior"]
                        .into_iter()
                        .find(|field| waf::module::go_json_field_eq(&key, field));
                    match field {
                        Some("token" | "nonce" | "target_id") => {
                            let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                            if raw.get().trim() == "null" {
                                continue;
                            }
                            let value = serde_json::from_str::<String>(raw.get())
                                .map_err(A::Error::custom)?;
                            match field {
                                Some("token") => submission.token = value,
                                Some("nonce") => submission.nonce = value,
                                _ => submission.target_id = value,
                            }
                        }
                        Some("behavior") => {
                            let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                            if raw.get().trim() != "null" {
                                serde_json::from_str::<BehaviorPatch>(raw.get())
                                    .map_err(A::Error::custom)?
                                    .apply(&mut submission.behavior);
                            }
                        }
                        _ => return Err(A::Error::unknown_field(&key, SUBMISSION_FIELDS)),
                    }
                }
                Ok(submission)
            }
        }

        deserializer.deserialize_map(SubmissionVisitor)
    }
}

const SUBMISSION_FIELDS: &[&str] = &["token", "nonce", "target_id", "behavior"];

impl Challenge {
    pub fn open(
        cfg: &crate::config::Config,
        redis: Option<redis_state::Store>,
    ) -> Result<Option<Arc<Self>>, Box<dyn std::error::Error>> {
        let config = &cfg.challenge;
        if !config.enabled {
            return Ok(None);
        }
        let secret = std::env::var("WAF_CHALLENGE_SECRET")
            .ok()
            .filter(|key| !key.is_empty())
            .or_else(|| std::env::var("WAF_JS_CHALLENGE_SECRET").ok())
            .unwrap_or_default();
        if secret.len() < 32 {
            return Err("challenge requires WAF_CHALLENGE_SECRET of at least 32 bytes".into());
        }
        Self::build(config, &cfg.sites, &secret, redis.map(Storage::Direct)).map(Some)
    }

    fn build(
        config: &Config,
        ingress_sites: &[crate::config::Site],
        secret: &str,
        redis: Option<Storage>,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error>> {
        if !(1..=20).contains(&config.difficulty)
            || !(1..=2_591_940).contains(&config.ttl_seconds)
            || !(1..=2_591_940).contains(&config.trust_seconds)
            || config.max_replay_entries > 1_000_000
        {
            return Err("invalid challenge difficulty, TTL or replay limit".into());
        }
        if redis.is_none() && !config.allow_local_replay_storage {
            return Err("challenge requires shared Redis replay storage; set allow_local_replay_storage: true only for a single process".into());
        }
        if redis.is_none() {
            tracing::warn!(
                "challenge replay protection is process-local; tokens may be reused across replicas"
            );
        }
        let mut adaptive_config = config.adaptive.clone();
        adaptive_config.normalize();
        adaptive_config.validate()?;
        let reputation = risk::Provider::open(&config.risk)?;
        let mut sites = config.sites.clone();
        if let Some(site) = sites.keys().find(|site| !valid_site_id(site)) {
            return Err(format!("invalid challenge site id: {site}").into());
        }
        for site in ingress_sites {
            if site.challenge {
                sites
                    .entry(site.name.clone())
                    .or_default()
                    .always_challenge
                    .get_or_insert(true);
            }
        }
        // The module does not know the proxy's sites and passes none.
        if let Some((site, _)) = sites.iter().find(|(name, policy)| {
            policy.pages_dir.is_some()
                && !ingress_sites.is_empty()
                && !ingress_sites.iter().any(|site| &site.name == *name)
        }) {
            return Err(format!("challenge.sites: unknown site {site:?}").into());
        }
        let overrides = SiteOverrides::open(redis.clone(), config.site_overrides_file.clone())
            .map_err(|error| format!("challenge site overrides: {error}"))?;
        let mut assets = page_assets::Assets::new(BUILTIN_PAGE);
        if let Some(dir) = &config.pages_dir {
            assets = assets
                .overlay(dir, &[])
                .map_err(|error| format!("challenge.pages_dir: {error}"))?;
        }
        let template =
            load_template(&assets).map_err(|error| format!("challenge page: {error}"))?;
        let mut site_templates = BTreeMap::new();
        for (site, policy) in &sites {
            let Some(dir) = &policy.pages_dir else {
                continue;
            };
            let template = assets
                .clone()
                .overlay(dir, &[])
                .map_err(Into::into)
                .and_then(|assets| load_template(&assets))
                .map_err(|error| format!("challenge page of site {site}: {error}"))?;
            site_templates.insert(site.clone(), template);
        }
        Ok(Arc::new(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
            prefix: format!(
                "challenge:v1:{}",
                hex(digest(&SHA256, secret.as_bytes()).as_ref())
            ),
            template,
            site_templates,
            difficulty: config.difficulty,
            mode: config.mode,
            ttl: config.ttl_seconds,
            trust_ttl: config.trust_seconds,
            always: config.always_challenge,
            exempt_paths: config.exempt_paths.clone().unwrap_or_else(|| AllowedPaths::patterns([
                r"^/_next/static/",
                r"\.(?:js|mjs|css|woff2?|ttf|otf|eot|png|jpe?g|gif|svg|webp|avif|ico|bmp|webmanifest)$",
                r"^/robots\.txt$", r"^/sitemap", r"^/\.well-known/", r"^/health$",
                r"^/(?:api/)?(?:auth/|search)",
            ])),
            use_static_paths: config.exempt_paths.is_none(),
            sites,
            overrides,
            adaptive: adaptive_config.enabled.then(|| adaptive::Controller::new(
                adaptive_config,
            )),
            risk_based: config.risk.enabled,
            risky_ttl: config.risk.risky_ttl_seconds,
            clean_difficulty_cap: config.risk.clean_difficulty_cap,
            reputation,
            max_entries: if config.max_replay_entries == 0 {
                Config::default().max_replay_entries
            } else {
                config.max_replay_entries
            },
            redis,
            pending_risk: Arc::new(Semaphore::new(64)),
            local: Mutex::default(),
            pages: AtomicU64::new(0),
            attempts: AtomicU64::new(0),
            verified: AtomicU64::new(0),
            storage_errors: AtomicU64::new(0),
            nonce_retry_at: AtomicU64::new(0),
            rejected: Mutex::default(),
            solve_sum_ns: AtomicU64::new(0),
            solve_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }))
    }

    pub async fn enabled_for(&self, site: &str) -> bool {
        self.enabled_for_with_context(site, None).await
    }

    pub async fn ready(&self, context: Option<&CallContext>) -> bool {
        match &self.redis {
            Some(redis) => redis.ready(context).await,
            None => true,
        }
    }

    pub async fn enabled_for_with_context(
        &self,
        site: &str,
        context: Option<&CallContext>,
    ) -> bool {
        self.overrides
            .snapshot(context)
            .await
            .ok()
            .and_then(|values| values.get(site).copied())
            .unwrap_or_else(|| self.configured_enabled(site).unwrap_or(true))
    }

    fn always_for(&self, site: &str) -> bool {
        self.sites
            .get(site)
            .and_then(|policy| policy.always_challenge)
            .unwrap_or(self.always)
    }

    pub fn decision(&self, site: &str) -> Decision {
        let always = self.always_for(site);
        match &self.adaptive {
            Some(adaptive) => adaptive.decide(site, always, self.difficulty),
            None => Decision::fixed(always, self.difficulty),
        }
    }

    pub fn observe(&self, site: &str, ip: IpAddr, kind: Observation, database: Option<&Database>) {
        let now = now_ms();
        if matches!(kind, Observation::Blocked) {
            let ip_key = ip.to_string();
            self.record_risk(&ip_key, now);
        }
        if let Some(adaptive) = &self.adaptive {
            adaptive.observe(site, ip, kind);
            if let Some(database) = database
                && !matches!(kind, Observation::Challenged)
            {
                database
                    .visitors
                    .observe(ip, now, matches!(kind, Observation::Blocked));
            }
        }
    }

    pub async fn persist_blocked_risk(&self, ip: IpAddr) {
        if self.redis.is_none() {
            return;
        }
        let Some(_permit) = self.pending_risk.clone().acquire_owned().await.ok() else {
            self.record_storage_error();
            return;
        };
        if grants::mark_shared_risk_with_context(
            self,
            &ip.to_string(),
            now_ms(),
            self.risk_retention(),
            None,
        )
        .await
        .is_err()
        {
            self.record_storage_error();
        }
    }

    pub fn adaptive_status(&self, database: Option<&Database>) -> Option<serde_json::Value> {
        self.adaptive
            .as_ref()
            .map(|adaptive| adaptive.status(database.map(|db| db.visitors.errors())))
    }

    pub async fn known(
        &self,
        ip: IpAddr,
        decision: &Decision,
        database: Option<&Database>,
        assessment: &Assessment,
    ) -> bool {
        let Some(adaptive) = self.adaptive.as_ref().filter(|_| decision.may_exempt) else {
            return false;
        };
        let now = now_ms();
        let cutoff = now - decision.strike_ttl_ms;
        if assessment.level == risk::Level::Malicious || assessment.signal.observed_at > cutoff {
            return false;
        }
        let mut known = adaptive.known(ip, decision);
        if !known && let Some(database) = database {
            known = database
                .known_visitor(ip, adaptive.known_policy(decision, now))
                .await
                .unwrap_or(false);
        }
        known
    }

    pub fn exempt(&self, site: &str, path: &str, static_path: bool) -> bool {
        if path.starts_with("/__waf/") {
            return true;
        }
        match self
            .sites
            .get(site)
            .and_then(|policy| policy.exempt_paths.as_ref())
        {
            Some(paths) => paths.matches_decoded(path),
            None => {
                self.exempt_paths.matches_decoded(path) || (self.use_static_paths && static_path)
            }
        }
    }

    fn configured_enabled(&self, site: &str) -> Option<bool> {
        self.sites.get(site).and_then(|policy| policy.enabled)
    }

    pub async fn site_states(
        &self,
        requested: &[String],
    ) -> Result<BTreeMap<String, SiteState>, tonic::Status> {
        self.site_states_with_context(requested, None).await
    }

    pub async fn site_states_with_context(
        &self,
        requested: &[String],
        context: Option<&CallContext>,
    ) -> Result<BTreeMap<String, SiteState>, tonic::Status> {
        let overrides = self
            .overrides
            .snapshot(context)
            .await
            .map_err(sites::rpc_status)?;
        Ok(self
            .sites
            .keys()
            .chain(overrides.keys())
            .chain(requested.iter().filter(|site| valid_site_id(site)))
            .map(|site| {
                (
                    site.clone(),
                    self.site_state(site, overrides.get(site).copied()),
                )
            })
            .collect())
    }

    pub async fn set_site(
        &self,
        site: &str,
        enabled: Option<bool>,
    ) -> Result<Option<SiteState>, tonic::Status> {
        self.set_site_with_context(site, enabled, None).await
    }

    pub async fn set_site_with_context(
        &self,
        site: &str,
        enabled: Option<bool>,
        context: Option<&CallContext>,
    ) -> Result<Option<SiteState>, tonic::Status> {
        if enabled == Some(true) && self.adaptive.is_none() && !self.always_for(site) {
            return Ok(None);
        }
        self.update_site_with_context(site, enabled, context)
            .await
            .map(Some)
    }

    pub async fn update_site_with_context(
        &self,
        site: &str,
        enabled: Option<bool>,
        context: Option<&CallContext>,
    ) -> Result<SiteState, tonic::Status> {
        if let Err(error) = self.overrides.set(context, site, enabled).await {
            tracing::debug!(%error, %site, "challenge site update failed");
            return Err(sites::rpc_status(error));
        }
        Ok(self.site_state(site, enabled))
    }

    fn site_state(&self, site: &str, overridden: Option<bool>) -> SiteState {
        let configured = self.configured_enabled(site);
        SiteState {
            configured,
            overridden,
            enabled: overridden.or(configured).unwrap_or(true),
        }
    }

    pub fn stats(&self) -> serde_json::Value {
        let rejected = self.rejected.lock().expect("challenge stats");
        let verified = self.verified.load(Relaxed);
        serde_json::json!({
            "enabled": true, "pages_issued_total": self.pages.load(Relaxed),
            "verification_attempts_total": self.attempts.load(Relaxed), "verified_total": verified,
            "storage_errors_total": self.storage_errors.load(Relaxed),
            "rejected_total": &*rejected, "replay_entries": self.local.lock().expect("challenge state").used.len(),
            "replay_capacity": self.max_entries, "solve_duration_count": verified,
            "solve_duration_sum_seconds": self.solve_sum_ns.load(Relaxed) as f64 / 1_000_000_000.0,
            "solve_duration_buckets": BUCKETS.iter().zip(&self.solve_buckets).map(|(upper, count)|
                serde_json::json!({"le": *upper as f64 / 1000.0, "count": count.load(Relaxed)})).collect::<Vec<_>>(),
        })
    }

    fn record_rejection(&self, reason: &str) {
        *self
            .rejected
            .lock()
            .expect("challenge stats")
            .entry(reason.into())
            .or_default() += 1;
    }

    pub fn page(&self, scope: &Scope, ray: &str, assessment: &Assessment) -> Response<Body> {
        let Ok(target) = random_hex() else {
            self.record_rejection("entropy");
            return reject(
                StatusCode::SERVICE_UNAVAILABLE,
                "entropy",
                "challenge unavailable",
            );
        };
        let mode = assessment.mode.label();
        let difficulty = assessment.difficulty;
        let level = assessment.level.label();
        let token = self.sign(&format!(
            "challenge2|{}|{}|{}|{mode}|{target}|{}",
            now_ms(),
            scope.raw_ip,
            difficulty,
            scope.fingerprint
        ));
        let mut html = self
            .site_templates
            .get(&scope.site)
            .unwrap_or(&self.template)
            .clone();
        for (marker, value) in [
            ("__WAF_TOKEN__", token.as_str()),
            ("__WAF_DIFFICULTY__", &difficulty.to_string()),
            ("__WAF_MODE__", mode),
            ("__WAF_TARGET__", &target),
            ("__WAF_RAY__", ray),
            ("__WAF_RISK__", level),
        ] {
            let Some(next) = page_assets::replace(&html, marker, value, MAX_PAGE_BYTES) else {
                self.record_rejection("page");
                return reject(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "page",
                    "challenge unavailable",
                );
            };
            html = next;
        }
        self.pages.fetch_add(1, Relaxed);
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [
                ("content-type", "text/html; charset=utf-8"),
                ("cache-control", "no-store"),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "same-origin"),
                ("x-waf-challenge", "1"),
                ("x-waf-challenge-level", level),
                ("x-waf-ray", ray),
            ],
            html,
        )
            .into_response()
    }

    pub fn can_pass(&self, scope: &Scope, headers: &HeaderMap, assessment: &Assessment) -> bool {
        if assessment.level == risk::Level::Malicious {
            return false;
        }
        let risk = assessment.signal.cutoff();
        let now = now_ms();
        if assessment.signal.vouched_at > risk
            && assessment.signal.observed_at <= now - self.risky_ttl * 1_000
        {
            return true;
        }
        let cookies = headers.get_all(header::COOKIE);
        let cookie_count = cookies
            .iter()
            .map(|value| {
                value
                    .as_bytes()
                    .iter()
                    .filter(|byte| **byte == b';')
                    .count()
                    + 1
            })
            .sum::<usize>();
        if max_cookie_count().is_some_and(|limit| cookie_count > limit) {
            return false;
        }
        cookies
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|header| header.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter_map(|(key, value)| {
                let value = value
                    .strip_prefix('"')
                    .and_then(|value| value.strip_suffix('"'))
                    .unwrap_or(value);
                (key.trim() == COOKIE && value.len() <= 2048).then_some(value)
            })
            .any(|token| {
                let Some(payload) = self.decode(token) else {
                    return false;
                };
                let fields: Vec<_> = payload.split('|').collect();
                let ["clearance2", expires, issued, ip, binding, difficulty, mode] =
                    fields.as_slice()
                else {
                    return false;
                };
                let expiry = expires.parse::<i64>().ok();
                let issued = issued.parse::<i64>().ok();
                matches_ip(ip, scope.ip)
                    && *binding == scope.fingerprint
                    && expiry.zip(issued).is_some_and(|(expiry, issued)| {
                        expiry > now / 1000
                            && expiry > issued / 1000
                            && issued > risk
                            && issued <= now + SKEW_MS
                    })
                    && difficulty
                        .parse::<u32>()
                        .is_ok_and(|diff| (assessment.difficulty..=20).contains(&diff))
                    && ProofMode::parse(mode).is_some_and(|mode| mode.satisfies(assessment.mode))
            })
    }

    pub async fn verify(
        &self,
        scope: &Scope,
        request: http::Request<Body>,
        database: Option<&Database>,
        decision: &Decision,
    ) -> Response<Body> {
        self.verify_with_context(scope, request, database, decision, None)
            .await
    }

    pub async fn verify_with_context(
        &self,
        scope: &Scope,
        request: http::Request<Body>,
        database: Option<&Database>,
        decision: &Decision,
        context: Option<&CallContext>,
    ) -> Response<Body> {
        self.attempts.fetch_add(1, Relaxed);
        let response = self
            .handle_proof(scope, request, database, decision, context)
            .await;
        if let Some(reason) = response
            .headers()
            .get("x-waf-challenge-failure")
            .and_then(|value| value.to_str().ok())
        {
            self.record_rejection(reason);
        }
        response
    }

    async fn handle_proof(
        &self,
        scope: &Scope,
        request: http::Request<Body>,
        database: Option<&Database>,
        decision: &Decision,
        context: Option<&CallContext>,
    ) -> Response<Body> {
        if request.method() != Method::POST {
            let mut response = reject(
                StatusCode::METHOD_NOT_ALLOWED,
                "method",
                "method not allowed",
            );
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("POST"));
            return response;
        }
        if !scope.allows_origin(request.headers()) {
            return reject(
                StatusCode::FORBIDDEN,
                "origin",
                "cross-origin verification forbidden",
            );
        }
        if request
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|value| {
                !value
                    .to_str()
                    .ok()
                    .and_then(|text| text.parse::<mime::Mime>().ok())
                    .is_some_and(|media| {
                        media.type_() == mime::APPLICATION && media.subtype() == mime::JSON
                    })
            })
        {
            return reject(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "content_type",
                "JSON body required",
            );
        }
        if let Some(encoding) = request.headers().get(header::CONTENT_ENCODING) {
            let encoding = encoding.to_str().unwrap_or("").trim();
            if !encoding.is_empty() && !encoding.eq_ignore_ascii_case("identity") {
                return reject(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "content_encoding",
                    "encoded request bodies are not supported",
                );
            }
        }
        let automated = automated_client(request.headers());
        let body =
            match tokio::time::timeout(Duration::from_secs(5), to_bytes(request.into_body(), 4096))
                .await
            {
                Ok(Ok(body)) => body,
                Ok(Err(error)) => {
                    let too_large = std::error::Error::source(&error)
                        .is_some_and(|source| source.is::<http_body_util::LengthLimitError>());
                    return if too_large {
                        reject(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "body_size",
                            "verification body too large",
                        )
                    } else {
                        reject(StatusCode::BAD_REQUEST, "body", "bad request")
                    };
                }
                Err(_) => {
                    return reject(
                        StatusCode::REQUEST_TIMEOUT,
                        "body",
                        "verification body timed out",
                    );
                }
            };
        let normalized = waf::module::go_json_lossy_bytes(&body);
        let Ok(mut proof) = serde_json::from_slice::<Submission>(&normalized) else {
            return reject(StatusCode::BAD_REQUEST, "body", "bad request");
        };
        proof.behavior.webdriver |= automated;
        match self
            .verify_proof(scope, proof, database, decision, context)
            .await
        {
            Ok(cookie) => {
                self.verified.fetch_add(1, Relaxed);
                let mut response = json_response(StatusCode::OK, serde_json::json!({"ok":true}));
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response.headers_mut().insert(
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                );
                response.headers_mut().insert(
                    header::SET_COOKIE,
                    HeaderValue::from_bytes(cookie.as_bytes()).expect("valid challenge cookie"),
                );
                response
            }
            Err(error) => error.into_response(),
        }
    }

    async fn verify_proof(
        &self,
        scope: &Scope,
        proof: Submission,
        database: Option<&Database>,
        decision: &Decision,
        context: Option<&CallContext>,
    ) -> Result<String, Rejection> {
        let forbidden = |reason, message| rejection(StatusCode::FORBIDDEN, reason, message);
        let payload = self
            .decode(&proof.token)
            .ok_or_else(|| forbidden("token", "invalid token"))?;
        let fields: Vec<_> = payload.split('|').collect();
        let [
            "challenge2",
            timestamp,
            ip,
            difficulty,
            mode,
            target,
            binding,
        ] = fields.as_slice()
        else {
            return Err(forbidden("token_type", "invalid token type"));
        };
        let timestamp = timestamp
            .parse::<i64>()
            .map_err(|_| forbidden("token", "invalid token"))?;
        let difficulty = difficulty
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=20).contains(n))
            .ok_or_else(|| forbidden("token", "invalid token"))?;
        let mode = ProofMode::parse(mode).ok_or_else(|| forbidden("token", "invalid token"))?;
        if !matches_ip(ip, scope.ip) {
            return Err(forbidden("ip", "ip mismatch"));
        }
        if *binding != scope.fingerprint {
            return Err(forbidden("scope", "challenge scope mismatch"));
        }
        let age = OffsetDateTime::now_utc()
            .unix_timestamp_nanos()
            .saturating_sub(i128::from(timestamp) * 1_000_000);
        if !(-i128::from(SKEW_MS) * 1_000_000..=i128::from(FRESH_MS) * 1_000_000).contains(&age) {
            return Err(forbidden("expired", "token expired"));
        }
        let assessment = self
            .assess_with_context(scope.ip, &scope.raw_ip, database, decision, context)
            .await
            .map_err(|_| storage_error())?;
        if timestamp <= assessment.signal.cutoff() {
            return Err(forbidden("risk", "risk elevated"));
        }
        if !mode.satisfies(assessment.mode) || difficulty < assessment.difficulty {
            return Err(forbidden("difficulty", "difficulty mismatch"));
        }
        if proof.target_id != *target {
            return Err(forbidden("target", "challenge target mismatch"));
        }
        if proof.behavior.webdriver {
            if self.mark_risk(&scope.raw_ip, context).await.is_err() {
                return Err(storage_error());
            }
            return Err(forbidden("automation", "automated browser detected"));
        }
        if mode == ProofMode::Interactive {
            if !proof.behavior.valid() {
                if self.mark_risk(&scope.raw_ip, context).await.is_err() {
                    return Err(storage_error());
                }
                return Err(forbidden("interaction", "interaction verification failed"));
            }
            if age < 500_000_000
                || i128::from(proof.behavior.elapsed_ms) * 1_000_000 > age + 250_000_000
            {
                return Err(forbidden("interaction_time", "interaction timing mismatch"));
            }
        }
        if !valid_pow(&proof.token, &proof.nonce, difficulty) {
            if self.mark_risk(&scope.raw_ip, context).await.is_err() {
                return Err(storage_error());
            }
            return Err(forbidden("solution", "invalid solution"));
        }
        self.consume(&proof.token, context).await?;
        let risk = self
            .risk_with_context(scope.ip, &scope.raw_ip, database, context)
            .await
            .map_err(|_| storage_error())?;
        if timestamp <= risk.cutoff() {
            return Err(forbidden("risk", "new risk detected"));
        }
        let issued = now_ms();
        let trust_ttl = if assessment.level == risk::Level::Clean {
            self.trust_ttl
        } else {
            self.trust_ttl.min(self.risky_ttl)
        };
        if !grants::grant_proof_with_context(self, &scope.raw_ip, timestamp, trust_ttl, context)
            .await
            .map_err(|_| storage_error())?
        {
            return Err(forbidden("risk", "new risk detected"));
        }
        let ttl = if assessment.level != risk::Level::Clean
            || risk.observed_at > issued - self.risky_ttl * 1000
        {
            self.ttl.min(self.risky_ttl)
        } else {
            self.ttl
        };
        let token = self.sign(&format!(
            "clearance2|{}|{issued}|{}|{}|{difficulty}|{}",
            issued / 1000 + ttl,
            scope.raw_ip,
            scope.fingerprint,
            mode.label()
        ));
        let secure = if scope.secure { "; Secure" } else { "" };
        let solve_ns = age.max(0) as u64;
        self.solve_sum_ns.fetch_add(solve_ns, Relaxed);
        for (upper, count) in BUCKETS.iter().zip(&self.solve_buckets) {
            if age <= i128::from(*upper) * 1_000_000 {
                count.fetch_add(1, Relaxed);
            }
        }
        Ok(format!(
            "{COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl}{secure}"
        ))
    }

    async fn consume(&self, token: &str, context: Option<&CallContext>) -> Result<(), Rejection> {
        let digest = digest(&SHA256, token.as_bytes());
        let mut hash = [0; 32];
        hash.copy_from_slice(digest.as_ref());
        let replay = || rejection(StatusCode::FORBIDDEN, "replay", "token replay detected");
        let now = Instant::now();
        {
            let mut local = self.local.lock().expect("challenge state");
            while local
                .expiry
                .peek()
                .is_some_and(|Reverse((expiry, _))| *expiry <= now)
            {
                if let Some(Reverse((expiry, expired_hash))) = local.expiry.pop()
                    && local.used.get(&expired_hash) == Some(&expiry)
                {
                    local.used.remove(&expired_hash);
                }
            }
            if local.used.get(&hash).is_some_and(|expiry| *expiry > now) {
                return Err(replay());
            }
            if local.used.len() >= self.max_entries {
                return Err(rejection(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "capacity",
                    "verification capacity exhausted",
                ));
            }
            let expiry = now + Duration::from_millis((FRESH_MS + SKEW_MS) as u64);
            local.used.insert(hash, expiry);
            local.expiry.push(Reverse((expiry, hash)));
        }
        if let Some(redis) = &self.redis {
            let direct = redis.is_direct();
            let now_ns = OffsetDateTime::now_utc().unix_timestamp_nanos() as u64;
            if direct && now_ns < self.nonce_retry_at.load(Relaxed) {
                return Err(storage_error());
            }
            let key = format!("{}:nonce:{}", self.prefix, hex(&hash));
            let request = redis.compare_and_swap_for(context, &key, None, "used", REPLAY_TTL);
            let consumed = if direct {
                match tokio::time::timeout(Duration::from_millis(200), request).await {
                    Ok(Ok(consumed)) => Some(consumed),
                    _ => None,
                }
            } else {
                match request.await {
                    Ok(consumed) => Some(consumed),
                    Err(_) => None,
                }
            };
            match consumed {
                Some(true) => return Ok(()),
                Some(false) => return Err(replay()),
                None if direct => {
                    self.nonce_retry_at.store(
                        (OffsetDateTime::now_utc().unix_timestamp_nanos() + 1_000_000_000) as u64,
                        Relaxed,
                    );
                    self.record_storage_error();
                    return Err(storage_error());
                }
                None => {
                    self.record_storage_error();
                    return Err(storage_error());
                }
            }
        }
        Ok(())
    }

    pub async fn assess(
        &self,
        ip: IpAddr,
        raw_ip: &str,
        database: Option<&Database>,
        decision: &Decision,
    ) -> Result<Assessment, ()> {
        self.assess_with_context(ip, raw_ip, database, decision, None)
            .await
    }

    pub async fn assess_with_context(
        &self,
        ip: IpAddr,
        raw_ip: &str,
        database: Option<&Database>,
        decision: &Decision,
        context: Option<&CallContext>,
    ) -> Result<Assessment, ()> {
        let external = async {
            match &self.reputation {
                Some(provider) => provider.lookup(ip).await,
                None => risk::Level::Clean,
            }
        };
        let (local, external) = tokio::join!(
            self.risk_with_context(ip, raw_ip, database, context),
            external
        );
        let signal = local?;
        let level = if !self.risk_based {
            risk::Level::Clean
        } else if signal.banned {
            risk::Level::Malicious
        } else if signal.observed_at > now_ms() - self.risky_ttl * 1_000 {
            external.max(risk::Level::Suspicious)
        } else {
            external
        };
        let base = if level == risk::Level::Clean {
            decision
                .risk_base
                .min(self.clean_difficulty_cap.unwrap_or(20))
        } else {
            decision.risk_base
        };
        Ok(Assessment {
            signal,
            level,
            difficulty: decision.floor.max(base + level.extra_bits()).min(20),
            mode: if level == risk::Level::Clean {
                self.mode
            } else {
                ProofMode::Interactive
            },
        })
    }

    async fn risk_with_context(
        &self,
        ip: IpAddr,
        raw_ip: &str,
        database: Option<&Database>,
        context: Option<&CallContext>,
    ) -> Result<RiskSignal, ()> {
        let persistent = async {
            match database {
                Some(db) => db.challenge_identity(ip).await.map_err(|_| ()),
                None => Ok((0, 0, false)),
            }
        };
        let backend = async {
            match &self.redis {
                Some(store) => store
                    .get_for(context, &self.risk_key(raw_ip))
                    .await
                    .map_err(|_| {
                        self.record_storage_error();
                    })?
                    .map_or(Ok(0), |value| {
                        value.parse::<i64>().map_err(|_| {
                            self.record_storage_error();
                        })
                    }),
                None => Ok(0),
            }
        };
        let shared_trust = async {
            grants::shared_risk_at_with_context(self, raw_ip, context)
                .await
                .map_err(|()| {
                    self.record_storage_error();
                })
        };
        let ((observed, vouched, banned), shared, trust) =
            tokio::try_join!(persistent, backend, shared_trust)?;
        let local = self.local.lock().expect("challenge state");
        let revoked_before = local.revoked_before;
        let recent = local.risk.get(raw_ip).copied().unwrap_or_default();
        drop(local);
        let strike = self
            .adaptive
            .as_ref()
            .map_or(0, |adaptive| adaptive.strike(ip));
        let risk_at = shared.max(trust).max(recent);
        Ok(RiskSignal {
            observed_at: observed.max(risk_at).max(strike),
            risk_at,
            revoked_before,
            vouched_at: vouched,
            banned,
        })
    }

    fn risk_key(&self, raw_ip: &str) -> String {
        format!(
            "{}:risk:{}",
            self.prefix,
            hex(digest(&SHA256, raw_ip.as_bytes()).as_ref())
        )
    }

    async fn mark_risk(&self, raw_ip: &str, context: Option<&CallContext>) -> Result<(), ()> {
        let now = now_ms();
        let ttl = self.risk_retention();
        self.record_risk(raw_ip, now);
        if grants::mark_shared_risk_with_context(self, raw_ip, now, ttl, context)
            .await
            .is_err()
        {
            self.record_storage_error();
            return Err(());
        }
        Ok(())
    }

    fn risk_retention(&self) -> Duration {
        Duration::from_secs(
            (self.ttl.max(self.risky_ttl).max(self.trust_ttl) + SKEW_MS / 1000).min(2_592_000)
                as u64,
        )
    }

    fn record_risk(&self, raw_ip: &str, now: i64) {
        self.local
            .lock()
            .expect("challenge state")
            .record_risk(raw_ip, now);
    }

    pub(crate) fn record_storage_error(&self) {
        self.storage_errors.fetch_add(1, Relaxed);
    }

    fn sign(&self, raw: &str) -> String {
        format!("{}.{}", GO_RAW_URL.encode(raw), self.signature(raw))
    }

    fn signature(&self, raw: &str) -> String {
        let signature = hmac::sign(&self.key, raw.as_bytes());
        GO_RAW_URL.encode(signature.as_ref())
    }

    fn decode(&self, token: &str) -> Option<String> {
        let (body, signature) = token.split_once('.')?;
        let body = GO_RAW_URL
            .decode(
                body.bytes()
                    .filter(|byte| !matches!(byte, b'\r' | b'\n'))
                    .collect::<Vec<_>>(),
            )
            .ok()?;
        let body = String::from_utf8(body).ok()?;
        let expected = self.signature(&body);
        use subtle::ConstantTimeEq;
        bool::from(expected.as_bytes().ct_eq(signature.as_bytes())).then_some(body)
    }
}

fn valid_pow(token: &str, nonce: &str, difficulty: u32) -> bool {
    if nonce.parse::<u64>().is_err() {
        return false;
    }
    let mut hash = Context::new(&SHA256);
    hash.update(token.as_bytes());
    hash.update(b":");
    hash.update(nonce.as_bytes());
    let sum = hash.finish();
    let bytes = sum.as_ref();
    let full = (difficulty / 8) as usize;
    bytes[..full].iter().all(|byte| *byte == 0) && bytes[full].leading_zeros() >= difficulty % 8
}

/// Whether the request headers announce browser automation. Browsers driven in
/// headed mode send ordinary headers and are only caught by the challenge page.
pub fn automated_client(headers: &HeaderMap) -> bool {
    const MARKERS: [&str; 5] = [
        "headlesschrome",
        "playwright",
        "puppeteer",
        "phantomjs",
        "selenium",
    ];
    [header::USER_AGENT.as_str(), "sec-ch-ua"]
        .into_iter()
        .flat_map(|name| headers.get_all(name))
        .any(|value| {
            let value = String::from_utf8_lossy(value.as_bytes()).to_ascii_lowercase();
            MARKERS.iter().any(|marker| value.contains(marker))
        })
}

/// Assembles one challenge page and checks that it can carry a proof request.
fn load_template(assets: &page_assets::Assets) -> Result<String, Box<dyn std::error::Error>> {
    let template = assets.assemble(&PAGE_SCRIPTS)?;
    let page_budget = [
        ("__WAF_TOKEN__", 512usize),
        ("__WAF_DIFFICULTY__", 2),
        ("__WAF_TARGET__", 32),
        ("__WAF_MODE__", 11),
        ("__WAF_RAY__", 16),
        ("__WAF_RISK__", 10),
    ]
    .into_iter()
    .try_fold(template.len(), |budget, (marker, size)| {
        budget.checked_add(
            template
                .matches(marker)
                .count()
                .checked_mul(size.saturating_sub(marker.len()))?,
        )
    });
    if page_budget.is_none_or(|budget| budget > MAX_PAGE_BYTES) {
        return Err("challenge page including token expansion exceeds 256 KiB".into());
    }
    for marker in [
        "__WAF_TOKEN__",
        "__WAF_DIFFICULTY__",
        "__WAF_MODE__",
        "__WAF_TARGET__",
    ] {
        if !template.contains(marker) {
            return Err(format!("challenge page missing {marker}").into());
        }
    }
    Ok(template)
}

fn matches_ip(value: &str, ip: IpAddr) -> bool {
    value
        .parse::<IpAddr>()
        .is_ok_and(|parsed| parsed.to_canonical() == ip || parsed.is_loopback() && ip.is_loopback())
}

fn reject(status: StatusCode, reason: &'static str, error: &'static str) -> Response<Body> {
    let mut response = json_response(status, serde_json::json!({"ok": false, "error": error}));
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
        .headers_mut()
        .insert("x-waf-challenge-failure", HeaderValue::from_static(reason));
    response
}

fn json_response(status: StatusCode, value: serde_json::Value) -> Response<Body> {
    let mut bytes = serde_json::to_vec(&value).expect("serializing JSON value");
    bytes.push(b'\n');
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

struct Rejection(StatusCode, &'static str, &'static str);

impl IntoResponse for Rejection {
    fn into_response(self) -> Response<Body> {
        let mut response = reject(self.0, self.1, self.2);
        if let Some(seconds) = match self.1 {
            "storage" => Some("5"),
            "capacity" => Some("60"),
            _ => None,
        } {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static(seconds));
        }
        response
    }
}

fn rejection(status: StatusCode, reason: &'static str, error: &'static str) -> Rejection {
    Rejection(status, reason, error)
}

fn storage_error() -> Rejection {
    rejection(
        StatusCode::SERVICE_UNAVAILABLE,
        "storage",
        "verification storage unavailable",
    )
}

fn now_ms() -> i64 {
    (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

fn random_hex() -> Result<String, ring::error::Unspecified> {
    let mut bytes = [0; 16];
    SystemRandom::new().fill(&mut bytes)?;
    Ok(hex(&bytes))
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn automation_is_recognised_from_request_headers() {
        let with = |name: &'static str, value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(name, HeaderValue::from_str(value).unwrap());
            automated_client(&headers)
        };
        for (name, value) in [
            (
                "user-agent",
                "Playwright/1.65.1 (x64; windows 10.0) node/24.15",
            ),
            (
                "user-agent",
                "Mozilla/5.0 HeadlessChrome/159.0.0.0 Safari/537.36",
            ),
            ("user-agent", "Mozilla/5.0 PhantomJS/2.1.1"),
            (
                "sec-ch-ua",
                r#""HeadlessChrome";v="159", "Chromium";v="159""#,
            ),
        ] {
            assert!(with(name, value), "{name}: {value}");
        }
        for (name, value) in [
            ("user-agent", "Mozilla/5.0 Chrome/159.0.0.0 Safari/537.36"),
            ("user-agent", "Mozilla/5.0 Firefox/159.0"),
            (
                "sec-ch-ua",
                r#""Google Chrome";v="159", "Chromium";v="159""#,
            ),
        ] {
            assert!(!with(name, value), "{name}: {value}");
        }
    }

    #[test]
    fn builtin_challenge_page_assembles_with_every_marker() {
        let html = load_template(&page_assets::Assets::new(BUILTIN_PAGE)).unwrap();
        for marker in ["__WAF_RAY__", "__WAF_TARGET__", "webdriver: automated()"] {
            assert!(html.contains(marker), "missing {marker}");
        }
        assert!(!html.contains("__INJECT_"));
    }

    #[tokio::test]
    async fn each_site_gets_its_own_challenge_page() {
        let directory = tempfile::tempdir().unwrap();
        for (file, text) in [
            (
                "shop/index.html",
                "SHOP __WAF_TOKEN__ __WAF_DIFFICULTY__ __WAF_MODE__ __WAF_TARGET__",
            ),
            ("blog/theme.css", ".blog-theme{}"),
        ] {
            let path = directory.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let mut config: Config = serde_yaml::from_str(
            "{enabled: true, allow_local_replay_storage: true,
              sites: {shop: {pages_dir: shop}, blog: {pages_dir: blog}}}",
        )
        .unwrap();
        config.resolve(directory.path());
        let secret = "per-site-challenge-secret-with-sufficient-length";
        let challenge = Challenge::build(&config, &[], secret, None).unwrap();
        let assessment = Assessment {
            signal: RiskSignal {
                observed_at: 0,
                risk_at: 0,
                revoked_before: 0,
                vouched_at: 0,
                banned: false,
            },
            level: risk::Level::Clean,
            difficulty: 4,
            mode: ProofMode::Pow,
        };
        let mut pages = Vec::new();
        for site in ["shop", "blog", "other"] {
            let scope = Scope::new(
                site,
                "https",
                "example.test",
                &HeaderMap::new(),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                "127.0.0.1",
            );
            let response = challenge.page(&scope, "0123456789abcdef", &assessment);
            let body = to_bytes(response.into_body(), MAX_PAGE_BYTES)
                .await
                .unwrap();
            pages.push(String::from_utf8(body.to_vec()).unwrap());
        }
        let [shop, blog, other] = pages.try_into().unwrap();
        assert!(shop.starts_with("SHOP ") && !shop.contains("__WAF_"));
        assert!(blog.contains(".blog-theme{}") && blog.contains("webdriver: automated()"));
        assert!(!other.contains(".blog-theme{}") && !other.starts_with("SHOP "));

        let ingress: Vec<crate::config::Site> =
            serde_yaml::from_str("[{name: shop, listen: ':80', upstream: 'http://app'}]").unwrap();
        let error = Challenge::build(&config, &ingress, secret, None)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("unknown site \"blog\""), "{error}");

        config.sites.get_mut("shop").unwrap().pages_dir = Some(directory.path().join("missing"));
        let error = Challenge::build(&config, &[], secret, None)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("site shop"), "{error}");
    }

    #[test]
    fn evicted_risk_preserves_local_credential_revocation() {
        let mut local = Local::default();
        let ip = |n| IpAddr::V4(Ipv4Addr::from(0xc000_0000 + n));
        for n in 0..MAX_LOCAL_RISK as u32 {
            local.record_risk(&ip(n).to_string(), i64::from(n));
        }
        local.record_risk(&ip(0).to_string(), 20_000);
        local.record_risk(&ip(MAX_LOCAL_RISK as u32).to_string(), 20_001);
        assert_eq!(local.risk.len(), MAX_LOCAL_RISK);
        assert!(!local.risk.contains_key(&ip(0).to_string()));
        assert_eq!(local.revoked_before, 20_000);
    }

    #[tokio::test]
    #[ignore = "requires a writable Redis endpoint in WAF_TEST_REDIS_URL"]
    async fn challenge_replay_is_shared_between_instances() {
        let endpoint = std::env::var("WAF_TEST_REDIS_URL").expect("set WAF_TEST_REDIS_URL");
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let namespace = format!("waf-challenge-replay:{}:{stamp}:", std::process::id());
        let timeout = Duration::from_secs(2);
        let first_store = redis_state::Store::new(&endpoint, &namespace, timeout).unwrap();
        let second_store = redis_state::Store::new(&endpoint, &namespace, timeout).unwrap();
        first_store.ping().await.unwrap();

        let directory = tempfile::tempdir().unwrap();
        let pages = directory.path().join("pages");
        std::fs::create_dir_all(pages.join("src")).unwrap();
        std::fs::write(
            pages.join("index.html"),
            "__WAF_TOKEN__ __WAF_DIFFICULTY__ __WAF_MODE__ __WAF_TARGET__",
        )
        .unwrap();
        for script in ["runtime.js", "pow.js", "app.js"] {
            std::fs::write(pages.join("src").join(script), "").unwrap();
        }

        let mut config = Config::default();
        config.pages_dir = Some(pages);
        config.site_overrides_file = directory.path().join("site-overrides.json");
        let secret = format!("challenge-replay-secret-{stamp}-with-sufficient-length");
        let first =
            Challenge::build(&config, &[], &secret, Some(Storage::Direct(first_store))).unwrap();
        let second =
            Challenge::build(&config, &[], &secret, Some(Storage::Direct(second_store))).unwrap();

        assert!(first.consume("single-use-proof", None).await.is_ok());
        let replay = second.consume("single-use-proof", None).await.unwrap_err();
        assert_eq!(replay.0, StatusCode::FORBIDDEN);
        assert_eq!(replay.1, "replay");
    }
}
