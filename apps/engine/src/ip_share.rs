use std::{
    collections::HashSet,
    net::IpAddr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use reqwest::{Client, Url, header::HeaderValue};
use serde::{Deserialize, Deserializer, Serialize, de::MapAccess, de::Visitor};
use serde_json::value::RawValue;
use tokio::sync::watch;

use crate::config::Mode;

#[path = "ip_share_push.rs"]
mod push;
pub mod rpc;

const PAGE_SIZE: usize = 1000;
const MAX_PAGES: usize = 500;
const MAX_BODY: usize = 8 << 20;
const MAX_SYNC_BYTES: usize = 64 << 20;
const MAX_SYNC_OPERATIONS: usize = PAGE_SIZE * MAX_PAGES * 2;
const MAX_SNAPSHOT_ENTRIES: usize = PAGE_SIZE * MAX_PAGES;
const REFRESH_TIMEOUT: Duration = Duration::from_secs(120);
static MONOTONIC_EPOCH: OnceLock<Instant> = OnceLock::new();

fn monotonic_seconds() -> u64 {
    MONOTONIC_EPOCH
        .get_or_init(Instant::now)
        .elapsed()
        .as_secs()
        .saturating_add(1)
}

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ShareMode {
    #[default]
    Off,
    Monitor,
    Block,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    mode: ShareMode,
    api_url: String,
    timeout_seconds: u64,
    pull_interval_seconds: u64,
    push: push::Config,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: ShareMode::Off,
            api_url: "https://api.yestefir.com".into(),
            timeout_seconds: 5,
            pull_interval_seconds: 30,
            push: push::Config::default(),
        }
    }
}

impl Config {
    pub fn enabled(&self) -> bool {
        self.mode != ShareMode::Off
    }
}

pub struct Lists {
    mode: ShareMode,
    client: Client,
    base: Url,
    key: HeaderValue,
    interval: Duration,
    max_stale: Duration,
    attackers: ArcSwap<Snapshot>,
    trusted: ArcSwap<Snapshot>,
    matched: AtomicU64,
    blocked: AtomicU64,
    stale_blocks: AtomicU64,
    last_ok: AtomicU64,
    last_ok_tick: AtomicU64,
    last_error: AtomicU64,
    failures: AtomicU64,
    push: push::Config,
    push_status: push::Status,
}

#[derive(Default, Clone)]
struct Snapshot {
    cursor: i64,
    ips: HashSet<IpAddr>,
}

#[derive(Default)]
struct Page {
    _full: bool,
    more: bool,
    cursor: i64,
    add: Option<Vec<String>>,
    remove: Option<Vec<String>>,
}

impl<'de> Deserialize<'de> for Page {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct PageVisitor;

        impl<'de> Visitor<'de> for PageVisitor {
            type Value = Page;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a shared IP list page")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Page, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut page = Page::default();
                while let Some(key) = map.next_key::<String>()? {
                    let raw = map.next_value::<Box<RawValue>>()?;
                    if waf::module::go_json_field_eq(&key, "full") {
                        decode_page_bool::<A::Error>(&raw, &mut page._full)?;
                    } else if waf::module::go_json_field_eq(&key, "more") {
                        decode_page_bool::<A::Error>(&raw, &mut page.more)?;
                    } else if waf::module::go_json_field_eq(&key, "cursor") {
                        decode_page_i64::<A::Error>(&raw, &mut page.cursor)?;
                    } else if waf::module::go_json_field_eq(&key, "add") {
                        page.add =
                            serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
                    } else if waf::module::go_json_field_eq(&key, "remove") {
                        page.remove =
                            serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
                    }
                }
                Ok(page)
            }
        }

        deserializer.deserialize_map(PageVisitor)
    }
}

fn decode_page_bool<E>(raw: &RawValue, value: &mut bool) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

fn decode_page_i64<E>(raw: &RawValue, value: &mut i64) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

impl Lists {
    pub fn open(cfg: &Config) -> Result<Option<Arc<Self>>, Box<dyn std::error::Error>> {
        Self::open_with_timing(
            cfg,
            Duration::from_secs(cfg.timeout_seconds),
            Duration::from_secs(cfg.pull_interval_seconds),
        )
    }

    pub(super) fn open_with_timing(
        cfg: &Config,
        timeout: Duration,
        pull_interval: Duration,
    ) -> Result<Option<Arc<Self>>, Box<dyn std::error::Error>> {
        if cfg.mode == ShareMode::Off {
            if cfg.push.enabled {
                return Err("ip_share.push.enabled requires monitor or block mode".into());
            }
            return Ok(None);
        }
        let raw_key = std::env::var("WAF_SERVICE_API_KEY").unwrap_or_default();
        let raw_key = raw_key.trim();
        if raw_key.is_empty() {
            return Err("ip_share.mode requires WAF_SERVICE_API_KEY".into());
        }
        let base = Url::parse(&cfg.api_url).map_err(|_| "invalid ip_share.api_url")?;
        if base.host().is_none()
            || !matches!(base.scheme(), "http" | "https")
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
            || (base.scheme() == "http"
                && !matches!(base.host_str(), Some("127.0.0.1" | "[::1]" | "localhost")))
        {
            return Err("ip_share.api_url requires HTTPS or a loopback HTTP endpoint".into());
        }
        if !(32..=1024).contains(&raw_key.len()) {
            return Err("WAF_SERVICE_API_KEY must contain 32..1024 bytes".into());
        }
        let mut key = HeaderValue::from_str(raw_key).map_err(|_| "invalid WAF_SERVICE_API_KEY")?;
        key.set_sensitive(true);
        if !(Duration::from_secs(1)..=Duration::from_secs(60)).contains(&timeout)
            || pull_interval < Duration::from_secs(1)
        {
            return Err("invalid ip_share timing".into());
        }
        let client = Client::builder()
            .timeout(timeout)
            .pool_max_idle_per_host(4)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        cfg.push.validate()?;
        Ok(Some(Arc::new(Self {
            mode: cfg.mode,
            client,
            base,
            key,
            interval: pull_interval,
            max_stale: REFRESH_TIMEOUT.saturating_add(pull_interval.saturating_mul(2)),
            attackers: ArcSwap::default(),
            trusted: ArcSwap::default(),
            matched: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            stale_blocks: AtomicU64::new(0),
            last_ok: AtomicU64::new(0),
            last_ok_tick: AtomicU64::new(0),
            last_error: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            push: cfg.push.clone(),
            push_status: push::Status::default(),
        })))
    }

    pub fn attacker(&self, ip: IpAddr, waf_mode: Mode) -> Option<Mode> {
        if self.mode == ShareMode::Block && waf_mode == Mode::Block && !self.healthy() {
            self.stale_blocks.fetch_add(1, Relaxed);
            return Some(Mode::Block);
        }
        if !self.attackers.load().ips.contains(&ip) {
            return None;
        }
        self.matched.fetch_add(1, Relaxed);
        if self.mode == ShareMode::Block && waf_mode == Mode::Block {
            self.blocked.fetch_add(1, Relaxed);
            Some(Mode::Block)
        } else {
            Some(Mode::Monitor)
        }
    }

    pub fn status(&self) -> serde_json::Value {
        serde_json::json!({
            "enabled": true, "mode": self.mode, "healthy": self.healthy(),
            "attackers": self.attackers.load().ips.len(), "trusted": self.trusted.load().ips.len(),
            "matched": self.matched.load(Relaxed), "blocked": self.blocked.load(Relaxed),
            "stale_blocks": self.stale_blocks.load(Relaxed),
            "pull": {"last_ok": self.last_ok.load(Relaxed), "last_error": self.last_error.load(Relaxed),
                     "failures": self.failures.load(Relaxed)},
            "push": self.push_status.json(self.push.enabled),
        })
    }

    pub fn healthy(&self) -> bool {
        if self.mode != ShareMode::Block {
            return true;
        }
        let last_ok = self.last_ok_tick.load(Relaxed);
        if last_ok == 0 {
            return false;
        }
        monotonic_seconds().saturating_sub(last_ok) <= self.max_stale.as_secs()
    }

    fn mark_ok(&self) {
        self.last_ok.store(
            time::OffsetDateTime::now_utc().unix_timestamp().max(0) as u64,
            Relaxed,
        );
        self.last_ok_tick.store(monotonic_seconds(), Relaxed);
    }

    pub async fn initialize_block_lists(&self) -> Result<(), std::io::Error> {
        if self.mode != ShareMode::Block {
            return Ok(());
        }
        let sync = async {
            self.refresh("attackers", &self.attackers).await?;
            self.refresh("trusted", &self.trusted).await
        };
        match tokio::time::timeout(REFRESH_TIMEOUT, sync).await {
            Ok(Ok(())) => {
                self.mark_ok();
                Ok(())
            }
            Ok(Err(error)) => Err(std::io::Error::other(error)),
            Err(_) => Err(std::io::Error::other("initial IP share sync timed out")),
        }
    }

    pub async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut tick = tokio::time::interval(self.interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_warning = None;
        loop {
            tokio::select! {
                biased;
                _ = stop.wait_for(|stop| *stop) => return,
                _ = tick.tick() => {}
            }
            let refresh = async {
                let result = tokio::time::timeout(REFRESH_TIMEOUT, async {
                    let attackers = self.refresh("attackers", &self.attackers).await;
                    let trusted = self.refresh("trusted", &self.trusted).await;
                    attackers.and(trusted)
                })
                .await
                .unwrap_or_else(|_| Err("shared list refresh timed out".into()));
                let now = time::OffsetDateTime::now_utc().unix_timestamp() as u64;
                if let Err(reason) = result {
                    self.last_error.store(now, Relaxed);
                    self.failures.fetch_add(1, Relaxed);
                    if last_warning.is_none_or(|last: tokio::time::Instant| {
                        last.elapsed() >= Duration::from_secs(60)
                    }) {
                        tracing::warn!(reason, "ip-share: pull failed");
                        last_warning = Some(tokio::time::Instant::now());
                    }
                } else {
                    self.mark_ok();
                }
            };
            tokio::select! {
                _ = stop.wait_for(|stop| *stop) => {
                    let now = time::OffsetDateTime::now_utc().unix_timestamp() as u64;
                    self.last_error.store(now, Relaxed);
                    self.failures.fetch_add(1, Relaxed);
                    return;
                }
                () = refresh => {}
            }
        }
    }

    async fn refresh(&self, name: &str, list: &ArcSwap<Snapshot>) -> Result<(), String> {
        let previous = list.load_full();
        let mut cursor = previous.cursor;
        let full = cursor == 0;
        let mut staging = Some(if full {
            Snapshot::default()
        } else {
            (*previous).clone()
        });
        let mut sync_bytes = 0usize;
        let mut sync_operations = 0usize;
        for _ in 0..MAX_PAGES {
            let (page, page_bytes) = self.fetch(name, cursor).await?;
            sync_bytes = sync_bytes
                .checked_add(page_bytes)
                .filter(|bytes| *bytes <= MAX_SYNC_BYTES)
                .ok_or_else(|| "IP share synchronization byte budget exceeded".to_owned())?;
            let page_operations = page
                .add
                .as_ref()
                .map_or(0, Vec::len)
                .saturating_add(page.remove.as_ref().map_or(0, Vec::len));
            if page_operations > PAGE_SIZE * 2 {
                return Err("IP share page contains too many entries".into());
            }
            sync_operations = sync_operations
                .checked_add(page_operations)
                .filter(|entries| *entries <= MAX_SYNC_OPERATIONS)
                .ok_or_else(|| "IP share synchronization entry budget exceeded".to_owned())?;
            let next = staging.as_mut().expect("refresh has a staging snapshot");
            next.ips.extend(addresses(page.add));
            if !full {
                for ip in addresses(page.remove) {
                    next.ips.remove(&ip);
                }
            }
            if next.ips.len() > MAX_SNAPSHOT_ENTRIES {
                return Err("IP share list entry budget exceeded".into());
            }
            next.cursor = page.cursor;
            cursor = page.cursor;
            if !page.more {
                let next = staging.take().expect("refresh has a staging snapshot");
                let count = next.ips.len();
                list.store(Arc::new(next));
                tracing::info!("ip-share: {name} list synchronised ({count} entries)");
                return Ok(());
            }
        }
        Err(format!("ip-share: {name} list exceeds {MAX_PAGES} pages"))
    }

    async fn fetch(&self, name: &str, cursor: i64) -> Result<(Page, usize), &'static str> {
        let (status, bytes) = self
            .response(
                self.request(reqwest::Method::GET, &format!("/v1/lists/{name}"))
                    .query(&[("cursor", cursor), ("limit", PAGE_SIZE as i64)]),
            )
            .await?;
        if status != reqwest::StatusCode::OK {
            return Err("shared list request rejected");
        }
        let raw: Box<RawValue> =
            serde_json::from_slice(&bytes).map_err(|_| "invalid shared list response")?;
        if raw.get().trim() == "null" {
            Ok((Page::default(), bytes.len()))
        } else {
            serde_json::from_str(raw.get())
                .map(|page| (page, bytes.len()))
                .map_err(|_| "invalid shared list response")
        }
    }

    fn request(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let mut url = self.base.clone();
        url.set_path(&format!(
            "{}{}",
            self.base.path().trim_end_matches('/'),
            path
        ));
        self.client
            .request(method, url)
            .header("X-API-Key", self.key.clone())
            .header("Accept", "application/json")
    }

    async fn response(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<(reqwest::StatusCode, Vec<u8>), &'static str> {
        let mut response = request
            .send()
            .await
            .map_err(|_| "IP share request failed")?;
        let status = response.status();
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "IP share response read failed")?
        {
            if bytes.len() + chunk.len() > MAX_BODY {
                return Err("IP share response too large");
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok((status, bytes))
    }
}

fn addresses(entries: Option<Vec<String>>) -> impl Iterator<Item = IpAddr> {
    entries
        .into_iter()
        .flatten()
        .filter_map(|ip| ip.parse::<IpAddr>().ok().map(|ip| ip.to_canonical()))
}
