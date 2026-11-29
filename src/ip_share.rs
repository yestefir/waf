use std::{
    collections::HashSet,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use arc_swap::ArcSwap;
use reqwest::{Client, Url, header::HeaderValue};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::config::Mode;

#[path = "ip_share_push.rs"]
mod push;
pub mod rpc;

const PAGE_SIZE: usize = 1000;
const MAX_PAGES: usize = 500;
const MAX_BODY: usize = 8 << 20;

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
    attackers: ArcSwap<Snapshot>,
    trusted: ArcSwap<Snapshot>,
    matched: AtomicU64,
    blocked: AtomicU64,
    last_ok: AtomicU64,
    last_error: AtomicU64,
    failures: AtomicU64,
    push: push::Config,
    push_status: push::Status,
}

#[derive(Default, Clone)]
struct Snapshot {
    cursor: u64,
    ips: HashSet<IpAddr>,
}

#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    full: bool,
    #[serde(default)]
    more: bool,
    cursor: u64,
    add: Option<Vec<String>>,
    remove: Option<Vec<String>>,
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
            if cfg.push.enabled {
                return Err("ip_share.push.enabled requires WAF_SERVICE_API_KEY".into());
            }
            return Ok(None);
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
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        cfg.push.validate()?;
        Ok(Some(Arc::new(Self {
            mode: cfg.mode,
            client,
            base,
            key,
            interval: pull_interval,
            attackers: ArcSwap::default(),
            trusted: ArcSwap::default(),
            matched: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            last_ok: AtomicU64::new(0),
            last_error: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            push: cfg.push.clone(),
            push_status: push::Status::default(),
        })))
    }

    pub fn attacker(&self, ip: IpAddr, waf_mode: Mode) -> Option<Mode> {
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
            "enabled": true, "mode": self.mode,
            "attackers": self.attackers.load().ips.len(), "trusted": self.trusted.load().ips.len(),
            "matched": self.matched.load(Relaxed), "blocked": self.blocked.load(Relaxed),
            "pull": {"last_ok": self.last_ok.load(Relaxed), "last_error": self.last_error.load(Relaxed),
                     "failures": self.failures.load(Relaxed)},
            "push": self.push_status.json(self.push.enabled),
        })
    }

    pub async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut tick = tokio::time::interval(self.interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = stop.wait_for(|stop| *stop) => return,
                _ = tick.tick() => {}
            }
            let refresh = async {
                let result = tokio::time::timeout(Duration::from_secs(120), async {
                    let attackers = self.refresh("attackers", &self.attackers).await;
                    let trusted = self.refresh("trusted", &self.trusted).await;
                    attackers.and(trusted)
                })
                .await
                .unwrap_or(Err("shared list refresh timed out"));
                let now = time::OffsetDateTime::now_utc().unix_timestamp() as u64;
                if let Err(reason) = result {
                    self.last_error.store(now, Relaxed);
                    self.failures.fetch_add(1, Relaxed);
                    tracing::debug!(reason, "shared IP list refresh failed");
                } else {
                    self.last_ok.store(now, Relaxed);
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

    async fn refresh(&self, name: &str, list: &ArcSwap<Snapshot>) -> Result<(), &'static str> {
        let previous = list.load_full();
        let mut cursor = previous.cursor;
        let mut staging = None;
        for index in 0..MAX_PAGES {
            let page = self.fetch(name, cursor).await?;
            let full = index == 0 && (cursor == 0 || page.full);
            if (page.cursor < cursor && !full) || (page.more && page.cursor == cursor) {
                return Err("invalid shared list cursor");
            }
            if full {
                staging = Some(Snapshot::default());
            }
            if page.add.as_ref().is_some_and(|ips| !ips.is_empty())
                || page.remove.as_ref().is_some_and(|ips| !ips.is_empty())
                || staging.is_some()
                || page.cursor != cursor
            {
                let next = staging.get_or_insert_with(|| (*previous).clone());
                next.ips.extend(addresses(page.add));
                for ip in addresses(page.remove) {
                    next.ips.remove(&ip);
                }
                if next.ips.len() > MAX_PAGES * PAGE_SIZE {
                    return Err("shared list exceeds entry limit");
                }
                next.cursor = page.cursor;
            }
            cursor = page.cursor;
            if !page.more {
                if let Some(next) = staging {
                    list.store(Arc::new(next));
                }
                return Ok(());
            }
        }
        Err("shared list exceeds page limit")
    }

    async fn fetch(&self, name: &str, cursor: u64) -> Result<Page, &'static str> {
        let (status, bytes) = self
            .response(
                self.request(reqwest::Method::GET, &format!("/v1/lists/{name}"))
                    .query(&[("cursor", cursor), ("limit", PAGE_SIZE as u64)]),
            )
            .await?;
        if status != reqwest::StatusCode::OK {
            return Err("shared list request rejected");
        }
        serde_json::from_slice(&bytes).map_err(|_| "invalid shared list response")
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
