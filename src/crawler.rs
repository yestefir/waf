use std::{
    collections::HashMap,
    hash::{DefaultHasher, Hash, Hasher},
    net::{IpAddr, SocketAddr},
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

use hickory_resolver::{
    TokioResolver,
    config::{NameServerConfig, ResolverConfig},
    net::{DnsError, NetError, runtime::TokioRuntimeProvider},
    proto::{
        op::ResponseCode,
        rr::{Name, RData, RecordType},
    },
};
use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use tokio::sync::watch;

use crate::rate_limit::{CrawlerBudget, CrawlerKind};

#[path = "crawler_ranges.rs"]
mod ranges;
pub mod rpc;

pub const FAKE: &str = "fake_crawler";
pub const AI: &str = "ai_bots";

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    enabled: bool,
    verify_dns: bool,
    cache_ttl: Duration,
    dns_timeout: Duration,
    dns_server: Option<SocketAddr>,
    crawlers: Vec<Rule>,
    #[serde(deserialize_with = "deserialize_verified_ranges")]
    verified_ranges: Vec<IpNet>,
    pub allow_ai_crawlers: bool,
    refresh_ranges: bool,
    refresh_interval: Duration,
    published: Option<Vec<ranges::Spec>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            verify_dns: true,
            cache_ttl: Duration::from_secs(3600),
            dns_timeout: Duration::from_millis(1500),
            dns_server: None,
            crawlers: Vec::new(),
            verified_ranges: Vec::new(),
            allow_ai_crawlers: false,
            refresh_ranges: true,
            refresh_interval: Duration::from_secs(21600),
            published: None,
        }
    }
}

impl Config {
    pub fn enabled(&self) -> bool {
        self.enabled
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Rule {
    #[serde(deserialize_with = "null_default")]
    name: String,
    #[serde(deserialize_with = "regex_or_empty")]
    ua: Regex,
    #[serde(deserialize_with = "null_default")]
    domains: Vec<String>,
}

impl Default for Rule {
    fn default() -> Self {
        Self {
            name: String::new(),
            ua: Regex::new("").expect("valid empty crawler pattern"),
            domains: Vec::new(),
        }
    }
}

fn deserialize_verified_ranges<'de, D>(deserializer: D) -> Result<Vec<IpNet>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<String>::deserialize(deserializer)?
        .into_iter()
        .map(|value| {
            let network = value.parse::<IpNet>().map_err(serde::de::Error::custom)?;
            if let IpNet::V6(v6) = network
                && v6.prefix_len() >= 96
                && let Some(ip) = v6.addr().to_ipv4_mapped()
            {
                return ipnet::Ipv4Net::new(ip, v6.prefix_len() - 96)
                    .map(IpNet::V4)
                    .map_err(serde::de::Error::custom);
            }
            Ok(network)
        })
        .collect()
}

fn null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn regex_or_empty<'de, D>(deserializer: D) -> Result<Regex, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let pattern = Option::<String>::deserialize(deserializer)?.unwrap_or_default();
    compile_go_regex(&pattern).map_err(serde::de::Error::custom)
}

fn compile_go_regex(pattern: &str) -> Result<Regex, String> {
    RegexBuilder::new(&crate::rules::go_regex_pattern(pattern))
        .nest_limit(crate::rules::GO_REGEX_NEST_LIMIT)
        .size_limit(crate::rules::GO_REGEX_SIZE_LIMIT)
        .build()
        .map_err(|error| crate::rules::go_regex_error(pattern, error))
}

pub struct Verifier {
    dns: Option<TokioResolver>,
    rules: Vec<Rule>,
    ranges: Vec<IpNet>,
    timeout: Duration,
    ttl: Duration,
    cache: [CacheShard; 64],
    pub published: ranges::Registry,
    budget: CrawlerBudget,
    pub allow_ai_crawlers: bool,
}

type CacheKey = (IpAddr, usize);
type CacheShard = Mutex<CachedShard>;

#[derive(Default)]
struct CachedShard {
    entries: HashMap<CacheKey, Cached>,
    in_flight: HashMap<CacheKey, watch::Sender<bool>>,
}

struct InFlightGuard<'a> {
    shard: &'a CacheShard,
    key: CacheKey,
    active: bool,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.active
            && let Some(sender) = self
                .shard
                .lock()
                .expect("crawler cache")
                .in_flight
                .remove(&self.key)
        {
            sender.send_replace(true);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Verified,
    Mismatch,
    Unavailable,
}

struct Cached {
    outcome: Outcome,
    expiry: Instant,
}

pub enum Claim<'a> {
    Verified { name: &'a str, fresh: bool },
    Mismatch { fresh: bool },
    Unverified { fresh: bool, inconclusive: bool },
}

impl Verifier {
    pub fn open(
        config: &Config,
        redis: Option<waf::redis_state::Store>,
    ) -> Result<Option<Arc<Self>>, Box<dyn std::error::Error>> {
        if !config.enabled {
            return Ok(None);
        }
        if config.cache_ttl.is_zero()
            || config.dns_timeout.is_zero()
            || config.refresh_interval.is_zero()
        {
            return Err("invalid crawler time settings".into());
        }
        let mut rules = if config.crawlers.is_empty() {
            default_rules()
        } else {
            config.crawlers.clone()
        };
        for rule in &mut rules {
            for domain in &mut rule.domains {
                *domain = domain.to_lowercase();
            }
        }
        let timeout = config.dns_timeout;
        let dns = if config.verify_dns {
            let mut builder = match config.dns_server {
                None => TokioResolver::builder_tokio()?,
                Some(socket) => {
                    let mut server = NameServerConfig::udp_and_tcp(socket.ip());
                    for connection in &mut server.connections {
                        connection.port = socket.port();
                    }
                    TokioResolver::builder_with_config(
                        ResolverConfig::from_parts(None, vec![], vec![server]),
                        TokioRuntimeProvider::default(),
                    )
                }
            };
            let options = builder.options_mut();
            options.timeout = timeout;
            options.cache_size = 0;
            Some(builder.build()?)
        } else {
            None
        };
        Ok(Some(Arc::new(Self {
            dns,
            rules,
            ranges: config.verified_ranges.clone(),
            timeout,
            ttl: config.cache_ttl,
            cache: std::array::from_fn(|_| Mutex::default()),
            published: ranges::Registry::new(config)?,
            budget: CrawlerBudget::new(redis),
            allow_ai_crawlers: config.allow_ai_crawlers,
        })))
    }

    pub async fn challenge_exempt(
        &self,
        ua: &str,
        ip: IpAddr,
        site: &str,
    ) -> Result<bool, waf::redis_state::Error> {
        let kind = if scraper(ua).is_some() {
            return Ok(false);
        } else if ai_crawler(ua).is_some() {
            if !self.allow_ai_crawlers || !search_crawler(ua) {
                return Ok(false);
            }
            CrawlerKind::AiSearch
        } else if social_preview(ua) {
            CrawlerKind::Preview
        } else {
            return Ok(matches!(self.check(ua, ip).await, Claim::Verified { .. }));
        };
        match self.published.finding(ua, ip) {
            ranges::Finding::Verified => Ok(true),
            ranges::Finding::Impostor => Ok(false),
            ranges::Finding::Unverified
                if matches!(self.check(ua, ip).await, Claim::Verified { .. }) =>
            {
                Ok(true)
            }
            ranges::Finding::Unverified => self.budget.allow(kind, site, ip).await,
        }
    }

    pub async fn verified_seo(&self, ua: &str, ip: IpAddr) -> bool {
        matches!(self.check(ua, ip).await, Claim::Verified { .. })
            || (search_crawler(ua)
                && matches!(self.published.finding(ua, ip), ranges::Finding::Verified))
    }

    pub async fn check(&self, ua: &str, ip: IpAddr) -> Claim<'_> {
        let ip = ip.to_canonical();
        if crate::client_ip::contains(&self.ranges, ip) {
            return Claim::Verified {
                name: "verified-range",
                fresh: false,
            };
        }
        let Some(dns) = &self.dns else {
            return Claim::Unverified {
                fresh: false,
                inconclusive: true,
            };
        };
        let Some((index, rule)) = self
            .rules
            .iter()
            .enumerate()
            .find(|(_, rule)| rule.ua.is_match(ua))
        else {
            return Claim::Unverified {
                fresh: false,
                inconclusive: false,
            };
        };
        let key = (ip, index);
        let deadline = tokio::time::Instant::now() + self.timeout;
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        let shard = &self.cache[hasher.finish() as usize % self.cache.len()];
        let (completed, mut receiver) = {
            let mut cache = shard.lock().expect("crawler cache");
            if let Some(hit) = cache
                .entries
                .get(&key)
                .filter(|hit| hit.expiry > Instant::now())
            {
                return claim(hit.outcome, &rule.name, false);
            }
            if let Some(sender) = cache.in_flight.get(&key) {
                (false, sender.subscribe())
            } else {
                let (sender, receiver) = watch::channel(false);
                cache.in_flight.insert(key, sender);
                (true, receiver)
            }
        };
        if !completed {
            if tokio::time::timeout_at(deadline, receiver.wait_for(|ready| *ready))
                .await
                .is_err()
            {
                return Claim::Unverified {
                    fresh: false,
                    inconclusive: true,
                };
            }
            return Box::pin(self.check(ua, ip)).await;
        }
        let mut flight = InFlightGuard {
            shard,
            key,
            active: true,
        };
        let outcome = tokio::time::timeout_at(deadline, Self::confirm(dns, rule, ip))
            .await
            .unwrap_or(Outcome::Unavailable);
        let mut cache = shard.lock().expect("crawler cache");
        if cache.entries.len() >= 128
            && let Some(old) = cache
                .entries
                .iter()
                .min_by_key(|(_, value)| value.expiry)
                .map(|(key, _)| *key)
        {
            cache.entries.remove(&old);
        }
        let ttl = if outcome == Outcome::Unavailable {
            self.ttl.min(Duration::from_secs(30))
        } else {
            self.ttl
        };
        cache.entries.insert(
            key,
            Cached {
                outcome,
                expiry: Instant::now() + ttl,
            },
        );
        if let Some(sender) = cache.in_flight.remove(&key) {
            sender.send_replace(true);
        }
        flight.active = false;
        claim(outcome, &rule.name, true)
    }

    async fn confirm(dns: &TokioResolver, rule: &Rule, ip: IpAddr) -> Outcome {
        let records = match dns.reverse_lookup(Name::from(ip)).await {
            Ok(records) => records,
            Err(error) => return dns_failure(&error),
        };
        let mut outcome = Outcome::Mismatch;
        let address_type = if ip.is_ipv4() {
            RecordType::A
        } else {
            RecordType::AAAA
        };
        for record in records.answers() {
            let RData::PTR(ptr) = &record.data else {
                continue;
            };
            let mut name = ptr.0.clone();
            if !domain_matches(&name.to_utf8(), &rule.domains) {
                continue;
            }
            name.set_fqdn(true);
            match dns.lookup(name, address_type).await {
                Ok(confirmed) => {
                    if confirmed.answers().iter().any(|answer| match &answer.data {
                        RData::A(addr) => ip == IpAddr::V4(addr.0),
                        RData::AAAA(addr) => ip == IpAddr::V6(addr.0).to_canonical(),
                        _ => false,
                    }) {
                        return Outcome::Verified;
                    }
                }
                Err(error) if dns_failure(&error) == Outcome::Unavailable => {
                    outcome = Outcome::Unavailable
                }
                Err(_) => {}
            }
        }
        outcome
    }
}

fn claim(outcome: Outcome, name: &str, fresh: bool) -> Claim<'_> {
    match outcome {
        Outcome::Verified => Claim::Verified { name, fresh },
        Outcome::Mismatch => Claim::Mismatch { fresh },
        Outcome::Unavailable => Claim::Unverified {
            fresh,
            inconclusive: true,
        },
    }
}

fn dns_failure(error: &NetError) -> Outcome {
    match error {
        NetError::Dns(DnsError::NoRecordsFound(records))
            if matches!(
                records.response_code,
                ResponseCode::NXDomain | ResponseCode::NoError
            ) =>
        {
            Outcome::Mismatch
        }
        NetError::Dns(DnsError::ResponseCode(ResponseCode::ServFail))
        | NetError::Timeout
        | NetError::Io(_)
        | NetError::NoConnections
        | NetError::Busy => Outcome::Unavailable,
        _ => Outcome::Mismatch,
    }
}

fn domain_matches(host: &str, domains: &[String]) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host).to_lowercase();
    domains
        .iter()
        .any(|domain| host.ends_with(domain) || host == domain.strip_prefix('.').unwrap_or(domain))
}

pub fn ai_crawler(ua: &str) -> Option<&str> {
    static AI: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(gptbot|chatgpt-user|oai-searchbot|claudebot|claude-web|claude-user|claude-searchbot|anthropic-ai|deepseek(?:-bot)?|perplexity(?:bot|-ai|-user)|bytespider|ccbot|diffbot|facebookbot|meta-externalagent|cohere(?:-ai|-training-data-crawler)?|mistralai|amazonbot|omgilibot|imagesiftbot|webzio-extended|kangaroobot|timpibot|youbot|google-extended|duckassistbot|crawl4ai|scrapegraph|scrapesmith|brightdata)").expect("valid crawler pattern")
    });
    AI.find(ua).map(|found| found.as_str())
}

pub fn search_crawler(ua: &str) -> bool {
    static SEARCH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(oai-searchbot|chatgpt-user|claude-searchbot|claude-user|claude-web|perplexity(?:bot|-user)|duckassistbot|youbot|mistralai-user)").expect("valid search crawler pattern")
    });
    SEARCH.is_match(ua)
}

fn social_preview(ua: &str) -> bool {
    static PREVIEW: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(discordbot|twitterbot|facebookexternalhit|facebot|telegrambot|whatsapp|linkedinbot|slackbot|slack-imgproxy|embedly|quora link preview|rogerbot|vkshare|w3c_validator|redditbot|skypeuripreview|viber|applebot)").expect("valid social preview pattern")
    });
    PREVIEW.is_match(ua)
}

pub fn scraper(ua: &str) -> Option<&str> {
    static SCRAPER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(python-requests|python-httpx|aiohttp|scrapy|colly|headlesschrome|phantomjs|selenium|puppeteer|playwright|postmanruntime|cloudscraper|curl-impersonate|splash|cypress|nightwatch)").expect("valid scraper pattern")
    });
    SCRAPER.find(ua).map(|found| found.as_str())
}

fn regex_from_str<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Regex, D::Error> {
    compile_go_regex(&String::deserialize(decoder)?).map_err(serde::de::Error::custom)
}

fn default_rules() -> Vec<Rule> {
    [
        ("Googlebot", r"(?i)googlebot|google-inspectiontool|storebot-google|googleother|apis-google|mediapartners-google|feedfetcher-google", &[".googlebot.com", ".google.com"][..]),
        ("Bingbot", r"(?i)bingbot|adidxbot|msnbot|bingpreview", &[".search.msn.com"]),
        ("DuckDuckBot", r"(?i)duckduckbot|duckduckgo-favicons-bot", &[".duckduckgo.com"]),
        ("YandexBot", r"(?i)yandex(bot|images|video|media|blogs|webmaster)", &[".yandex.com", ".yandex.net", ".yandex.ru"]),
        ("Applebot", r"(?i)applebot", &[".applebot.apple.com", ".apple.com"]),
        ("Baiduspider", r"(?i)baiduspider", &[".baidu.com", ".baidu.jp"]),
        ("SeznamBot", r"(?i)seznambot|seznam-?ssp", &[".seznam.cz"]),
        ("PetalBot", r"(?i)petalbot", &[".aspiegel.com", ".petalbot.com"]),
        ("Pinterestbot", r"(?i)pinterestbot|pinterest/[\d.]+\s*\(\+https?://", &[".pinterest.com"]),
        ("Qwantify", r"(?i)qwantify", &[".qwant.com"]),
        ("YahooSlurp", r"(?i)slurp", &[".crawl.yahoo.net", ".search.msn.com"]),
    ].into_iter().map(|(name, ua, domains)| Rule {
        name: name.into(), ua: compile_go_regex(ua).expect("valid crawler pattern"),
        domains: domains.iter().map(|domain| (*domain).to_owned()).collect(),
    }).collect()
}
