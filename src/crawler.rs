use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};

use hickory_resolver::TokioResolver;
#[cfg(not(any(unix, windows)))]
use hickory_resolver::{
    config::{LookupIpStrategy, NameServerConfig, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
};
#[cfg(not(any(unix, windows)))]
use hickory_resolver::{
    net::{DnsError, NetError},
    proto::{
        op::ResponseCode,
        rr::{Name, RData},
    },
};
use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use tokio::sync::{Semaphore, watch};

use crate::rate_limit::{CrawlerBudget, CrawlerKind};

#[path = "crawler_ranges.rs"]
mod ranges;
pub mod rpc;

pub const FAKE: &str = "fake_crawler";
pub const AI: &str = "ai_bots";
const MAX_CACHE_ENTRIES: usize = 100_000;
const MAX_IN_FLIGHT: usize = 256;
const MAX_SYSTEM_DNS_LOOKUPS: usize = 64;
const MAX_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
#[cfg(any(unix, windows))]
static SYSTEM_DNS_LOOKUPS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_SYSTEM_DNS_LOOKUPS)));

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
    dns_enabled: bool,
    dns: Option<Result<TokioResolver, String>>,
    rules: Vec<Rule>,
    ranges: Vec<IpNet>,
    timeout: Duration,
    ttl: Duration,
    cache: Arc<CacheShard>,
    pub published: ranges::Registry,
    budget: CrawlerBudget,
    pub allow_ai_crawlers: bool,
}

type CacheKey = (IpAddr, usize);
type CacheShard = Mutex<CachedShard>;

#[derive(Default)]
struct CachedShard {
    entries: HashMap<CacheKey, Cached>,
    in_flight: HashMap<CacheKey, watch::Sender<Option<Cached>>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Verified,
    Mismatch,
    Unavailable,
}

#[derive(Clone)]
struct Cached {
    outcome: Outcome,
    name: String,
    expiry: Instant,
}

pub enum Claim {
    Verified { name: String, fresh: bool },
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
            || config.cache_ttl > MAX_CACHE_TTL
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
        #[cfg(any(unix, windows))]
        let dns = None;
        #[cfg(not(any(unix, windows)))]
        let dns = if config.verify_dns {
            Some((|| {
                let mut builder = match config.dns_server {
                    None => TokioResolver::builder_tokio().map_err(|error| error.to_string())?,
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
                options.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
                builder.build().map_err(|error| error.to_string())
            })())
        } else {
            None
        };
        let published = ranges::Registry::new(config)?;
        let cache: Arc<CacheShard> = Arc::new(Mutex::default());
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let janitor_cache = cache.clone();
            runtime.spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(10 * 60));
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let now = Instant::now();
                    janitor_cache
                        .lock()
                        .expect("crawler cache")
                        .entries
                        .retain(|_, entry| entry.expiry >= now);
                }
            });
        }
        Ok(Some(Arc::new(Self {
            dns_enabled: config.verify_dns,
            dns,
            rules,
            ranges: config.verified_ranges.clone(),
            timeout,
            ttl: config.cache_ttl,
            cache,
            published,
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

    pub async fn check(&self, ua: &str, ip: IpAddr) -> Claim {
        let ip = ip.to_canonical();
        if crate::client_ip::contains(&self.ranges, ip) {
            return Claim::Verified {
                name: "verified-range".into(),
                fresh: false,
            };
        }
        if !self.dns_enabled {
            return Claim::Unverified {
                fresh: false,
                inconclusive: true,
            };
        }
        let Some(rule_index) = self.rules.iter().position(|rule| rule.ua.is_match(ua)) else {
            return Claim::Unverified {
                fresh: false,
                inconclusive: false,
            };
        };
        let rule = &self.rules[rule_index];
        let key = (ip, rule_index);
        let (leader, mut receiver) = {
            let mut cache = self.cache.lock().expect("crawler cache");
            if let Some(hit) = cache
                .entries
                .get(&key)
                .filter(|hit| hit.expiry > Instant::now())
            {
                return claim(hit.outcome, hit.name.clone(), false);
            }
            if let Some(sender) = cache.in_flight.get(&key) {
                (false, sender.subscribe())
            } else {
                if cache.in_flight.len() >= MAX_IN_FLIGHT {
                    return Claim::Unverified {
                        fresh: false,
                        inconclusive: true,
                    };
                }
                let (sender, receiver) = watch::channel(None);
                cache.in_flight.insert(key, sender);
                (true, receiver)
            }
        };
        if !leader {
            if receiver.wait_for(Option::is_some).await.is_err() {
                return Claim::Unverified {
                    fresh: false,
                    inconclusive: true,
                };
            }
            return Box::pin(self.check(ua, ip)).await;
        }
        let cache = self.cache.clone();
        let dns = self
            .dns
            .as_ref()
            .and_then(|resolver| resolver.as_ref().ok())
            .cloned();
        let rule = rule.clone();
        let timeout = self.timeout;
        let ttl = self.ttl;
        tokio::spawn(async move {
            let outcome = tokio::time::timeout(timeout, Self::confirm(dns.as_ref(), &rule, ip))
                .await
                .unwrap_or(Outcome::Unavailable);
            let ttl = if outcome == Outcome::Unavailable {
                ttl.min(Duration::from_secs(30))
            } else {
                ttl
            };
            let result = Cached {
                outcome,
                name: if outcome == Outcome::Verified {
                    rule.name
                } else {
                    String::new()
                },
                expiry: Instant::now() + ttl,
            };
            let mut cache = cache.lock().expect("crawler cache");
            if cache.entries.len() >= MAX_CACHE_ENTRIES
                && let Some(victim) = cache.entries.keys().next().copied()
            {
                cache.entries.remove(&victim);
            }
            cache.entries.insert(key, result.clone());
            if let Some(sender) = cache.in_flight.remove(&key) {
                sender.send_replace(Some(result));
            }
        });
        if receiver.wait_for(Option::is_some).await.is_err() {
            return Claim::Unverified {
                fresh: false,
                inconclusive: true,
            };
        }
        let result = receiver.borrow().as_ref().expect("crawler result").clone();
        claim(result.outcome, result.name, true)
    }

    async fn confirm(_dns: Option<&TokioResolver>, rule: &Rule, ip: IpAddr) -> Outcome {
        #[cfg(unix)]
        let hosts = match system_reverse_lookup(ip).await {
            Ok(hosts) => hosts,
            Err(outcome) => return outcome,
        };
        #[cfg(windows)]
        let hosts = match system_reverse_lookup(ip).await {
            Ok(hosts) => hosts,
            Err(outcome) => return outcome,
        };
        #[cfg(not(any(unix, windows)))]
        let Some(dns) = _dns else {
            return Outcome::Unavailable;
        };
        #[cfg(not(any(unix, windows)))]
        let hosts = match dns.reverse_lookup(Name::from(ip)).await {
            Ok(records) => records
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::PTR(ptr) => Some(ptr.0.to_utf8()),
                    _ => None,
                })
                .collect(),
            Err(error) => return dns_failure(&error),
        };
        let mut outcome = Outcome::Mismatch;
        for host in hosts {
            if !domain_matches(&host, &rule.domains) {
                continue;
            }
            match tokio::net::lookup_host((host.trim_end_matches('.'), 0)).await {
                Ok(mut confirmed) => {
                    if confirmed.any(|address| ip == address.ip().to_canonical()) {
                        return Outcome::Verified;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => outcome = Outcome::Unavailable,
            }
        }
        outcome
    }
}

#[cfg(unix)]
async fn system_reverse_lookup(ip: IpAddr) -> Result<Vec<String>, Outcome> {
    let permit = SYSTEM_DNS_LOOKUPS
        .clone()
        .try_acquire_owned()
        .map_err(|_| Outcome::Unavailable)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        use std::ptr;

        let mut host = [0 as libc::c_char; 1025];
        let result = match ip {
            IpAddr::V4(address) => {
                let socket = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: 0,
                    sin_addr: libc::in_addr {
                        s_addr: u32::from_ne_bytes(address.octets()),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    libc::getnameinfo(
                        (&socket as *const libc::sockaddr_in).cast(),
                        size_of::<libc::sockaddr_in>() as libc::socklen_t,
                        host.as_mut_ptr(),
                        host.len() as libc::socklen_t,
                        ptr::null_mut(),
                        0,
                        libc::NI_NAMEREQD,
                    )
                }
            }
            IpAddr::V6(address) => {
                let socket = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: address.octets(),
                    },
                    sin6_scope_id: 0,
                };
                unsafe {
                    libc::getnameinfo(
                        (&socket as *const libc::sockaddr_in6).cast(),
                        size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                        host.as_mut_ptr(),
                        host.len() as libc::socklen_t,
                        ptr::null_mut(),
                        0,
                        libc::NI_NAMEREQD,
                    )
                }
            }
        };
        if result != 0 {
            return Err(if result == libc::EAI_AGAIN || result == libc::EAI_SYSTEM {
                Outcome::Unavailable
            } else {
                Outcome::Mismatch
            });
        }
        let host = unsafe { std::ffi::CStr::from_ptr(host.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        Ok(vec![host])
    })
    .await
    .unwrap_or(Err(Outcome::Unavailable))
}

#[cfg(windows)]
async fn system_reverse_lookup(ip: IpAddr) -> Result<Vec<String>, Outcome> {
    let permit = SYSTEM_DNS_LOOKUPS
        .clone()
        .try_acquire_owned()
        .map_err(|_| Outcome::Unavailable)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        use std::ptr;
        use windows_sys::Win32::NetworkManagement::Dns::{
            DNS_QUERY_STANDARD, DNS_RECORDA, DNS_RECORDW, DNS_TYPE_PTR, DnsFree, DnsFreeRecordList,
            DnsQuery_W,
        };
        use windows_sys::Win32::Networking::WinSock::{WSADATA, WSAStartup};

        static WSA_INITIALIZED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let initialized = *WSA_INITIALIZED.get_or_init(|| {
            let mut data = WSADATA::default();
            unsafe { WSAStartup(0x0202, &mut data) == 0 }
        });
        if !initialized {
            return Err(Outcome::Unavailable);
        }

        let query = match ip {
            IpAddr::V4(address) => format!(
                "{}.in-addr.arpa.",
                address
                    .octets()
                    .iter()
                    .rev()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(".")
            ),
            IpAddr::V6(address) => {
                let mut nibbles = Vec::with_capacity(63);
                for byte in address.octets().iter().rev() {
                    nibbles.push(format!("{:x}", byte & 0x0f));
                    nibbles.push(format!("{:x}", byte >> 4));
                }
                format!("{}.ip6.arpa.", nibbles.join("."))
            }
        };
        let query: Vec<u16> = query.encode_utf16().chain(std::iter::once(0)).collect();
        let mut records: *mut DNS_RECORDA = ptr::null_mut();
        let status = unsafe {
            DnsQuery_W(
                query.as_ptr(),
                DNS_TYPE_PTR,
                DNS_QUERY_STANDARD,
                ptr::null_mut(),
                &mut records,
                ptr::null_mut(),
            )
        };
        if status != 0 {
            return Err(if status == 9003 || status == 9501 {
                Outcome::Mismatch
            } else {
                Outcome::Unavailable
            });
        }
        let mut hosts = Vec::new();
        let mut record = records.cast::<DNS_RECORDW>();
        while !record.is_null() {
            let current = unsafe { &*record };
            if current.wType == DNS_TYPE_PTR {
                let name = unsafe { current.Data.PTR.pNameHost };
                if !name.is_null() {
                    let mut length = 0;
                    while unsafe { *name.add(length) } != 0 {
                        length += 1;
                    }
                    let name = unsafe { std::slice::from_raw_parts(name, length) };
                    hosts.push(String::from_utf16_lossy(name));
                }
            }
            record = current.pNext;
        }
        unsafe { DnsFree(records.cast(), DnsFreeRecordList) };
        if hosts.is_empty() {
            Err(Outcome::Mismatch)
        } else {
            Ok(hosts)
        }
    })
    .await
    .unwrap_or(Err(Outcome::Unavailable))
}

fn claim(outcome: Outcome, name: String, fresh: bool) -> Claim {
    match outcome {
        Outcome::Verified => Claim::Verified { name, fresh },
        Outcome::Mismatch => Claim::Mismatch { fresh },
        Outcome::Unavailable => Claim::Unverified {
            fresh,
            inconclusive: true,
        },
    }
}

#[cfg(not(any(unix, windows)))]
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
