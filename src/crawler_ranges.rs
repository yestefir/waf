use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use ipnet::IpNet;
use regex::Regex;
use reqwest::{Client, Url};
use serde::{
    Deserialize, Serialize,
    de::{IgnoredAny, MapAccess, Visitor},
};
use tokio::sync::watch;

use super::Config;

const MAX_BYTES: usize = 4 << 20;
const MAX_PREFIXES: usize = 50_000;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    name: String,
    #[serde(deserialize_with = "super::regex_from_str")]
    ua: Regex,
    sources: Vec<Source>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    #[serde(deserialize_with = "url_from_str")]
    url: Url,
    format: Format,
}

fn url_from_str<'de, D: serde::Deserializer<'de>>(decoder: D) -> Result<Url, D::Error> {
    Url::parse(&String::deserialize(decoder)?).map_err(serde::de::Error::custom)
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Format {
    Prefixes,
    CidrText,
    Ripestat,
}

struct Provider {
    spec: Spec,
    network: ArcSwap<Network>,
}

struct Network {
    prefixes: Vec<IpNet>,
    fetched: Option<Instant>,
}

pub struct Registry {
    client: Client,
    providers: Vec<Provider>,
    refresh: Option<Duration>,
}

pub(super) enum Finding {
    Verified,
    Impostor,
    Unverified,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Report<'a> {
    pub name: std::borrow::Cow<'a, str>,
    pub known: bool,
    pub verified: bool,
    pub fresh: bool,
}

impl Registry {
    pub(super) fn finding(&self, ua: &str, ip: IpAddr) -> Finding {
        let report = self.report(ua, ip);
        if report.verified && report.fresh {
            Finding::Verified
        } else if report.fresh {
            Finding::Impostor
        } else {
            Finding::Unverified
        }
    }

    pub(super) fn report(&self, ua: &str, ip: IpAddr) -> Report<'_> {
        if ua.is_empty() {
            return Report::default();
        }
        let ip = ip.to_canonical();
        let Some(provider) = self
            .providers
            .iter()
            .find(|provider| provider.spec.ua.is_match(ua))
        else {
            return Report::default();
        };
        let network = provider.network.load();
        Report {
            name: provider.spec.name.as_str().into(),
            known: true,
            verified: crate::client_ip::contains(&network.prefixes, ip),
            fresh: network
                .fetched
                .is_some_and(|fetched| fetched.elapsed() < Duration::from_secs(48 * 3600)),
        }
    }

    pub(super) fn new(config: &Config) -> Result<Self, Box<dyn std::error::Error>> {
        let snapshot: HashMap<String, Vec<String>> = if config.published.is_none() {
            serde_json::from_str(include_str!("crawler_ranges_snapshot.json"))?
        } else {
            HashMap::new()
        };
        let specs = config.published.clone().unwrap_or_else(default_specs);
        let mut providers = Vec::new();
        for spec in specs {
            if spec.name.is_empty()
                || spec.sources.is_empty()
                || spec.sources.iter().any(|source| !valid_url(&source.url))
            {
                return Err("invalid crawler published range source".into());
            }
            let prefixes = snapshot
                .get(&spec.name)
                .into_iter()
                .flatten()
                .filter_map(|prefix| parse_prefix(prefix))
                .collect();
            providers.push(Provider {
                spec,
                network: ArcSwap::from_pointee(Network {
                    prefixes,
                    fetched: None,
                }),
            });
        }
        let client = Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::limited(10))
            .user_agent("waf-botranges/1.0")
            .build()?;
        Ok(Self {
            client,
            providers,
            refresh: config.refresh_ranges.then_some(config.refresh_interval),
        })
    }

    pub fn impostor(&self, ua: &str, ip: IpAddr) -> bool {
        matches!(self.finding(ua, ip), Finding::Impostor)
    }

    pub async fn run(&self, mut stop: watch::Receiver<bool>) {
        let Some(interval) = self.refresh else { return };
        if self.providers.is_empty() {
            return;
        }
        for provider in &self.providers {
            tokio::select! {
                biased;
                _ = stop.wait_for(|stop| *stop) => return,
                () = self.refresh_provider(provider) => {}
            }
        }
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = stop.wait_for(|stop| *stop) => return,
                _ = tick.tick() => {}
            }
            for provider in &self.providers {
                tokio::select! {
                    biased;
                    _ = stop.wait_for(|stop| *stop) => return,
                    () = self.refresh_provider(provider) => {}
                }
            }
        }
    }

    async fn refresh_provider(&self, provider: &Provider) {
        let mut prefixes = Vec::new();
        for source in &provider.spec.sources {
            let Ok(mut fetched) = self.fetch(source).await else {
                tracing::debug!(provider = %provider.spec.name, "crawler range refresh failed");
                return;
            };
            prefixes.append(&mut fetched);
        }
        provider.network.store(std::sync::Arc::new(Network {
            prefixes,
            fetched: Some(Instant::now()),
        }));
    }

    async fn fetch(&self, source: &Source) -> Result<Vec<IpNet>, &'static str> {
        let mut response = self
            .client
            .get(source.url.clone())
            .header("Accept", "application/json, text/plain")
            .send()
            .await
            .map_err(|_| "crawler ranges unavailable")?;
        if response.status() != reqwest::StatusCode::OK {
            return Err("crawler range source rejected request");
        }
        let mut data = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "crawler ranges could not be read")?
        {
            if data.len() + chunk.len() > MAX_BYTES {
                return Err("crawler range source exceeds size limit");
            }
            data.extend_from_slice(&chunk);
        }
        parse_source(&data, source.format)
    }
}

fn valid_url(url: &Url) -> bool {
    url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https"
            || url.scheme() == "http"
                && matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost")))
}

fn parse_source(data: &[u8], format: Format) -> Result<Vec<IpNet>, &'static str> {
    #[derive(Default)]
    struct PrefixList {
        prefixes: Option<Vec<Prefix>>,
    }
    #[derive(Default)]
    struct Prefix {
        ipv4_prefix: Option<String>,
        ipv6_prefix: Option<String>,
    }
    #[derive(Default)]
    struct Ripe {
        status: Option<String>,
        data: Option<RipeData>,
    }
    #[derive(Default)]
    struct RipeData {
        prefixes: Option<Vec<RipePrefix>>,
        prefixes_seen: bool,
    }
    #[derive(Default)]
    struct RipePrefix {
        prefix: Option<String>,
    }

    macro_rules! go_null_field {
        (keep, $field:expr) => {};
        (clear, $field:expr) => {
            $field = None;
        };
    }

    macro_rules! go_json_fields {
        ($type:ty { $($field:ident: $value:ty => $json_name:literal => $null:ident),+ $(,)? }) => {
            impl<'de> Deserialize<'de> for $type {
                fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
                where
                    D: serde::Deserializer<'de>,
                {
                    struct FieldsVisitor;

                    impl<'de> Visitor<'de> for FieldsVisitor {
                        type Value = $type;

                        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                            formatter.write_str("an object")
                        }

                        fn visit_unit<E>(self) -> Result<Self::Value, E>
                        where
                            E: serde::de::Error,
                        {
                            Ok(<$type>::default())
                        }

                        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                        where
                            A: MapAccess<'de>,
                        {
                            let mut value = <$type>::default();
                            while let Some(key) = map.next_key::<String>()? {
                                let field = [$($json_name),+]
                                    .into_iter()
                                    .find(|field| waf::module::go_json_field_eq(&key, field));
                                match field {
                                    $(Some($json_name) => {
                                        if let Some(field) = map.next_value::<Option<$value>>()? {
                                            value.$field = Some(field);
                                        } else {
                                            go_null_field!($null, value.$field);
                                        }
                                    },)+
                                    _ => { map.next_value::<IgnoredAny>()?; }
                                }
                            }
                            Ok(value)
                        }
                    }

                    deserializer.deserialize_any(FieldsVisitor)
                }
            }
        };
    }

    go_json_fields!(PrefixList { prefixes: Vec<Prefix> => "prefixes" => clear });
    go_json_fields!(Prefix {
        ipv4_prefix: String => "ipv4prefix" => keep,
        ipv6_prefix: String => "ipv6prefix" => keep
    });
    go_json_fields!(RipePrefix { prefix: String => "prefix" => keep });

    impl<'de> Deserialize<'de> for RipeData {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct RipeDataVisitor;

            impl<'de> Visitor<'de> for RipeDataVisitor {
                type Value = RipeData;

                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("a RIPE data object")
                }

                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(RipeData::default())
                }

                fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                where
                    A: MapAccess<'de>,
                {
                    let mut value = RipeData::default();
                    while let Some(key) = map.next_key::<String>()? {
                        if waf::module::go_json_field_eq(&key, "prefixes") {
                            value.prefixes = map.next_value()?;
                            value.prefixes_seen = true;
                        } else {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                    Ok(value)
                }
            }

            deserializer.deserialize_any(RipeDataVisitor)
        }
    }

    impl<'de> Deserialize<'de> for Ripe {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            struct RipeVisitor;

            impl<'de> Visitor<'de> for RipeVisitor {
                type Value = Ripe;

                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("a RIPE response object")
                }

                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(Ripe::default())
                }

                fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                where
                    A: MapAccess<'de>,
                {
                    let mut value = Ripe::default();
                    while let Some(key) = map.next_key::<String>()? {
                        if waf::module::go_json_field_eq(&key, "status") {
                            if let Some(status) = map.next_value::<Option<String>>()? {
                                value.status = Some(status);
                            }
                        } else if waf::module::go_json_field_eq(&key, "data") {
                            if let Some(incoming) = map.next_value::<Option<RipeData>>()? {
                                if let Some(existing) = &mut value.data {
                                    if incoming.prefixes_seen {
                                        existing.prefixes = incoming.prefixes;
                                        existing.prefixes_seen = true;
                                    }
                                } else {
                                    value.data = Some(incoming);
                                }
                            }
                        } else {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                    Ok(value)
                }
            }

            deserializer.deserialize_any(RipeVisitor)
        }
    }

    let invalid = "invalid crawler range document";
    let cidrs: Vec<String> = match format {
        Format::Prefixes => serde_json::from_slice::<PrefixList>(data)
            .map_err(|_| invalid)?
            .prefixes
            .unwrap_or_default()
            .into_iter()
            .flat_map(|entry| [entry.ipv4_prefix, entry.ipv6_prefix])
            .flatten()
            .filter(|prefix| !prefix.is_empty())
            .collect(),
        Format::CidrText => std::str::from_utf8(data)
            .map_err(|_| invalid)?
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_owned)
            .collect(),
        Format::Ripestat => {
            let response: Ripe = serde_json::from_slice(data).map_err(|_| invalid)?;
            if response.status.as_deref().unwrap_or_default() != "ok" {
                return Err(invalid);
            }
            response
                .data
                .and_then(|data| data.prefixes)
                .unwrap_or_default()
                .into_iter()
                .map(|entry| entry.prefix.unwrap_or_default())
                .collect()
        }
    };
    if cidrs.is_empty() || cidrs.len() > MAX_PREFIXES {
        return Err("invalid crawler prefix count");
    }
    cidrs
        .iter()
        .map(|value| parse_prefix(value).ok_or("invalid crawler prefix"))
        .collect()
}

fn parse_prefix(raw: &str) -> Option<IpNet> {
    let raw = raw.trim();
    let prefix = raw
        .parse::<IpNet>()
        .or_else(|_| raw.parse::<IpAddr>().map(IpNet::from))
        .ok()?
        .trunc();
    let valid = match prefix {
        IpNet::V4(net) => {
            let ip = net.network();
            net.prefix_len() >= 8
                && !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_multicast()
                && !ip.is_unspecified()
                && !ip.is_broadcast()
        }
        IpNet::V6(net) => {
            let ip = net.network();
            net.prefix_len() >= 19
                && ip.to_ipv4_mapped().is_none()
                && !ip.is_unique_local()
                && !ip.is_unicast_link_local()
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
        }
    };
    valid.then_some(prefix)
}

fn default_specs() -> Vec<Spec> {
    use Format::{CidrText, Prefixes, Ripestat};
    [
        (
            "OAI-SearchBot",
            "(?i)oai-searchbot",
            "https://openai.com/searchbot.json",
            Prefixes,
        ),
        (
            "ChatGPT-User",
            "(?i)chatgpt-user",
            "https://openai.com/chatgpt-user.json",
            Prefixes,
        ),
        (
            "Claude",
            "(?i)claude-searchbot|claude-user|claude-web|claudebot",
            "https://claude.com/crawling/bots.json",
            Prefixes,
        ),
        (
            "PerplexityBot",
            "(?i)perplexitybot",
            "https://www.perplexity.com/perplexitybot.json",
            Prefixes,
        ),
        (
            "Perplexity-User",
            "(?i)perplexity-user",
            "https://www.perplexity.com/perplexity-user.json",
            Prefixes,
        ),
        (
            "DuckAssistBot",
            "(?i)duckassistbot",
            "https://duckduckgo.com/duckassistbot.json",
            Prefixes,
        ),
        (
            "MistralAI-User",
            "(?i)mistralai-user",
            "https://mistral.ai/mistralai-user-ips.json",
            Prefixes,
        ),
        (
            "TelegramBot",
            "(?i)telegrambot",
            "https://core.telegram.org/resources/cidr.txt",
            CidrText,
        ),
        (
            "Meta",
            "(?i)facebookexternalhit|facebot",
            "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS32934",
            Ripestat,
        ),
        (
            "Twitterbot",
            "(?i)twitterbot",
            "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS13414",
            Ripestat,
        ),
        (
            "LinkedInBot",
            "(?i)linkedinbot",
            "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS14413",
            Ripestat,
        ),
    ]
    .into_iter()
    .map(|(name, ua, url, format)| Spec {
        name: name.into(),
        ua: Regex::new(ua).expect("valid crawler range matcher"),
        sources: vec![Source {
            url: url.parse().expect("valid crawler range URL"),
            format,
        }],
    })
    .collect()
}
