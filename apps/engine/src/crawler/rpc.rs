use std::{
    borrow::Cow,
    error::Error,
    ffi::OsString,
    net::IpAddr,
    sync::{Arc, Mutex},
};

use ipnet::IpNet;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{IgnoredAny, MapAccess, Visitor},
};
use serde_json::json;
use tokio::sync::watch;
use tonic::Status;
use waf::{
    modruntime::parse_duration,
    module::{self, Hooks, Manifest},
};

use super::{
    Claim, Config, Rule, Verifier, ai_crawler, ranges, scraper, search_crawler, social_preview,
};

#[derive(Deserialize)]
#[serde(default)]
#[serde(deny_unknown_fields)]
struct Settings {
    #[serde(deserialize_with = "super::null_default")]
    cache_ttl: String,
    #[serde(deserialize_with = "super::null_default")]
    dns_timeout: String,
    #[serde(deserialize_with = "super::null_default")]
    refresh_interval: String,
    #[serde(deserialize_with = "super::null_default")]
    refresh_ranges: bool,
    crawlers: Option<Vec<Option<CrawlerSpec>>>,
    #[serde(default)]
    verified_ranges: Option<Vec<String>>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            cache_ttl: String::new(),
            dns_timeout: String::new(),
            refresh_interval: String::new(),
            refresh_ranges: false,
            crawlers: None,
            verified_ranges: None,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CrawlerSpec {
    #[serde(deserialize_with = "super::null_default")]
    name: String,
    #[serde(deserialize_with = "super::null_default")]
    ua: String,
    #[serde(deserialize_with = "super::null_default")]
    domains: Vec<String>,
}

impl Settings {
    fn config(self) -> Result<Config, Box<dyn Error>> {
        let duration = |value: &str| {
            if value.is_empty() {
                Ok(std::time::Duration::ZERO)
            } else {
                parse_duration(value).ok_or("invalid crawler duration")
            }
        };
        let cache_ttl = duration(&self.cache_ttl)?;
        let dns_timeout = duration(&self.dns_timeout)?;
        let refresh_interval = duration(&self.refresh_interval)?;
        if cache_ttl.is_zero() || dns_timeout.is_zero() || refresh_interval.is_zero() {
            return Err("positive TTL, DNS timeout and refresh interval required".into());
        }
        let crawlers = self
            .crawlers
            .unwrap_or_default()
            .into_iter()
            .map(Option::unwrap_or_default)
            .map(|spec| {
                Ok(Rule {
                    name: spec.name,
                    ua: super::compile_go_regex(&spec.ua)?,
                    domains: spec.domains,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let verified_ranges = parse_verified_ranges(
            self.verified_ranges
                .unwrap_or_default()
                .into_iter()
                .map(|range| {
                    if range.contains('/') {
                        range
                    } else {
                        format!("invalid CIDR address: {range}")
                    }
                })
                .collect(),
        )?;
        Ok(Config {
            enabled: true,
            verify_dns: true,
            cache_ttl,
            dns_timeout,
            dns_server: None,
            crawlers,
            verified_ranges,
            allow_ai_crawlers: false,
            refresh_ranges: self.refresh_ranges,
            refresh_interval,
            published: None,
        })
    }
}

fn parse_verified_ranges(values: Vec<String>) -> Result<Vec<IpNet>, String> {
    values
        .iter()
        .map(|value| {
            if !value.contains('/') {
                return Err(format!("invalid CIDR address: {value}"));
            }
            crate::client_ip::parse_networks(std::slice::from_ref(value))
                .map(|mut networks| networks.remove(0))
        })
        .collect()
}

#[derive(Default)]
struct Request {
    ip: String,
    user_agent: String,
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequestVisitor;

        impl<'de> Visitor<'de> for RequestVisitor {
            type Value = Request;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a crawler verification request")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Request::default())
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut request = Request::default();
                while let Some(key) = map.next_key::<String>()? {
                    if waf::module::go_json_field_eq(&key, "ip") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            request.ip = value;
                        }
                    } else if waf::module::go_json_field_eq(&key, "user_agent") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            request.user_agent = value;
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(RequestVisitor)
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct DnsReport<'a> {
    pub name: Cow<'a, str>,
    pub verified: bool,
    pub fresh: bool,
    pub inconclusive: bool,
}

impl<'a> From<Claim> for DnsReport<'a> {
    fn from(claim: Claim) -> Self {
        match claim {
            Claim::Verified { name, fresh } => Self {
                name: name.into(),
                verified: true,
                fresh,
                inconclusive: false,
            },
            Claim::Mismatch { fresh } => Self {
                fresh,
                ..Self::default()
            },
            Claim::Unverified {
                fresh,
                inconclusive,
            } => Self {
                fresh,
                inconclusive,
                ..Self::default()
            },
        }
    }
}

#[derive(Deserialize, Serialize)]
pub(crate) struct CheckResult<'a> {
    pub dns: DnsReport<'a>,
    pub ranges: ranges::Report<'a>,
    pub claims_crawler: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ai_bot: Option<Cow<'a, str>>,
    pub is_ai_bot: bool,
    pub is_seo_bot: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scraper: Option<Cow<'a, str>>,
    pub is_scraper: bool,
    pub social_preview: bool,
}

async fn verify<'a>(
    verifier: &'a Verifier,
    request: &'a Request,
) -> Result<CheckResult<'a>, Status> {
    let ua = &request.user_agent;
    let ip = request
        .ip
        .parse::<IpAddr>()
        .map_err(|_| Status::unknown("invalid IP address"))?
        .to_canonical();
    let ai = ai_crawler(ua);
    let scrape = scraper(ua);
    Ok(CheckResult {
        dns: verifier.check(ua, ip).await.into(),
        ranges: verifier.published.report(ua, ip),
        claims_crawler: verifier.rules.iter().any(|rule| rule.ua.is_match(ua)),
        ai_bot: ai.map(Into::into),
        is_ai_bot: ai.is_some(),
        is_seo_bot: search_crawler(ua),
        scraper: scrape.map(Into::into),
        is_scraper: scrape.is_some(),
        social_preview: social_preview(ua),
    })
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("crawler", "1.1.0");
    manifest.description =
        "DNS crawler verification, published bot ranges and agent classification".into();
    manifest.capabilities = vec!["crawler.verify".into()];
    manifest.requirements = Some(json!({
        "module": "crawler", "name": "Bot & Crawler Verification", "provides": manifest.capabilities,
        "description": "DNS crawler verification, published bot IP ranges and search engine crawler bypass",
        "dependencies": [], "consumers": ["rule-engine", "ip-filter", "proxy"],
    }));
    module::run_with_args(manifest, args, |host| {
        let settings: Settings = module::load_config(host.directory())?;
        let config = settings.config()?;
        let verifier = Verifier::open(&config, None)?.ok_or("crawler unavailable")?;
        let inspection = verifier.clone();
        let refresh_ranges = config.refresh_ranges;
        host.handle_raw_with_context_presence("crawler.verify", move |context, input, payload_present| {
            let verifier = inspection.clone();
            async move {
                if context
                    .deadline()
                    .is_some_and(|deadline| deadline <= std::time::Instant::now())
                {
                    return Err(Status::deadline_exceeded("context deadline exceeded"));
                }
                if context.is_cancelled() {
                    return Err(Status::cancelled("context canceled"));
                }
                if !payload_present {
                    return Err(Status::unknown("unexpected end of JSON input"));
                }
                let request = serde_json::from_str::<Option<Request>>(input.get())
                    .map_err(|error| Status::unknown(error.to_string()))?
                    .unwrap_or_default();
                serde_json::to_value(verify(&verifier, &request).await?)
                    .map_err(|_| Status::internal("invalid crawler result"))
            }
        })?;
        let refresh_task = Arc::new(Mutex::new(None::<tokio::task::JoinHandle<()>>));
        let start_task = refresh_task.clone();
        let stop_task = refresh_task.clone();
        Ok(Hooks {
            start: Some(Arc::new(move |host| {
                let verifier = verifier.clone();
                let task = refresh_ranges.then(|| {
                    tokio::spawn(async move {
                        let cancel = host.context();
                        let (_sender, stop) = watch::channel(false);
                        tokio::select! {
                            () = cancel.cancelled() => {}
                            () = verifier.published.run(stop) => {}
                        }
                    })
                });
                *start_task.lock().expect("crawler refresh task") = task;
                Box::pin(async move {
                    Ok(())
                })
            })),
            stop_with_context: Some(Arc::new(move |_host, context| {
                let task = stop_task.lock().expect("crawler refresh task").take();
                Box::pin(async move {
                    if let Some(task) = task {
                        tokio::select! {
                            result = task => result.map_err(|_| Status::internal("crawler range refresh failed"))?,
                            () = context.cancelled() => {
                                return Err(if context.deadline().is_some_and(|deadline| deadline <= std::time::Instant::now()) {
                                    Status::deadline_exceeded("context deadline exceeded")
                                } else {
                                    Status::cancelled("context canceled")
                                });
                            }
                        }
                    }
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}
