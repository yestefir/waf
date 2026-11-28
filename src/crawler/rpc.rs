use std::{
    borrow::Cow,
    error::Error,
    ffi::OsString,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::json;
use tokio::sync::watch;
use tonic::Status;
use waf::{
    client_ip::deserialize_networks,
    modruntime::parse_duration,
    module::{self, Hooks, Manifest},
};

use super::{
    Claim, Config, Rule, Verifier, ai_crawler, ranges, scraper, search_crawler, social_preview,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    cache_ttl: String,
    dns_timeout: String,
    refresh_interval: String,
    #[serde(default)]
    refresh_ranges: bool,
    dns_server: Option<SocketAddr>,
    #[serde(default = "enabled")]
    verify_dns: bool,
    crawlers: Option<Vec<Rule>>,
    #[serde(default, deserialize_with = "deserialize_networks")]
    verified_ranges: Vec<IpNet>,
    published: Option<Vec<ranges::Spec>>,
}

fn enabled() -> bool {
    true
}

impl Settings {
    fn config(self) -> Result<Config, Box<dyn Error>> {
        let duration = |value: &str| {
            parse_duration(value)
                .filter(|duration| !duration.is_zero())
                .ok_or("invalid crawler duration")
        };
        Ok(Config {
            enabled: true,
            verify_dns: self.verify_dns,
            cache_ttl: duration(&self.cache_ttl)?,
            dns_timeout: duration(&self.dns_timeout)?,
            dns_server: self.dns_server,
            crawlers: self.crawlers.unwrap_or_default(),
            verified_ranges: self.verified_ranges,
            allow_ai_crawlers: false,
            refresh_ranges: self.refresh_ranges,
            refresh_interval: duration(&self.refresh_interval)?,
            published: self.published,
        })
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Request {
    #[serde(deserialize_with = "null_default")]
    ip: String,
    #[serde(deserialize_with = "null_default")]
    user_agent: String,
}

fn null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct DnsReport<'a> {
    pub name: Cow<'a, str>,
    pub verified: bool,
    pub fresh: bool,
    pub inconclusive: bool,
}

impl<'a> From<Claim<'a>> for DnsReport<'a> {
    fn from(claim: Claim<'a>) -> Self {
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
        .map_err(|_| Status::invalid_argument("invalid IP address"))?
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
        host.handle("crawler.verify", move |value| {
            let verifier = inspection.clone();
            async move {
                let request = serde_json::from_value::<Option<Request>>(value)
                    .map_err(|_| Status::invalid_argument("invalid crawler verification request"))?
                    .unwrap_or_default();
                serde_json::to_value(verify(&verifier, &request).await?)
                    .map_err(|_| Status::internal("invalid crawler result"))
            }
        })?;
        Ok(Hooks {
            start: Some(Arc::new(move |host| {
                let verifier = verifier.clone();
                Box::pin(async move {
                    let cancel = host.context();
                    tokio::spawn(async move {
                        let (_sender, stop) = watch::channel(false);
                        tokio::select! {
                            () = cancel.cancelled() => {}
                            () = verifier.published.run(stop) => {}
                        }
                    });
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}
