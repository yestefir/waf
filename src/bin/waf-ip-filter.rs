use std::{
    collections::HashSet,
    fmt,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Deserializer, Serialize, de::Visitor};
use serde_json::{Value, json, value::RawValue};
use tokio::sync::OnceCell;
use tonic::Status;
use waf::{
    client_ip::parse_networks,
    module::{self, CallContext, Client, Hooks, Manifest, Request},
    rules::{GO_REGEX_NEST_LIMIT, GO_REGEX_SIZE_LIMIT, go_regex_error, go_regex_pattern},
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    #[serde(deserialize_with = "waf::module::deserialize_go_string_vec")]
    allow: Vec<String>,
    #[serde(deserialize_with = "waf::module::deserialize_go_string_vec")]
    block: Vec<String>,
    #[serde(deserialize_with = "waf::module::deserialize_go_string_vec")]
    blocked_countries: Vec<String>,
    #[serde(deserialize_with = "deserialize_go_u32_vec")]
    blocked_asns: Vec<u32>,
    #[serde(deserialize_with = "deserialize_go_bool")]
    block_hosting: bool,
    #[serde(deserialize_with = "waf::module::deserialize_go_optional_string_vec")]
    blocked_user_agents: Option<Vec<String>>,
    #[serde(deserialize_with = "deserialize_go_bool")]
    block_empty_user_agent: bool,
}

fn deserialize_go_u32_vec<'de, D>(deserializer: D) -> Result<Vec<u32>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<Vec<u32>>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_go_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    struct GoBoolVisitor;

    impl<'de> Visitor<'de> for GoBoolVisitor {
        type Value = bool;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a Go YAML boolean value")
        }

        fn visit_bool<E>(self, value: bool) -> Result<bool, E> {
            Ok(value)
        }

        fn visit_unit<E>(self) -> Result<bool, E> {
            Ok(false)
        }

        fn visit_str<E>(self, value: &str) -> Result<bool, E>
        where
            E: serde::de::Error,
        {
            match value {
                "y" | "Y" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" => Ok(true),
                "n" | "N" | "no" | "No" | "NO" | "off" | "Off" | "OFF" => Ok(false),
                _ => Err(E::custom("invalid Go YAML boolean value")),
            }
        }
    }

    deserializer.deserialize_any(GoBoolVisitor)
}

struct NetworkIndex(Vec<(u128, u128)>);

impl NetworkIndex {
    fn new(networks: Vec<IpNet>) -> Self {
        let mut ranges: Vec<_> = networks
            .into_iter()
            .map(|net| (ip_bits(net.network()), ip_bits(net.broadcast())))
            .collect();
        ranges.sort_unstable();
        let mut merged: Vec<(u128, u128)> = Vec::new();
        for (start, end) in ranges {
            if let Some(last) = merged.last_mut()
                && start <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        Self(merged)
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip_bits(ip);
        let index = self.0.partition_point(|(start, _)| *start <= ip);
        index > 0 && ip <= self.0[index - 1].1
    }
}

fn ip_bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().to_bits(),
        IpAddr::V6(ip) => ip.to_bits(),
    }
}

struct Filter {
    allow: NetworkIndex,
    block: NetworkIndex,
    blocked_countries: HashSet<String>,
    blocked_asns: HashSet<u32>,
    block_hosting: bool,
    geoip: Arc<OnceCell<Client>>,
    blocked_user_agents: Vec<(String, Regex)>,
    block_empty_user_agent: bool,
}

impl Filter {
    fn new(config: Config, geoip: Arc<OnceCell<Client>>) -> Result<Self, String> {
        let allow =
            parse_networks(&config.allow).map_err(|error| format!("ip_filter.allow: {error}"))?;
        let block =
            parse_networks(&config.block).map_err(|error| format!("ip_filter.block: {error}"))?;
        let blocked_countries = config
            .blocked_countries
            .iter()
            .map(|country| {
                let country = country.trim().to_ascii_uppercase();
                if country.len() != 2 || !country.bytes().all(|byte| byte.is_ascii_uppercase()) {
                    return Err(format!(
                        "ip_filter.blocked_countries contains invalid country code {:?}",
                        country
                    ));
                }
                Ok(country)
            })
            .collect::<Result<HashSet<_>, _>>()?;
        if config.blocked_asns.contains(&0) {
            return Err("ip_filter.blocked_asns must contain positive AS numbers".into());
        }
        let blocked_user_agents = config
            .blocked_user_agents
            .unwrap_or_default()
            .iter()
            .map(|pattern| {
                RegexBuilder::new(&go_regex_pattern(pattern))
                    .octal(true)
                    .size_limit(GO_REGEX_SIZE_LIMIT)
                    .nest_limit(GO_REGEX_NEST_LIMIT)
                    .build()
                    .map(|regex| (pattern.clone(), regex))
                    .map_err(|error| {
                        format!(
                            "blocked_user_agents {}: {}",
                            go_quote(pattern),
                            go_regex_error(pattern, error)
                        )
                    })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            allow: NetworkIndex::new(allow),
            block: NetworkIndex::new(block),
            blocked_countries,
            blocked_asns: config.blocked_asns.into_iter().collect(),
            block_hosting: config.block_hosting,
            geoip,
            blocked_user_agents,
            block_empty_user_agent: config.block_empty_user_agent,
        })
    }

    async fn inspect(
        &self,
        input: Box<RawValue>,
        context: CallContext,
    ) -> Result<Decision, Status> {
        let request = serde_json::from_str::<Option<Request>>(input.get())
            .map_err(|error| Status::unknown(error.to_string()))?
            .unwrap_or_default();
        let ip = request
            .client_ip
            .parse::<IpAddr>()
            .map(|ip| ip.to_canonical())
            .map_err(|_| Status::unknown("valid resolved client_ip is required"))?;
        if self.allow.contains(ip) {
            return Ok(Decision {
                allowed: true,
                reason: Some("allowlist".into()),
                ..Decision::default()
            });
        }
        let user_agent = request
            .header
            .get("User-Agent")
            .and_then(Option::as_ref)
            .and_then(|values| values.first())
            .map_or("", String::as_str);
        let reason = if self.block.contains(ip) {
            Some("ip-blocklist")
        } else {
            self.user_agent_reason(user_agent)
        };
        if let Some(reason) = reason {
            return Ok(Decision {
                allowed: false,
                status: Some(403),
                reason: Some(reason.into()),
            });
        }
        if context.is_cancelled() {
            return Err(
                if context
                    .deadline()
                    .is_some_and(|deadline| deadline <= Instant::now())
                {
                    Status::deadline_exceeded("context deadline exceeded")
                } else {
                    Status::cancelled("context canceled")
                },
            );
        }
        if !self.blocked_countries.is_empty() || !self.blocked_asns.is_empty() || self.block_hosting
        {
            let geoip = self
                .geoip
                .get()
                .ok_or_else(|| Status::unavailable("GeoIP country policy unavailable"))?;
            let lookup: GeoLookup = geoip
                .call_with_context_timeout(
                    &context,
                    "geo.lookup",
                    json!({"ip": ip}),
                    Duration::from_secs(2),
                )
                .await?;
            if !self.blocked_countries.is_empty() {
                let country = lookup
                    .info
                    .cc
                    .as_deref()
                    .map(str::to_ascii_uppercase)
                    .filter(|country| {
                        country.len() == 2 && country.bytes().all(|byte| byte.is_ascii_uppercase())
                    })
                    .ok_or_else(|| Status::unavailable("GeoIP country unavailable"))?;
                if self.blocked_countries.contains(&country) {
                    return Ok(Decision {
                        allowed: false,
                        status: Some(403),
                        reason: Some("country-blocklist".into()),
                    });
                }
            }
            if !self.blocked_asns.is_empty() {
                let asn = lookup
                    .info
                    .asn
                    .filter(|asn| *asn > 0)
                    .ok_or_else(|| Status::unavailable("GeoIP ASN unavailable"))?;
                if self.blocked_asns.contains(&asn) {
                    return Ok(Decision {
                        allowed: false,
                        status: Some(403),
                        reason: Some("asn-blocklist".into()),
                    });
                }
            }
            if self.block_hosting {
                match lookup.info.net.as_deref() {
                    Some("hosting") => {
                        return Ok(Decision {
                            allowed: false,
                            status: Some(403),
                            reason: Some("hosting-network".into()),
                        });
                    }
                    Some("unknown") => {
                        return Err(Status::unavailable("GeoIP network type unavailable"));
                    }
                    _ => return Err(Status::unavailable("GeoIP network type unavailable")),
                }
            }
        }
        Ok(Decision {
            allowed: true,
            ..Decision::default()
        })
    }

    fn user_agent_reason(&self, user_agent: &str) -> Option<&str> {
        if user_agent.is_empty() {
            return self.block_empty_user_agent.then_some("empty-user-agent");
        }
        self.blocked_user_agents
            .iter()
            .find(|(_, pattern)| pattern.is_match(user_agent))
            .map(|(pattern, _)| pattern.as_str())
    }
}

#[derive(Deserialize)]
struct GeoLookup {
    #[serde(default)]
    info: GeoInfo,
}

#[derive(Default, Deserialize)]
struct GeoInfo {
    cc: Option<String>,
    asn: Option<u32>,
    net: Option<String>,
}

fn go_quote(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '\u{7}' => quoted.push_str("\\a"),
            '\u{8}' => quoted.push_str("\\b"),
            '\u{c}' => quoted.push_str("\\f"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            '\u{b}' => quoted.push_str("\\v"),
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            character
                if character.is_ascii() && !character.is_ascii_graphic() && character != ' ' =>
            {
                use std::fmt::Write;
                write!(quoted, "\\x{:02x}", character as u32).unwrap();
            }
            character if character.is_control() => {
                use std::fmt::Write;
                if character as u32 <= 0xffff {
                    write!(quoted, "\\u{:04x}", character as u32).unwrap();
                } else {
                    write!(quoted, "\\U{:08x}", character as u32).unwrap();
                }
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

#[derive(Default, Serialize)]
struct Decision {
    allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let mut manifest = Manifest::new("ip-filter", "1.0.0");
    manifest.capabilities = vec!["ipfilter.inspect".into()];
    manifest.optional.insert("geoip".into(), "^1.0.0".into());
    manifest.requirements = Some(json!({
        "module": "ip-filter",
        "name": "IP Filter",
        "description": "IP, country and user-agent policy enforcement",
        "provides": manifest.capabilities,
        "dependencies": [{
            "module": "geoip", "required": false, "version": "^1.0.0", "active_when_missing": true,
            "fallback_behavior": "country_policy_disabled", "capabilities_used": ["geo.lookup"],
            "description": "Optional GeoIP. Required when blocked_countries is configured.",
        }],
        "emits": ["request.blocked"],
        "consumers": ["proxy", "rule-engine"],
    }));
    module::run_and_exit(module::run(manifest, |host| {
        let config: Config = module::load_config(host.directory())?;
        let requires_geoip = !config.blocked_countries.is_empty()
            || !config.blocked_asns.is_empty()
            || config.block_hosting;
        let geoip = Arc::new(OnceCell::new());
        let filter = Arc::new(Filter::new(config, geoip.clone())?);
        host.handle_raw_with_context_presence(
            "ipfilter.inspect",
            move |context, input, payload_present| {
                let filter = filter.clone();
                async move {
                    if !payload_present {
                        return Err(Status::unknown("unexpected end of JSON input"));
                    }
                    filter.inspect(input, context).await
                }
            },
        )?;
        let preflight_geoip = geoip.clone();
        Ok(Hooks {
            preflight: Some(Arc::new(move |host| {
                let geoip = preflight_geoip.clone();
                Box::pin(async move {
                    if !requires_geoip {
                        return Ok(());
                    }
                    let client = host.optional_service("geoip")?.ok_or_else(|| {
                        Status::failed_precondition("country policy requires the geoip module")
                    })?;
                    let status: Value = client
                        .call_with_timeout("geo.status", (), Duration::from_secs(5))
                        .await?;
                    if status["enabled"] != true {
                        return Err(Status::failed_precondition(
                            "country policy requires an enabled GeoIP resolver",
                        ));
                    }
                    geoip
                        .set(client)
                        .map_err(|_| Status::internal("GeoIP dependency already initialized"))?;
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    }))
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn searches_merged_networks_through_the_last_ipv6_address() {
        let index = NetworkIndex::new(
            ["192.0.2.0/25", "192.0.2.128/25", "ffff:ffff:ffff:ffff::/64"]
                .iter()
                .map(|net| net.parse().unwrap())
                .collect(),
        );
        assert_eq!(index.0.len(), 2);
        for ip in [
            "192.0.2.255",
            "::ffff:192.0.2.1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(index.contains(ip.parse().unwrap()));
        }
        assert!(!index.contains("192.0.3.0".parse().unwrap()));
    }
}
