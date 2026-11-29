use std::{fmt, net::IpAddr, sync::Arc, time::Instant};

use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Deserializer, Serialize, de::Visitor};
use serde_json::{json, value::RawValue};
use tonic::Status;
use waf::{
    client_ip::parse_networks,
    module::{self, CallContext, Hooks, Manifest, Request},
    rules::{GO_REGEX_NEST_LIMIT, GO_REGEX_SIZE_LIMIT, go_regex_error, go_regex_pattern},
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    #[serde(deserialize_with = "waf::module::deserialize_go_string_vec")]
    allow: Vec<String>,
    #[serde(deserialize_with = "waf::module::deserialize_go_string_vec")]
    block: Vec<String>,
    #[serde(deserialize_with = "waf::module::deserialize_go_optional_string_vec")]
    blocked_user_agents: Option<Vec<String>>,
    #[serde(deserialize_with = "deserialize_go_bool")]
    block_empty_user_agent: bool,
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
    blocked_user_agents: Vec<(String, Regex)>,
    block_empty_user_agent: bool,
}

impl Filter {
    fn new(config: Config) -> Result<Self, String> {
        let allow =
            parse_networks(&config.allow).map_err(|error| format!("ip_filter.allow: {error}"))?;
        let block =
            parse_networks(&config.block).map_err(|error| format!("ip_filter.block: {error}"))?;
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
            blocked_user_agents,
            block_empty_user_agent: config.block_empty_user_agent,
        })
    }

    fn inspect(&self, input: Box<RawValue>, context: CallContext) -> Result<Decision, Status> {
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
    manifest.requirements = Some(json!({
        "module": "ip-filter",
        "name": "IP Filter",
        "description": "IP allowlists, blocklists, CIDR ranges and user-agent policy enforcement",
        "provides": manifest.capabilities,
        "dependencies": [],
        "emits": ["request.blocked"],
        "consumers": ["proxy", "rule-engine"],
    }));
    module::run_and_exit(module::run(manifest, |host| {
        let filter = Arc::new(Filter::new(module::load_config(host.directory())?)?);
        host.handle_raw_with_context_presence(
            "ipfilter.inspect",
            move |context, input, payload_present| {
                let filter = filter.clone();
                async move {
                    if !payload_present {
                        return Err(Status::unknown("unexpected end of JSON input"));
                    }
                    filter.inspect(input, context)
                }
            },
        )?;
        Ok(Hooks::default())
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
