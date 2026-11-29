use std::{collections::BTreeMap, net::IpAddr, sync::Arc};

use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tonic::Status;
use waf::{
    client_ip::deserialize_networks,
    module::{self, Hooks, Manifest},
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    #[serde(deserialize_with = "deserialize_networks")]
    allow: Vec<IpNet>,
    #[serde(deserialize_with = "deserialize_networks")]
    block: Vec<IpNet>,
    blocked_user_agents: Option<Vec<String>>,
    block_empty_user_agent: bool,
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
    blocked_user_agents: Vec<Regex>,
    block_empty_user_agent: bool,
}

impl Filter {
    fn new(config: Config) -> Result<Self, String> {
        let blocked_user_agents = config
            .blocked_user_agents
            .unwrap_or_default()
            .iter()
            .map(|pattern| {
                Regex::new(pattern)
                    .map_err(|error| format!("blocked_user_agents {pattern:?}: {error}"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            allow: NetworkIndex::new(config.allow),
            block: NetworkIndex::new(config.block),
            blocked_user_agents,
            block_empty_user_agent: config.block_empty_user_agent,
        })
    }

    fn inspect(&self, input: Value) -> Result<Decision, Status> {
        let request: Request = serde_json::from_value(input)
            .map_err(|_| Status::invalid_argument("invalid IP filter request"))?;
        if self.allow.contains(request.client_ip) {
            return Ok(Decision {
                allowed: true,
                reason: Some("allowlist".into()),
                ..Decision::default()
            });
        }
        let reason = if self.block.contains(request.client_ip) {
            Some("ip-blocklist")
        } else {
            self.user_agent_reason(request.user_agent())
        };
        Ok(Decision {
            allowed: reason.is_none(),
            status: reason.map(|_| 403),
            reason: reason.map(str::to_owned),
        })
    }

    fn user_agent_reason(&self, user_agent: &str) -> Option<&str> {
        if user_agent.is_empty() {
            return self.block_empty_user_agent.then_some("empty-user-agent");
        }
        self.blocked_user_agents
            .iter()
            .find(|pattern| pattern.is_match(user_agent))
            .map(Regex::as_str)
    }
}

#[derive(Deserialize)]
struct Request {
    client_ip: IpAddr,
    header: Option<BTreeMap<String, Option<Vec<String>>>>,
}

impl Request {
    fn user_agent(&self) -> &str {
        self.header
            .iter()
            .flat_map(|headers| headers.iter())
            .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
            .and_then(|(_, values)| values.as_ref()?.first())
            .map_or("", String::as_str)
    }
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
        host.handle("ipfilter.inspect", move |input| {
            let filter = filter.clone();
            async move { filter.inspect(input) }
        })?;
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
