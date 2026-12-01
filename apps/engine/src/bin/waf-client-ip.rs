use std::{collections::BTreeMap, fmt, net::IpAddr, sync::Arc, time::Instant};

use ipnet::IpNet;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{IgnoredAny, MapAccess, Visitor},
};
use serde_json::{json, value::RawValue};
use tonic::Status;
use waf::{
    client_ip::{Resolver, deserialize_networks},
    module::{self, Hooks, Manifest},
};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    #[serde(deserialize_with = "deserialize_networks")]
    trusted_proxies: Vec<IpNet>,
    #[serde(deserialize_with = "deserialize_networks")]
    cloudflare_proxies: Vec<IpNet>,
}

struct Resolve {
    remote_addr: String,
    header: Option<BTreeMap<String, Option<Vec<Option<String>>>>>,
}

impl<'de> Deserialize<'de> for Resolve {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ResolveVisitor;

        impl<'de> Visitor<'de> for ResolveVisitor {
            type Value = Resolve;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a client IP request object")
            }

            fn visit_unit<E>(self) -> Result<Resolve, E>
            where
                E: serde::de::Error,
            {
                Ok(Resolve {
                    remote_addr: String::new(),
                    header: None,
                })
            }

            fn visit_map<A>(self, mut map: A) -> Result<Resolve, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut request = Resolve {
                    remote_addr: String::new(),
                    header: None,
                };
                while let Some(key) = map.next_key::<String>()? {
                    if waf::module::go_json_field_eq(&key, "remote_addr") {
                        let raw = map.next_value::<Box<RawValue>>()?;
                        if raw.get().trim() != "null" {
                            request.remote_addr = serde_json::from_str(raw.get())
                                .map_err(serde::de::Error::custom)?;
                        }
                    } else if waf::module::go_json_field_eq(&key, "header") {
                        let raw = map.next_value::<Box<RawValue>>()?;
                        if raw.get().trim() == "null" {
                            request.header = None;
                        } else {
                            let fields = serde_json::from_str::<
                                BTreeMap<String, Option<Vec<Option<String>>>>,
                            >(raw.get())
                            .map_err(serde::de::Error::custom)?;
                            request
                                .header
                                .get_or_insert_with(BTreeMap::new)
                                .extend(fields);
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(ResolveVisitor)
    }
}

#[derive(Serialize)]
struct Resolved {
    ip: IpAddr,
    trusted_peer: bool,
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let mut manifest = Manifest::new("client-ip", "1.0.0");
    manifest.description = "Trusted forwarding-chain and client IP resolution".into();
    manifest.capabilities.push("client-ip.resolve".into());
    manifest.requirements = Some(json!({
        "module": "client-ip", "name": "Client IP Resolution", "provides": ["client-ip.resolve"],
        "dependencies": [], "consumers": ["proxy", "rule-engine", "ip-filter", "rate-limit"],
    }));
    module::run_and_exit(module::run(manifest, |host| {
        let config: Config = module::load_config(host.directory())?;
        let resolver = Arc::new(Resolver::new(
            &config.trusted_proxies,
            &config.cloudflare_proxies,
        ));
        host.handle_raw_with_context_presence(
            "client-ip.resolve",
            move |context, value, payload_present| {
                let resolver = resolver.clone();
                async move {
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
                    if !payload_present {
                        return Err(Status::unknown("unexpected end of JSON input"));
                    }
                    resolve(&resolver, value)
                }
            },
        )?;
        Ok(Hooks::default())
    }))
    .await
}

fn resolve(resolver: &Resolver, value: Box<RawValue>) -> Result<Resolved, Status> {
    let request: Resolve =
        serde_json::from_str(value.get()).map_err(|error| Status::unknown(error.to_string()))?;
    let too_large = || Status::unknown("forwarding metadata exceeds limits");
    if request.remote_addr.len() > 128 {
        return Err(too_large());
    }
    let header = request.header.unwrap_or_default();
    let forwarded_values = header_values(&header, "X-Forwarded-For", 64)?;
    let forwarded = forwarded_values
        .filter(|values| !values.is_empty())
        .map(|values| values.join(","));
    if forwarded.as_ref().is_some_and(|value| {
        value.len() > 16384 || value.bytes().filter(|byte| *byte == b',').count() >= 64
    }) {
        return Err(too_large());
    }
    let cloudflare_values = header_values(&header, "Cf-Connecting-Ip", 1)?;
    let cloudflare = cloudflare_values
        .filter(|values| values.len() == 1)
        .and_then(|values| values.into_iter().next());
    if cloudflare.as_ref().is_some_and(|value| value.len() > 128) {
        return Err(too_large());
    }
    let peer = peer_ip(&request.remote_addr).ok_or_else(|| Status::unknown("invalid peer IP"))?;
    let ip = resolver
        .resolve_values(forwarded.as_deref(), cloudflare.as_deref(), peer)
        .map_err(|_| Status::invalid_argument("invalid forwarding metadata"))?;
    Ok(Resolved {
        ip,
        trusted_peer: resolver.trusts(peer),
    })
}

fn header_values(
    header: &BTreeMap<String, Option<Vec<Option<String>>>>,
    name: &str,
    maximum: usize,
) -> Result<Option<Vec<String>>, Status> {
    let too_large = || Status::unknown("forwarding metadata exceeds limits");
    let mut matches = header
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name));
    let Some((_, values)) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(Status::invalid_argument(
            "duplicate forwarding header names",
        ));
    }
    let Some(values) = values else {
        return Ok(None);
    };
    if values.len() > maximum {
        return Err(too_large());
    }
    let mut output = Vec::with_capacity(values.len());
    let mut bytes = 0usize;
    for value in values {
        let Some(value) = value else {
            return Err(Status::invalid_argument("null forwarding header value"));
        };
        bytes = bytes.saturating_add(value.len());
        if bytes > 16384 {
            return Err(too_large());
        }
        output.push(value.clone());
    }
    Ok(Some(output))
}

fn peer_ip(address: &str) -> Option<IpAddr> {
    if let Ok(address) = address.parse() {
        return Some(address);
    }
    if let Some(address) = address.strip_prefix('[') {
        return address.split_once("]:")?.0.parse().ok();
    }
    if address.matches(':').count() != 1 {
        return None;
    }
    address.split_once(':')?.0.parse().ok()
}
