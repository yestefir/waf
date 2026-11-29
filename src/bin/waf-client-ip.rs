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
    let forwarded = header
        .get("X-Forwarded-For")
        .and_then(Option::as_ref)
        .and_then(|values| values.first())
        .and_then(Option::as_deref);
    let cloudflare = header
        .get("Cf-Connecting-Ip")
        .and_then(Option::as_ref)
        .and_then(|values| values.first())
        .and_then(Option::as_deref);
    if forwarded.is_some_and(|value| {
        value.len() > 16384 || value.bytes().filter(|byte| *byte == b',').count() >= 64
    }) || cloudflare.is_some_and(|value| value.len() > 128)
    {
        return Err(too_large());
    }
    let peer = peer_ip(&request.remote_addr).ok_or_else(|| Status::unknown("invalid peer IP"))?;
    Ok(Resolved {
        ip: resolver.resolve_values(forwarded, cloudflare, peer),
        trusted_peer: resolver.trusts(peer),
    })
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
