use std::{collections::BTreeMap, net::IpAddr, sync::Arc};

use http::{HeaderMap, HeaderName, HeaderValue};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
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

#[derive(Deserialize)]
struct Resolve {
    remote_addr: String,
    #[serde(default)]
    header: Option<BTreeMap<String, Vec<String>>>,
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
        host.handle("client-ip.resolve", move |value| {
            let resolver = resolver.clone();
            async move { resolve(&resolver, value) }
        })?;
        Ok(Hooks::default())
    }))
    .await
}

fn resolve(resolver: &Resolver, value: Value) -> Result<Resolved, Status> {
    let request: Resolve = serde_json::from_value(value)
        .map_err(|_| Status::invalid_argument("invalid client IP request"))?;
    let too_large = || Status::invalid_argument("forwarding metadata exceeds limits");
    if request.remote_addr.len() > 128 {
        return Err(too_large());
    }
    let mut headers = HeaderMap::new();
    let mut forwarded_bytes = 0;
    let mut forwarded_parts = 0;
    let mut cloudflare_bytes = 0;
    for (name, values) in request.header.unwrap_or_default() {
        let name = if name.eq_ignore_ascii_case("x-forwarded-for") {
            HeaderName::from_static("x-forwarded-for")
        } else if name.eq_ignore_ascii_case("cf-connecting-ip") {
            HeaderName::from_static("cf-connecting-ip")
        } else {
            continue;
        };
        if let Some(value) = values.first() {
            if name == "x-forwarded-for" {
                forwarded_bytes += value.len();
                forwarded_parts += 1 + value.bytes().filter(|byte| *byte == b',').count();
            } else {
                cloudflare_bytes += value.len();
            }
            if forwarded_bytes > 16384 || forwarded_parts > 64 || cloudflare_bytes > 128 {
                return Err(too_large());
            }
            let value = HeaderValue::from_str(value)
                .map_err(|_| Status::invalid_argument("invalid forwarding header"))?;
            headers.append(name, value);
        }
    }
    let peer =
        peer_ip(&request.remote_addr).ok_or_else(|| Status::invalid_argument("invalid peer IP"))?;
    Ok(Resolved {
        ip: resolver.resolve(&headers, peer),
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
