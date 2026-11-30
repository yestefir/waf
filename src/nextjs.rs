use std::{borrow::Cow, net::IpAddr, time::Duration};

use http::{HeaderMap, Method, Uri};
use url::{Host, Url};

use crate::rules::{Scope, decode};

pub const CATEGORY: &str = "nextjs";

pub fn path(uri: &Uri) -> Cow<'_, str> {
    let raw = uri.path();
    if raw.starts_with('/')
        && !raw.starts_with("//")
        && !raw
            .bytes()
            .any(|byte| matches!(byte, b'%' | b'\\') || byte.is_ascii_uppercase())
    {
        return Cow::Borrowed(raw);
    }
    let decoded = decode(raw).replace('\\', "/").to_ascii_lowercase();
    Cow::Owned(format!("/{}", decoded.trim_start_matches('/')))
}

pub fn inspect(
    uri: &Uri,
    normalized: &str,
    method: &Method,
    headers: &HeaderMap,
    length: u64,
    max_action_bytes: u64,
    scope: &Scope<'_>,
) -> Option<&'static str> {
    let internal = [
        "x-middleware-subrequest",
        "x-middleware-subrequest-id",
        "x-middleware-override-headers",
    ];
    let development = ["/_next/webpack-hmr", "/_next/static/development"];
    let checks = [
        (
            "nextjs-internal-header",
            internal.into_iter().any(|name| has_value(headers, name)),
        ),
        (
            "nextjs-development-endpoint",
            normalized.starts_with("/__nextjs")
                || development.into_iter().any(|prefix| {
                    normalized
                        .strip_prefix(prefix)
                        .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('/'))
                }),
        ),
        (
            "nextjs-unexpected-request-body",
            matches!(*method, Method::GET | Method::HEAD) && length > 0,
        ),
        (
            "nextjs-image-private-target",
            normalized == "/_next/image"
                && scope.permits_check(CATEGORY, "nextjs-image-private-target")
                && image_target_denied(uri.query().unwrap_or_default()),
        ),
        (
            "nextjs-action-body-too-large",
            has_value(headers, "next-action") && length > max_action_bytes,
        ),
    ];
    checks.into_iter().find_map(|(name, matched)| {
        (matched && scope.permits_check(CATEGORY, name)).then_some(name)
    })
}

pub async fn image_target_dns_denied(query: &str, timeout: Duration) -> bool {
    if image_target_denied(query) {
        return true;
    }
    let Some((_, raw)) =
        url::form_urlencoded::parse(query.as_bytes()).find(|(key, _)| key == "url")
    else {
        return false;
    };
    if raw.is_empty() || (raw.starts_with('/') && !raw.starts_with("//")) {
        return false;
    }
    let Ok(target) = Url::parse(&raw) else {
        return false;
    };
    let Some(Host::Domain(host)) = target.host() else {
        return false;
    };
    let Some(port) = target.port_or_known_default() else {
        return true;
    };
    let resolved = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port))).await;
    let Ok(Ok(addresses)) = resolved else {
        return true;
    };
    let mut found = false;
    for address in addresses {
        found = true;
        if private_ip(address.ip()) {
            return true;
        }
    }
    !found
}

fn has_value(headers: &HeaderMap, key: &str) -> bool {
    headers.get(key).is_some_and(|value| !value.is_empty())
}

fn image_target_denied(query: &str) -> bool {
    let Some((_, raw)) =
        url::form_urlencoded::parse(query.as_bytes()).find(|(key, _)| key == "url")
    else {
        return false;
    };
    if raw.is_empty() {
        return false;
    }
    if raw.contains('\\') {
        return true;
    }
    if raw.starts_with('/') && !raw.starts_with("//") {
        return false;
    }
    let Ok(target) = Url::parse(&raw) else {
        return false;
    };
    let Some((scheme, _)) = raw.split_once(':') else {
        return true;
    };
    if !matches!(scheme, "http" | "https") {
        return true;
    }
    match target.host() {
        Some(Host::Domain(host)) => {
            let host = host.strip_suffix('.').unwrap_or(host);
            host == "localhost"
                || host.ends_with(".localhost")
                || host == "metadata.google.internal"
        }
        Some(Host::Ipv4(ip)) => private_ip(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => private_ip(IpAddr::V6(ip)),
        None => true,
    }
}

fn private_ip(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(ip) => {
                ip.is_private()
                    || ip.is_link_local()
                    || ip.is_broadcast()
                    || matches!(ip.octets(), [100, 64..=127, ..])
            }
            IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_checks_distinguish_local_paths_and_private_networks() {
        for query in [
            "url=%2Fimages%2Fcover.png",
            "url=https%3A%2F%2Fexample.org%2Fcover.png",
            "w=40",
        ] {
            assert!(!image_target_denied(query), "{query}");
        }
        for query in [
            "url=http%3A%2F%2Flocalhost%2Fcover.png",
            "url=http%3A%2F%2F10.0.0.1%2Fcover.png",
            "url=file%3A%2F%2F%2Fexample.txt",
        ] {
            assert!(image_target_denied(query), "{query}");
        }
    }
}
