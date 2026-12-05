mod detect;
mod settings;

pub(super) use detect::detect;
pub use settings::Settings;

use std::{borrow::Cow, net::IpAddr, sync::OnceLock, time::Duration};

use http::{HeaderMap, Method, Uri};
use tokio::sync::Semaphore;
use url::{Host, Url};

use crate::rules::{Scope, decode};

pub const CATEGORY: &str = "nextjs";
const MAX_IMAGE_DNS_LOOKUPS: usize = 64;
static IMAGE_DNS_LOOKUPS: OnceLock<Semaphore> = OnceLock::new();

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

pub struct RequestPolicy<'a> {
    pub image_hosts: &'a [String],
    pub max_action_bytes: u64,
}

pub async fn inspect_request(
    uri: &Uri,
    normalized: &str,
    method: &Method,
    headers: &HeaderMap,
    length: u64,
    policy: RequestPolicy<'_>,
    scope: &Scope<'_>,
) -> Option<&'static str> {
    if normalized == "/_next/image"
        && scope.permits_check(CATEGORY, "nextjs-image-private-target")
        && image_target_dns_denied(
            uri.query().unwrap_or_default(),
            policy.image_hosts,
            Duration::from_millis(500),
        )
        .await
    {
        return Some("nextjs-image-private-target");
    }
    inspect(
        uri,
        normalized,
        method,
        headers,
        length,
        policy.max_action_bytes,
        scope,
    )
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

pub async fn image_target_dns_denied(
    query: &str,
    allowed_hosts: &[String],
    timeout: Duration,
) -> bool {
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
        return true;
    };
    let Some(host) = target.host() else {
        return true;
    };
    if !matches!(target.scheme(), "http" | "https")
        || !target.username().is_empty()
        || target.password().is_some()
        || target
            .port()
            .is_some_and(|port| port != if target.scheme() == "https" { 443 } else { 80 })
        || !allowed_hosts.iter().any(|allowed| match host {
            Host::Domain(value) => value.eq_ignore_ascii_case(allowed.trim_end_matches('.')),
            Host::Ipv4(value) => value.to_string() == *allowed,
            Host::Ipv6(value) => value.to_string() == allowed.trim_matches(['[', ']']),
        })
    {
        return true;
    }
    let Host::Domain(host) = host else {
        return false;
    };
    let Some(port) = target.port_or_known_default() else {
        return true;
    };
    let lookup_budget = IMAGE_DNS_LOOKUPS.get_or_init(|| Semaphore::new(MAX_IMAGE_DNS_LOOKUPS));
    let Ok(_permit) = lookup_budget.try_acquire() else {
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
        return true;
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
    !crate::client_ip::is_globally_routable(ip)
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
