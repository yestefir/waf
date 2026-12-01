use super::*;

pub(super) fn deserialize_backends<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, BackendConfig>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(
        Option::<BTreeMap<String, Option<BackendConfig>>>::deserialize(deserializer)?
            .unwrap_or_default()
            .into_iter()
            .map(|(name, config)| (name, config.unwrap_or_default()))
            .collect(),
    )
}

pub(super) fn deserialize_null_zero<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

pub(super) fn deserialize_null_duration<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(|| "0s".into()))
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:9090".into(),
            tls_cert: PathBuf::new(),
            tls_key: PathBuf::new(),
            allow_plaintext_network: false,
            timeout: "5s".into(),
            routes: None,
            provider: "management".into(),
            backends: BTreeMap::new(),
        }
    }
}

pub(super) fn default_routes(provider: &str) -> Vec<Route> {
    let mut routes: Vec<Route> = [
        "stats",
        "auth/verify",
        "events",
        "history",
        "top-ips",
        "rules",
        "rules/status",
        "runtime/status",
        "bans",
        "challenge",
        "rate-limit",
        "defense",
        "migrations",
        "maintenance",
    ]
    .into_iter()
    .map(|path| Route {
        method: "GET".into(),
        path: format!("/v1/{path}"),
        provider: provider.into(),
        scope: "data.read".into(),
    })
    .collect();
    routes.extend(
        [
            ("POST", "/v1/bans", "bans.write"),
            ("DELETE", "/v1/bans", "bans.write"),
            ("GET", "/v1/challenge/sites", "data.read"),
            ("PUT", "/internal/challenge/sites", "challenge.write"),
            ("PUT", "/internal/maintenance", "maintenance.write"),
            ("POST", "/internal/identity/link", "identity.link"),
            ("GET", "/metrics", "data.read"),
        ]
        .into_iter()
        .map(|(method, path, scope)| Route {
            method: method.into(),
            path: path.into(),
            provider: provider.into(),
            scope: scope.into(),
        }),
    );
    routes
}

pub(super) fn valid_route(route: &Route) -> bool {
    matches!(
        route.method.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
    ) && route.path.starts_with('/')
        && !route.path.contains("//")
        && (route.path == "/" || !route.path.ends_with('/'))
        && !route.path.contains(['?', '#', '{', '}', ' ', '\\', '%'])
        && !["/healthz", "/readyz", "/__waf/modules"].contains(&route.path.as_str())
        && route
            .path
            .split('/')
            .all(|part| part != "." && part != "..")
        && waf::module::valid_id(&route.provider)
        && !route.scope.is_empty()
}

pub(super) fn valid_endpoint(endpoint: &Endpoint) -> bool {
    matches!(
        endpoint.method.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
    ) && endpoint.path.starts_with('/')
        && !endpoint.path.contains("//")
        && (endpoint.path == "/" || !endpoint.path.ends_with('/'))
        && !endpoint.path.contains(['?', '#', '{', '}', ' ', '\\', '%'])
        && endpoint
            .path
            .split('/')
            .all(|part| part != "." && part != "..")
}

pub(super) fn go_request_path(raw: &str) -> Option<String> {
    let decoded = percent_encoding::percent_decode_str(raw).collect::<Vec<_>>();
    if go_escape_path(&decoded) != raw {
        return None;
    }
    let path = String::from_utf8(decoded).unwrap_or_else(|_| "\0invalid-utf8".into());
    if go_clean_path(&path) != path {
        return None;
    }
    Some(path)
}

pub(super) fn go_escape_path(decoded: &[u8]) -> String {
    let mut escaped = String::with_capacity(decoded.len());
    for byte in decoded {
        if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/[]".contains(byte) {
            escaped.push(*byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(escaped, "%{byte:02X}");
        }
    }
    escaped
}

pub(super) fn go_clean_path(path: &str) -> String {
    if path.is_empty() {
        return ".".into();
    }
    let rooted = path.starts_with('/');
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            part => parts.push(part),
        }
    }
    let joined = parts.join("/");
    if rooted {
        format!("/{joined}")
    } else if joined.is_empty() {
        ".".into()
    } else {
        joined
    }
}

pub(super) fn valid_backend_path(path: &str) -> bool {
    if !path.starts_with('/') || path.starts_with("//") || path.contains(['\\', '\r', '\n']) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(&format!("http://local{path}")) else {
        return false;
    };
    if parsed
        .fragment()
        .is_some_and(|fragment| !fragment.is_empty())
    {
        return false;
    }
    let raw_path = path.split(['?', '#']).next().unwrap_or_default();
    let decoded_path = percent_encoding::percent_decode_str(raw_path).collect::<Vec<_>>();
    go_escape_path(&decoded_path) == raw_path && !decoded_path.windows(2).any(|pair| pair == b"..")
}

pub(super) fn listen_host(address: &str) -> Option<&str> {
    if let Some(rest) = address.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let suffix = &rest[end + 1..];
        return (suffix.starts_with(':') && !suffix[1..].contains(':')).then_some(host);
    }
    let (host, port) = address.rsplit_once(':')?;
    (!host.contains(':') && !port.contains(':')).then_some(host)
}

pub(super) fn is_private_network_address(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(address) => address.is_private(),
        std::net::IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or_else(|| address.is_unique_local(), |mapped| mapped.is_private()),
    }
}
