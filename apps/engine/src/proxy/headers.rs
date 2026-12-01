use super::*;

pub(super) fn site_header(site: &SiteRuntime) -> HeaderValue {
    HeaderValue::from_str(&site.site.name).unwrap_or(HeaderValue::from_static("unknown"))
}

pub(super) fn original_authority(
    uri: &axum::http::Uri,
    headers: &HeaderMap,
) -> Option<HeaderValue> {
    uri.authority()
        .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok())
        .or_else(|| headers.get(header::HOST).cloned())
}

pub(super) fn request_content_length(headers: &HeaderMap) -> Result<Option<u64>, ()> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let value = values.next();
    if values.next().is_some()
        || (value.is_some() && headers.contains_key(header::TRANSFER_ENCODING))
    {
        return Err(());
    }
    value
        .map(|value| {
            std::str::from_utf8(value.as_bytes())
                .map_err(|_| ())?
                .trim_ascii()
                .parse::<u64>()
                .map_err(|_| ())
        })
        .transpose()
}

pub(super) fn forwarded_proto(
    headers: &HeaderMap,
    trusted_peer: bool,
    ingress_tls: bool,
) -> Result<HeaderValue, ()> {
    if trusted_peer {
        let mut values = headers.get_all("x-forwarded-proto").iter();
        match (values.next(), values.next()) {
            (None, None) => {}
            (Some(value), None) if value.as_bytes().eq_ignore_ascii_case(b"http") => {
                return Ok(HeaderValue::from_static("http"));
            }
            (Some(value), None) if value.as_bytes().eq_ignore_ascii_case(b"https") => {
                return Ok(HeaderValue::from_static("https"));
            }
            _ => return Err(()),
        }
    }
    Ok(if ingress_tls {
        HeaderValue::from_static("https")
    } else {
        HeaderValue::from_static("http")
    })
}

pub(super) fn request_framing_supported(headers: &HeaderMap, version: Version) -> bool {
    if !request_connection_supported(headers) {
        return false;
    }
    let mut transfer_encodings = headers.get_all(header::TRANSFER_ENCODING).iter();
    if let Some(encoding) = transfer_encodings.next() {
        if version != Version::HTTP_11
            || transfer_encodings.next().is_some()
            || headers.contains_key(header::CONTENT_LENGTH)
            || !encoding
                .as_bytes()
                .trim_ascii()
                .eq_ignore_ascii_case(b"chunked")
        {
            return false;
        }
    }
    let mut te_values = headers.get_all("te").iter();
    if let Some(value) = te_values.next() {
        if !matches!(version, Version::HTTP_11 | Version::HTTP_2)
            || te_values.next().is_some()
            || !value
                .as_bytes()
                .trim_ascii()
                .eq_ignore_ascii_case(b"trailers")
        {
            return false;
        }
    }
    !headers.contains_key("trailer")
}

/// `X-Real-IP` names the resolved client alone; `X-Forwarded-For` also records
/// the peer that connected to the WAF.
pub(super) fn insert_client_ip_headers(headers: &mut HeaderMap, client: IpAddr, peer: IpAddr) {
    let value = |text: String| HeaderValue::from_str(&text).expect("IP address header");
    headers.insert("x-forwarded-for", value(format!("{client}, {peer}")));
    headers.insert("x-real-ip", value(client.to_string()));
}

pub(super) fn method_allowed(site: &Site, method: &Method) -> bool {
    site.allowed_methods
        .iter()
        .any(|allowed| allowed == method.as_str())
}

pub(super) fn request_connection_supported(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .all(|token| {
            let token = token.trim_ascii();
            !token.is_empty() && HeaderName::from_bytes(token).is_ok()
        })
}

pub(super) fn request_host_supported(headers: &HeaderMap, version: Version) -> bool {
    let mut values = headers.get_all(header::HOST).iter();
    let Some(value) = values.next() else {
        return version != Version::HTTP_11;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(value) = value.to_str() else {
        return false;
    };
    value.is_empty() || parse_host_authority(value).is_some()
}

pub(super) fn parse_host_authority(value: &str) -> Option<http::uri::Authority> {
    let authority = value.parse::<http::uri::Authority>().ok()?;
    let host = authority.host();
    let suffix = authority.as_str().get(host.len()..)?;
    if authority.as_str().contains('@')
        || (suffix.starts_with(':') && authority.port_u16().is_none())
    {
        return None;
    }
    Some(authority)
}

pub(super) fn request_authority_supported(
    uri: &Uri,
    headers: &HeaderMap,
    version: Version,
) -> bool {
    if version != Version::HTTP_2 {
        return true;
    }
    let (Some(authority), Some(value)) = (uri.authority(), headers.get(header::HOST)) else {
        return true;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    let Some(host) = parse_host_authority(value) else {
        return false;
    };
    let default_port = match uri.scheme_str() {
        Some("http") => Some(80),
        Some("https") => Some(443),
        _ => None,
    };
    authority.host().eq_ignore_ascii_case(host.host())
        && authority.port_u16().or(default_port) == host.port_u16().or(default_port)
}

pub(super) fn media_type(headers: &HeaderMap) -> String {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

pub(super) fn has_request_target_override(headers: &HeaderMap) -> bool {
    [
        "x-original-url",
        "x-original-uri",
        "x-rewrite-url",
        "x-http-method-override",
        "x-method-override",
        "x-http-method",
        "x-original-method",
    ]
    .into_iter()
    .any(|name| headers.contains_key(name))
}

pub(super) fn header_contains_ascii(headers: &HeaderMap, name: &HeaderName, needle: &str) -> bool {
    headers.get(name).is_some_and(|value| {
        value
            .as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
    })
}

pub(super) fn strip_hop_headers(headers: &mut HeaderMap) {
    let named: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .filter_map(|name| HeaderName::from_bytes(name.trim_ascii()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

pub(super) fn user_agent(headers: &HeaderMap) -> &str {
    headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}
