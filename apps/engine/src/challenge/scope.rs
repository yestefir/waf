use super::*;

impl Scope {
    /// The authority the request was addressed to, as the client sent it.
    pub(super) fn host(&self) -> &str {
        self.origin.as_ref().map_or("", |(_, host)| host)
    }

    pub fn new(
        site: &str,
        scheme: &str,
        authority: &str,
        headers: &HeaderMap,
        ip: IpAddr,
        raw_ip: &str,
    ) -> Self {
        let origin = Some((scheme.to_owned(), canonical_authority(authority, scheme)));
        let host = origin
            .as_ref()
            .map_or_else(String::new, |(_, host)| host.clone());
        let ua = headers
            .get(header::USER_AGENT)
            .map_or(&[][..], HeaderValue::as_bytes);
        let mut hash = Context::new(&SHA256);
        for value in [site, scheme, &host] {
            hash.update(value.as_bytes());
            hash.update(b"\0");
        }
        hash.update(ua);
        Self {
            site: site.to_owned(),
            fingerprint: hex(hash.finish().as_ref()),
            origin,
            secure: scheme.eq_ignore_ascii_case("https"),
            ip,
            raw_ip: raw_ip.to_owned(),
        }
    }

    pub(super) fn allows_origin(&self, headers: &HeaderMap) -> bool {
        let mut fetch_sites = headers.get_all("sec-fetch-site").iter();
        if let Some(fetch_site) = fetch_sites.next()
            && (fetch_sites.next().is_some() || fetch_site.as_bytes() == b"cross-site")
        {
            return false;
        }
        let mut origins = headers.get_all(header::ORIGIN).iter();
        let Some(origin) = origins.next() else {
            return true;
        };
        if origins.next().is_some() {
            return false;
        }
        let Some(origin) = origin.to_str().ok() else {
            return false;
        };
        let Some((scheme, authority)) = origin.split_once("://") else {
            return false;
        };
        let Some((expected_scheme, expected_authority)) = self.origin.as_ref() else {
            return false;
        };
        if scheme != expected_scheme
            || authority.is_empty()
            || authority.contains(['/', '?', '#', '@'])
        {
            return false;
        }
        canonical_authority(authority, scheme) == *expected_authority
    }
}

pub(super) fn canonical_authority(authority: &str, scheme: &str) -> String {
    let normalized = authority.trim().to_ascii_lowercase();
    let Ok(authority) = normalized.parse::<http::uri::Authority>() else {
        return normalized.trim_end_matches('.').to_owned();
    };
    let host = authority.host().trim_end_matches('.');
    let port = authority.port().map(|port| port.as_str().to_owned());
    match port.as_deref() {
        Some("80") if scheme == "http" => host.to_owned(),
        Some("443") if scheme == "https" => host.to_owned(),
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

pub(super) fn max_cookie_count() -> Option<usize> {
    static LIMIT: OnceLock<Option<usize>> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        let mut limit = Some(3_000);
        for setting in std::env::var("GODEBUG").unwrap_or_default().split(',') {
            if let Some(("httpcookiemaxnum", value)) = setting.split_once('=') {
                limit = match value.parse::<usize>() {
                    Ok(0) => None,
                    Ok(value) => Some(value),
                    Err(_) => Some(3_000),
                };
            }
        }
        limit
    })
}
