use std::borrow::Cow;

use http::{HeaderMap, Method, Uri, header};
use percent_encoding::percent_decode_str;
use regex::bytes::{RegexSet, RegexSetBuilder};
use serde::{Deserialize, Deserializer, de};

#[derive(Clone, Debug, Default)]
pub struct AllowedPaths(Option<RegexSet>, Vec<String>);

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InspectionPaths {
    private: AllowedPaths,
    #[serde(alias = "static")]
    static_paths: AllowedPaths,
    no_inspect: AllowedPaths,
    shielded: AllowedPaths,
    xml_body: AllowedPaths,
    multipart_body: AllowedPaths,
    pub(crate) trusted_domains: Vec<String>,
}

impl Default for InspectionPaths {
    fn default() -> Self {
        Self {
            private: AllowedPaths(
                Some(RegexSet::new([r"^/v1/"]).expect("valid default private path")),
                vec![r"^/v1/".into()],
            ),
            no_inspect: AllowedPaths::default(),
            static_paths: AllowedPaths::patterns([r"^/_next/static/", r"^/favicon\.ico$"]),
            shielded: AllowedPaths::default(),
            xml_body: AllowedPaths::default(),
            multipart_body: AllowedPaths::default(),
            trusted_domains: Vec::new(),
        }
    }
}

impl InspectionPaths {
    pub fn is_static(&self, path: &str) -> bool {
        self.static_paths.matches_decoded(path)
    }

    pub fn is_shielded(&self, path: &str) -> bool {
        self.shielded.matches_decoded(path)
    }

    pub fn is_xml_body(&self, path: &str) -> bool {
        self.xml_body.matches_decoded(path)
    }

    pub fn is_multipart_body(&self, path: &str) -> bool {
        self.multipart_body.matches_decoded(path)
    }

    pub fn seo_readable(&self, path: &str, method: &Method) -> bool {
        matches!(*method, Method::GET | Method::HEAD)
            && !self.private.matches_decoded(path)
            && !self.shielded.matches_decoded(path)
    }

    pub fn skip_response(&self, raw: &str) -> bool {
        self.no_inspect.matches_decoded(raw)
    }

    pub fn shield(
        &self,
        uri: &Uri,
        method: &Method,
        headers: &HeaderMap,
        scheme: &str,
        host: &str,
        port: Option<u16>,
        trusted: &[String],
    ) -> Option<ShieldViolation> {
        if !self.shielded.matches_decoded(uri.path()) {
            return None;
        }
        if headers
            .get_all("sec-fetch-site")
            .iter()
            .any(|value| value == "cross-site")
        {
            return Some(ShieldViolation::CrossSite);
        }
        let mut origins = headers.get_all(header::ORIGIN).iter();
        if let Some(origin) = origins.next() {
            if origins.next().is_some() {
                return Some(ShieldViolation::InvalidOrigin);
            }
            let Ok(origin) = origin.to_str() else {
                return Some(ShieldViolation::InvalidOrigin);
            };
            let Ok(origin) = url::Url::parse(origin) else {
                return Some(ShieldViolation::InvalidOrigin);
            };
            let Some(origin_host) = origin.host_str() else {
                return Some(ShieldViolation::InvalidOrigin);
            };
            if !matches!(scheme, "http" | "https")
                || origin.scheme() != scheme
                || !origin.username().is_empty()
                || origin.password().is_some()
                || origin.path() != "/"
                || origin.query().is_some()
                || origin.fragment().is_some()
            {
                return Some(ShieldViolation::InvalidOrigin);
            }
            if origin.port_or_known_default() != effective_port(scheme, port)
                || !same_site(origin_host, host, trusted)
            {
                return Some(ShieldViolation::ForeignOrigin);
            }
        }
        let mut referers = headers.get_all(header::REFERER).iter();
        let referer_header = referers.next();
        if referer_header.is_some() && referers.next().is_some() {
            return Some(ShieldViolation::InvalidReferer);
        }
        if let Some(referer) = referer_header.filter(|value| !value.is_empty()) {
            let Ok(referer) = referer.to_str() else {
                return Some(ShieldViolation::InvalidReferer);
            };
            let referer = if referer.starts_with("//") {
                url::Url::parse(&format!("http:{referer}"))
            } else {
                url::Url::parse(referer)
            };
            let Ok(referer) = referer else {
                return Some(ShieldViolation::InvalidReferer);
            };
            let Some(referer_host) = referer.host_str() else {
                return Some(ShieldViolation::InvalidReferer);
            };
            if !matches!(scheme, "http" | "https")
                || referer.scheme() != scheme
                || !referer.username().is_empty()
                || referer.password().is_some()
            {
                return Some(ShieldViolation::InvalidReferer);
            }
            if referer.port_or_known_default() != effective_port(scheme, port)
                || !same_site(referer_host, host, trusted)
            {
                return Some(ShieldViolation::ForeignReferer);
            }
        } else if !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
            && headers
                .get(header::ORIGIN)
                .is_none_or(|value| value.is_empty())
        {
            return Some(ShieldViolation::MissingOrigin);
        }
        None
    }
}

fn effective_port(scheme: &str, port: Option<u16>) -> Option<u16> {
    port.or(match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    })
}

pub enum ShieldViolation {
    CrossSite,
    ForeignOrigin,
    InvalidOrigin,
    ForeignReferer,
    InvalidReferer,
    MissingOrigin,
}

impl ShieldViolation {
    pub fn decision(&self) -> (&'static str, &'static str) {
        match self {
            Self::CrossSite => ("shield-cross-site-forbidden", "cross-site access forbidden"),
            Self::ForeignOrigin => ("shield-untrusted-origin", "untrusted origin"),
            Self::InvalidOrigin => ("shield-invalid-origin", "invalid origin"),
            Self::ForeignReferer => ("shield-untrusted-referer", "untrusted referer"),
            Self::InvalidReferer => ("shield-invalid-referer", "invalid referer"),
            Self::MissingOrigin => ("shield-missing-origin", "request missing origin"),
        }
    }
}

fn same_site(referer: &str, host: &str, trusted: &[String]) -> bool {
    let referer = crate::config::normalize_host(referer);
    let host = crate::config::normalize_host(host);
    referer == host
        || matches!(referer.as_str(), "localhost" | "127.0.0.1")
            && matches!(host.as_str(), "localhost" | "127.0.0.1")
        || trusted.iter().any(|domain| {
            let domain = crate::config::normalize_host(domain);
            referer == domain && under_domain(&host, &domain)
        })
}

fn under_domain(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

impl AllowedPaths {
    pub(crate) fn patterns<const N: usize>(patterns: [&str; N]) -> Self {
        Self(
            Some(RegexSet::new(patterns).expect("valid default path patterns")),
            patterns
                .iter()
                .map(|pattern| (*pattern).to_owned())
                .collect(),
        )
    }

    pub(crate) fn matches_decoded(&self, raw: &str) -> bool {
        self.0.as_ref().is_some_and(|patterns| {
            let decoded: Vec<_> = percent_decode_str(raw).collect();
            let path = go_utf8_lossy(&decoded);
            patterns.is_match(path.as_bytes())
        })
    }

    pub(crate) fn matches_decoded_trimmed(&self, raw: &str) -> bool {
        self.0.as_ref().is_some_and(|patterns| {
            let decoded: Vec<_> = percent_decode_str(raw).collect();
            let path = go_utf8_lossy(&decoded);
            let path = path.strip_suffix('/').unwrap_or(&path);
            patterns.is_match(path.as_bytes())
        })
    }
}

impl<'de> Deserialize<'de> for AllowedPaths {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let patterns = Option::<Vec<Option<String>>>::deserialize(deserializer)?
            .unwrap_or_default()
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect::<Vec<_>>();
        if patterns.is_empty() {
            return Ok(Self::default());
        }
        let translated = patterns
            .iter()
            .map(|pattern| crate::rules::go_regex_pattern(pattern))
            .collect::<Vec<_>>();
        let compiled = RegexSetBuilder::new(translated)
            .unicode(true)
            .nest_limit(crate::rules::GO_REGEX_NEST_LIMIT)
            .size_limit(crate::rules::GO_REGEX_SIZE_LIMIT)
            .build()
            .map_err(de::Error::custom)?;
        Ok(Self(Some(compiled), patterns))
    }
}

/// Written as the patterns the operator gave, so a stored site loads back unchanged.
impl serde::Serialize for AllowedPaths {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.1.serialize(serializer)
    }
}

impl AllowedPaths {
    pub fn permits(&self, raw: &str) -> bool {
        let Some(patterns) = &self.0 else {
            return true;
        };
        canonical_path(raw)
            .is_some_and(|path| std::str::from_utf8(&path).is_ok() && patterns.is_match(&path))
    }
}

pub fn canonical_path(raw: &str) -> Option<Vec<u8>> {
    let bytes = raw.as_bytes();
    if !raw.starts_with('/')
        || bytes
            .windows(3)
            .any(|triple| triple.eq_ignore_ascii_case(b"%2f"))
        || raw.match_indices('%').any(|(index, _)| {
            !bytes
                .get(index + 1..index + 3)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return None;
    }
    let path: Vec<_> = percent_decode_str(raw).collect();
    let canonical = !path.contains(&b'%')
        && path.starts_with(b"/")
        && !path.contains(&b'\\')
        && !path.contains(&b';')
        && !path.contains(&0)
        && !path.windows(2).any(|pair| pair == b"//")
        && !path.split(|byte| *byte == b'/').any(|segment| {
            matches!(segment, b"." | b"..")
                || segment
                    .last()
                    .is_some_and(|byte| matches!(byte, b'.' | b' '))
        });
    canonical.then_some(path)
}

fn go_utf8_lossy(bytes: &[u8]) -> Cow<'_, str> {
    let Ok(value) = std::str::from_utf8(bytes) else {
        let mut output = String::with_capacity(bytes.len());
        let mut remaining = bytes;
        while !remaining.is_empty() {
            match std::str::from_utf8(remaining) {
                Ok(value) => {
                    output.push_str(value);
                    break;
                }
                Err(error) => {
                    let valid = error.valid_up_to();
                    output
                        .push_str(std::str::from_utf8(&remaining[..valid]).expect("valid prefix"));
                    output.push('\u{FFFD}');
                    remaining = &remaining[valid + 1..];
                }
            }
        }
        return Cow::Owned(output);
    };
    Cow::Borrowed(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restricted_sites_only_allow_matching_canonical_paths() {
        let policy: AllowedPaths = serde_yaml::from_str("['^/apps/', '^/status$']").unwrap();
        for path in ["/apps/", "/apps/search", "/apps/%66eed", "/status"] {
            assert!(policy.permits(path), "{path}");
        }
        for path in [
            "/",
            "/apps",
            "/application",
            "/status/x",
            "/apps//feed",
            "/apps/./feed",
            "/apps/../admin",
            "/apps/%2e%2e/admin",
            "/apps%2Ffeed",
            "/apps/%2ffeed",
            "/apps/%5cfeed",
            "/apps/feed%00",
            "/apps/feed%zz",
            "/apps/feed%ff",
        ] {
            assert!(!policy.permits(path), "{path}");
        }
    }

    #[test]
    fn empty_list_is_unrestricted_and_invalid_regex_is_rejected() {
        let empty: AllowedPaths = serde_yaml::from_str("[]").unwrap();
        assert!(empty.permits("/dash/users"));
        assert!(serde_yaml::from_str::<AllowedPaths>("['^/apps/(']").is_err());
    }

    #[test]
    fn shield_requires_browser_metadata_on_protected_paths() {
        use http::HeaderValue;

        let policy: InspectionPaths = serde_yaml::from_str("shielded: ['^/vault/']").unwrap();
        let protected = "/vault/item".parse().unwrap();
        let public = "/public".parse().unwrap();
        let domains = vec!["example.org".into()];
        let mut headers = HeaderMap::new();
        assert!(matches!(
            policy.shield(
                &protected,
                &Method::POST,
                &headers,
                "https",
                "api.example.org",
                None,
                &domains
            ),
            Some(ShieldViolation::MissingOrigin)
        ));
        assert!(
            policy
                .shield(
                    &public,
                    &Method::POST,
                    &headers,
                    "https",
                    "api.example.org",
                    None,
                    &domains
                )
                .is_none()
        );
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://api.example.org:8443"),
        );
        assert!(matches!(
            policy.shield(
                &protected,
                &Method::POST,
                &headers,
                "https",
                "api.example.org",
                None,
                &domains
            ),
            Some(ShieldViolation::ForeignOrigin)
        ));
        headers.remove(header::ORIGIN);
        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://other-example.org/read"),
        );
        assert!(matches!(
            policy.shield(
                &protected,
                &Method::GET,
                &headers,
                "https",
                "api.example.org",
                None,
                &domains
            ),
            Some(ShieldViolation::ForeignReferer)
        ));
        headers.insert(
            header::REFERER,
            HeaderValue::from_static("https://example.org/read"),
        );
        assert!(
            policy
                .shield(
                    &protected,
                    &Method::POST,
                    &headers,
                    "https",
                    "api.example.org",
                    None,
                    &domains
                )
                .is_none()
        );
        headers.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(matches!(
            policy.shield(
                &protected,
                &Method::GET,
                &headers,
                "https",
                "api.example.org",
                None,
                &domains
            ),
            Some(ShieldViolation::CrossSite)
        ));
    }
}
