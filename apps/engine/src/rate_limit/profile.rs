use super::*;

impl CrawlerBudget {
    pub fn new(shared: Option<waf::redis_state::Store>) -> Self {
        Self {
            local: Limiter::new(),
            shared,
        }
    }

    pub async fn allow(
        &self,
        kind: CrawlerKind,
        site: &str,
        ip: IpAddr,
    ) -> Result<bool, waf::redis_state::Error> {
        let (class, rate, burst) = match kind {
            CrawlerKind::Preview => ("preview", 0.5, 20),
            CrawlerKind::AiSearch => ("ai-search", 2.0, 60),
        };
        let key = format!(
            "{class}:{}:{site}:{}",
            site.len(),
            crate::client_ip::rate_limit_key(ip)
        );
        match &self.shared {
            Some(shared) => shared.take_crawler_quota(&key, rate, burst).await,
            None => Ok(self
                .local
                .decide_at(
                    &key,
                    Quota {
                        rate,
                        burst: f64::from(burst),
                        ban: 30,
                        max_ban: 30,
                        window: 30,
                    },
                    Instant::now(),
                )
                .is_none()),
        }
    }
}

impl Quota {
    pub(super) fn validate(self, shared: bool) -> bool {
        const MAX_REDIS_MS: f64 = (1_u64 << 52) as f64;
        self.rate.is_finite()
            && self.rate > 0.0
            && self.burst.is_finite()
            && self.burst >= 1.0
            && Instant::now()
                .checked_add(Duration::from_secs(self.max_ban.max(self.window)))
                .is_some()
            && (!shared
                || ((self.burst / self.rate * 1000.0).ceil() <= MAX_REDIS_MS
                    && self.max_ban.max(self.window) as f64 * 1000.0 <= MAX_REDIS_MS))
    }
}

impl Profile {
    pub(super) fn compile(
        settings: &RateProfile,
        default: Quota,
        shared: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let quota = Quota {
            rate: settings.requests_per_second,
            burst: settings.burst,
            ban: settings.ban_seconds,
            max_ban: default.max_ban.max(settings.ban_seconds),
            window: default.window,
        };
        if settings.path.is_empty() || settings.ban_seconds == 0 || !quota.validate(shared) {
            return Err(format!("invalid rate_limit profile {:?}", settings.name).into());
        }
        let path = RegexBuilder::new(&settings.path)
            .unicode(false)
            .build()
            .map_err(|err| format!("rate_limit profile {:?} path: {err}", settings.name))?;
        let methods = settings
            .methods
            .iter()
            .map(|method| Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes()))
            .collect::<Result<_, _>>()?;
        let header = (!settings.header.is_empty())
            .then(|| HeaderName::from_bytes(settings.header.as_bytes()))
            .transpose()?;
        Ok(Self {
            name: settings.name.clone(),
            path,
            methods,
            header,
            navigation: settings.navigation_only,
            quota,
        })
    }

    pub(super) fn matches(&self, path: &[u8], method: &Method, headers: &HeaderMap) -> bool {
        (!self.navigation
            || headers
                .get("sec-fetch-dest")
                .is_some_and(|value| value == "document")
            || headers
                .get(header::ACCEPT)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.contains("text/html")))
            && self
                .header
                .as_ref()
                .is_none_or(|name| headers.get(name).is_some_and(|value| !value.is_empty()))
            && (self.methods.is_empty()
                || self
                    .methods
                    .iter()
                    .any(|value| value.as_str().eq_ignore_ascii_case(method.as_str())))
            && self.path.is_match(path)
    }
}
