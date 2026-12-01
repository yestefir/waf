use super::*;

impl BotPolicy {
    pub(super) fn judge(
        self,
        result: CheckResult<'_>,
        public_read: bool,
        path: &str,
    ) -> BotVerdict {
        let search_crawler = result.dns.verified && public_read;
        let mut verdict = BotVerdict {
            verified: search_crawler,
            search_crawler,
            denial: None,
        };
        if self.block_fake_crawlers.unwrap_or(true)
            && result.claims_crawler
            && !result.dns.verified
            && !result.dns.inconclusive
        {
            verdict.denial = Some(BotDenial {
                category: "fake_bot",
                rule: "fake-search-bot-spoof",
                message: "fake search crawler rejected",
            });
            return verdict;
        }
        if self.block_ai_crawlers.unwrap_or(true) {
            let impostor = result.ranges.known && result.ranges.fresh && !result.ranges.verified;
            let range_verified = result.ranges.verified && result.ranges.fresh;
            if result.is_ai_bot {
                if self.allow_seo_ai_crawlers
                    && result.is_seo_bot
                    && public_read
                    && !impostor
                    && (result.dns.verified || range_verified)
                {
                    verdict.verified |= range_verified;
                } else {
                    verdict.denial = Some(BotDenial {
                        category: "ai_bot",
                        rule: "ai-crawler-blocked",
                        message: "ai crawlers are not permitted",
                    });
                }
            } else if result.is_scraper && !matches!(path, "/health" | "/__waf/health") {
                verdict.denial = Some(BotDenial {
                    category: "ai_bot",
                    rule: "automated-scraper-blocked",
                    message: "automated scrapers are not permitted",
                });
            }
        }
        verdict.verified |=
            result.social_preview && result.ranges.verified && result.ranges.fresh && public_read;
        verdict
    }
}

impl ModuleConfig {
    pub(super) fn normalize(
        &mut self,
        directory: &Path,
    ) -> Result<(Duration, ProxyTimeoutOverrides), Box<dyn Error>> {
        let mut timeouts = ProxyTimeoutOverrides::default();
        for (input, seconds, exact, zero_default) in [
            (
                &self.read_header_timeout,
                &mut self.config.timeouts.read_header_seconds,
                &mut timeouts.read_header,
                None,
            ),
            (
                &self.idle_timeout,
                &mut self.config.timeouts.idle_seconds,
                &mut timeouts.idle,
                None,
            ),
            (
                &self.response_header_timeout,
                &mut self.config.timeouts.upstream_seconds,
                &mut timeouts.response_header,
                Some(30),
            ),
            (
                &self.upload_timeout,
                &mut self.config.timeouts.upload_seconds,
                &mut timeouts.upload,
                Some(15 * 60),
            ),
        ] {
            if let Some(input) = input {
                let mut duration = parse_duration(input).ok_or("invalid proxy timeout")?;
                if duration.is_zero()
                    && let Some(seconds) = zero_default
                {
                    duration = Duration::from_secs(seconds);
                }
                *seconds = duration.as_secs() + u64::from(duration.subsec_nanos() != 0);
                *exact = Some(duration);
            }
        }
        if let Some(bytes) = self.max_buffered_body_bytes.filter(|bytes| *bytes != 0) {
            if !(1..=16 * 1024 * 1024).contains(&bytes) {
                return Err("max_buffered_body_bytes must be 1..16777216".into());
            }
            self.config.limits.request_inspection_bytes = usize::try_from(bytes)?;
        }
        if let Some(bytes) = self.response_scan_bytes.filter(|bytes| *bytes != 0) {
            self.config.limits.response_inspection_bytes = usize::try_from(bytes.max(0))?;
        }
        self.config.validate(&directory.join("config.yml"))?;
        let timeout = self.inspect_timeout.as_deref().map_or(
            Ok::<Duration, Box<dyn Error>>(Duration::from_secs(1)),
            |input| parse_duration(input).ok_or_else(|| "invalid inspect_timeout".into()),
        )?;
        Ok((timeout, timeouts))
    }
}

impl LimitSiteSettings {
    pub(super) fn inherit(&mut self, defaults: &Self) {
        for (value, fallback) in [
            (&mut self.max_body_bytes, defaults.max_body_bytes),
            (&mut self.max_action_bytes, defaults.max_action_bytes),
            (&mut self.max_upload_bytes, defaults.max_upload_bytes),
            (&mut self.max_chunk_bytes, defaults.max_chunk_bytes),
            (
                &mut self.max_concurrent_requests,
                defaults.max_concurrent_requests,
            ),
        ] {
            if *value <= 0 {
                *value = fallback;
            }
        }
        if self.chunk_paths.as_ref().is_none_or(Vec::is_empty) {
            self.chunk_paths.clone_from(&defaults.chunk_paths);
        }
    }

    pub(super) fn validate(&self) -> bool {
        self.max_body_bytes >= 1
            && self.max_action_bytes >= 1
            && self.max_upload_bytes >= 0
            && self.max_chunk_bytes >= 0
            && self.max_concurrent_requests >= 0
    }
}

impl LimitSettings {
    pub(super) fn validate(&mut self) -> Result<(), Status> {
        if self.max_url_bytes < 1 || !(1..=256 * 1024).contains(&self.max_header_bytes) {
            return Err(Status::unknown(
                "positive URL limit and header limit <=256 KiB required",
            ));
        }
        if !self.defaults.validate() {
            return Err(Status::unknown("invalid body or concurrency limits"));
        }
        if let Some(sites) = &mut self.sites {
            for (name, settings) in sites {
                if name.is_empty() {
                    return Err(Status::unknown("empty site name"));
                }
                settings.inherit(&self.defaults);
                if !settings.validate() {
                    return Err(Status::unknown(format!(
                        "site {name}: invalid body or concurrency limits"
                    )));
                }
            }
        }
        Ok(())
    }
}
