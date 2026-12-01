use super::*;

impl AppState {
    pub(super) async fn verified_seo_bot(&self, headers: &HeaderMap, ip: IpAddr) -> bool {
        let Some(verifier) = self.crawler.as_ref() else {
            return false;
        };
        verifier.verified_seo(user_agent(headers), ip).await
    }

    pub(super) async fn local_maintenance(
        &self,
        site: &str,
        method: &Method,
        headers: &HeaderMap,
        path: &str,
        bypass: impl std::future::Future<Output = bool>,
    ) -> Option<Response<Body>> {
        let store = self.maintenance.as_ref()?;
        let Ok(active) = store.active(site, None).await else {
            return Some(
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::CACHE_CONTROL, "no-store")],
                    axum::Json(serde_json::json!({"error": "maintenance state unavailable"})),
                )
                    .into_response(),
            );
        };
        if let Some(version) = active
            && !store.exempt(method.as_str(), path)
            && let Some(response) = store.gate(site, method, headers, version).await
            && !bypass.await
        {
            return Some(response);
        }
        None
    }

    pub(super) async fn check_crawler(
        &self,
        mode: Mode,
        ua: &str,
        ip: IpAddr,
        public_read: bool,
        path: &str,
        audit: &Audit<'_>,
    ) -> Option<Response<Body>> {
        let verifier = self.crawler.as_deref()?;
        if self.categories.get(crawler::FAKE).copied().unwrap_or(true) {
            match verifier.check(ua, ip).await {
                crawler::Claim::Verified { name, fresh: true } => {
                    audit.record("verified_crawler", &name, "medium", "allowed", "");
                }
                crawler::Claim::Mismatch { .. } => {
                    if let Some(response) = self
                        .crawler_denial(
                            mode,
                            audit,
                            crawler::FAKE,
                            "fake-search-bot-spoof",
                            "impersonation: IP failed reverse DNS verification",
                            "fake search crawler rejected",
                        )
                        .await
                    {
                        return Some(response);
                    }
                }
                _ => {}
            }
        }
        if !self.categories.get(crawler::AI).copied().unwrap_or(true) {
            return None;
        }
        if let Some(bot) = crawler::ai_crawler(ua) {
            let impostor = verifier.published.impostor(ua, ip);
            let verified = verifier.verified_seo(ua, ip).await;
            if verifier.allow_ai_crawlers
                && crawler::search_crawler(ua)
                && public_read
                && verified
                && !impostor
            {
                return None;
            }
            let detail = if impostor {
                format!("bot={bot}; address is outside the operator's published ranges")
            } else {
                format!("bot={bot}")
            };
            return self
                .crawler_denial(
                    mode,
                    audit,
                    crawler::AI,
                    "ai-crawler-blocked",
                    &detail,
                    "ai crawlers are not permitted",
                )
                .await;
        }
        if path != "/health"
            && let Some(scraper) = crawler::scraper(ua)
        {
            return self
                .crawler_denial(
                    mode,
                    audit,
                    crawler::AI,
                    "automated-scraper-blocked",
                    &format!("scraper={scraper}"),
                    "automated scrapers are not permitted",
                )
                .await;
        }
        None
    }

    pub(super) async fn crawler_denial(
        &self,
        mode: Mode,
        audit: &Audit<'_>,
        category: &str,
        rule: &str,
        detail: &str,
        message: &str,
    ) -> Option<Response<Body>> {
        let blocking = mode == Mode::Block;
        let action = if blocking { "blocked" } else { "monitored" };
        let ray = if blocking {
            audit
                .record_and_persist(category, rule, "medium", action, detail)
                .await
        } else {
            audit.record(category, rule, "medium", action, detail)
        };
        blocking.then(|| {
            with_ray(
                (
                    StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({"error": message, "reason": category})),
                )
                    .into_response(),
                ray,
            )
        })
    }

    pub(super) async fn shield_response(
        &self,
        mode: Mode,
        audit: &Audit<'_>,
        target: &axum::http::Uri,
        method: &Method,
        headers: &HeaderMap,
        authority: Option<&HeaderValue>,
        scheme: &str,
    ) -> Option<Response<Body>> {
        if let Some(violation) = self.shield_violation(target, method, headers, authority, scheme) {
            Detection::Shield(violation).apply(audit, mode, false).await
        } else {
            None
        }
    }

    pub(super) fn shield_violation(
        &self,
        target: &axum::http::Uri,
        method: &Method,
        headers: &HeaderMap,
        authority: Option<&HeaderValue>,
        scheme: &str,
    ) -> Option<ShieldViolation> {
        let authority = authority.and_then(|value| {
            value
                .to_str()
                .ok()?
                .parse::<axum::http::uri::Authority>()
                .ok()
        });
        let host = authority.as_ref().map_or("", |authority| authority.host());
        let port = authority
            .as_ref()
            .and_then(|authority| authority.port_u16());
        self.paths.shield(
            target,
            method,
            headers,
            scheme,
            host,
            port,
            &self.trusted_domains,
        )
    }
}
