//! Client policies and the rules that need only the request head.

use super::*;

/// What screening decided about a request it let through.
pub(super) struct Screened<'a> {
    pub allowed_ip: bool,
    /// The request as modules see it.
    pub inspection: Option<Inspection<'a>>,
    pub module_rules: Option<ModuleRules>,
    /// Whether the body still has to be inspected.
    pub inspect_requests: bool,
    /// A rule matched but monitor mode let the request continue.
    pub has_detection: bool,
}

impl<'a> Exchange<'a> {
    pub(super) async fn screen(
        &self,
        request: &mut Request<Body>,
        admitted: &Admitted<'a>,
        rules: &RuleSet,
        scope: &Scope<'_>,
        method: &Method,
    ) -> Stage<Screened<'a>> {
        let &Exchange {
            site,
            modules,
            client_ip,
            state,
            ..
        } = self;
        let target_uri = admitted.target_uri.clone();
        let mut allowed_ip = modules.is_none() && contains(&state.allow, client_ip);
        let modular_inspection = modules.map(|_| {
            let mut inspection = Inspection::new(&site.site.name, client_ip, &request, &target_uri);
            inspection.set_nextjs_image_hosts(&site.site.nextjs_image_hosts);
            inspection
        });
        let module_rules = self
            .consult_modules(request, &target_uri, &modular_inspection, &mut allowed_ip)
            .await?;
        let (inspect_requests, has_detection) = self
            .match_request_head(request, admitted, rules, scope, method, allowed_ip)
            .await?;
        Ok(Screened {
            allowed_ip,
            inspection: modular_inspection,
            module_rules,
            inspect_requests,
            has_detection,
        })
    }

    /// IP filter, rate limit, reputation and head rules of the modular runtime.
    async fn consult_modules(
        &self,
        request: &mut Request<Body>,
        target_uri: &Uri,
        modular_inspection: &Option<Inspection<'a>>,
        allowed_ip: &mut bool,
    ) -> Stage<Option<ModuleRules>> {
        let &Exchange {
            site,
            mode,
            modules,
            client_ip,
            ..
        } = self;
        let audit = &self.audit;
        let target_uri = target_uri.clone();
        let allowed_ip_result = allowed_ip;
        let mut allowed_ip = *allowed_ip_result;
        let mut module_rule_settings: Option<(Option<usize>, Option<usize>, Option<u64>, bool)> =
            None;
        if let (Some(clients), Some(inspection)) = (modules, modular_inspection.as_ref()) {
            let filter = clients.filter(inspection).await;
            let allowlisted = matches!(
                &filter,
                Ok(decision)
                    if decision.allowed && decision.reason.as_deref() == Some("allowlist")
            );
            if let Some(response) =
                module_gate(clients, &audit, "ip-filter", mode, filter, false, false).await
            {
                return Err(response);
            }
            allowed_ip = allowlisted;
            if !allowed_ip {
                let rate = clients.rate(inspection).await;
                if let Some(response) =
                    module_gate(clients, &audit, "rate-limit", mode, rate, false, false).await
                {
                    return Err(response);
                }
            }
            if !allowed_ip && let Some(reputation) = &clients.reputation {
                let started = Instant::now();
                let result = reputation.score(client_ip).await;
                crate::proxy_metrics::observe("reputation", started.elapsed(), result.is_err());
                match result {
                    Ok(true) => {
                        if mode == Mode::Monitor {
                            audit.record("reputation", "ip-ban", "medium", "monitored", "");
                            warn!(site = %audit.site, rule = "ip-ban", category = "reputation", action = "monitored", "WAF policy matched");
                            record_module_monitored(
                                clients,
                                &audit,
                                "reputation",
                                "reputation",
                                "reputation-ban",
                                "reputation:ip-ban",
                            )
                            .await;
                        } else {
                            if let Err(error) = clients
                                .observe_challenge(&site.site.name, client_ip, "blocked")
                                .await
                            {
                                warn!(code = %error.code(), "challenge observation failed");
                            }
                            return Err(module_rejection(
                                &audit,
                                "reputation",
                                &modular_proxy::Decision {
                                    allowed: false,
                                    status: Some(StatusCode::FORBIDDEN.as_u16()),
                                    reason: Some("reputation:ip-ban".into()),
                                    retry_after: None,
                                },
                                false,
                                Some(clients),
                            )
                            .await);
                        }
                    }
                    Ok(false) => {}
                    Err(error) => return Err(module_unavailable("reputation", error)),
                }
            }
            let rule_settings = match clients.rule_scan_settings().await {
                Ok(settings) => settings,
                Err(status) => return Err(module_unavailable("rule-engine", status)),
            };
            let mut request_inspection = inspection.clone();
            request_inspection.set_rules_version(rule_settings.2);
            if &target_uri != request.uri() {
                let mut original =
                    Inspection::new(&site.site.name, client_ip, &request, request.uri());
                original.set_nextjs_image_hosts(&site.site.nextjs_image_hosts);
                original.set_rules_version(rule_settings.2);
                if let Some(response) = module_gate(
                    clients,
                    &audit,
                    "rule-engine",
                    mode,
                    clients.inspect(&original, &[], None).await,
                    false,
                    false,
                )
                .await
                {
                    return Err(response);
                }
            }
            if let Some(response) = module_gate(
                clients,
                &audit,
                "rule-engine",
                mode,
                clients.inspect(&request_inspection, &[], None).await,
                false,
                false,
            )
            .await
            {
                return Err(response);
            }
            module_rule_settings = Some(rule_settings);
        }
        *allowed_ip_result = allowed_ip;
        Ok(module_rule_settings)
    }

    /// IP and User-Agent policy, Next.js checks, the rate limit and head rules of
    /// the single binary. Returns whether the body is inspected and whether
    /// anything matched.
    async fn match_request_head(
        &self,
        request: &mut Request<Body>,
        admitted: &Admitted<'a>,
        rules: &RuleSet,
        scope: &Scope<'_>,
        method: &Method,
        allowed_ip: bool,
    ) -> Stage<(bool, bool)> {
        let &Exchange {
            state,
            site,
            mode,
            modules,
            client_ip,
            ..
        } = self;
        let audit = &self.audit;
        let target_uri = admitted.target_uri.clone();
        let method = method.clone();
        let content_length = admitted.content_length;
        let public_crawler_read = admitted.public_crawler_read;
        let detection = 'checks: {
            let ua = request
                .headers()
                .get(header::USER_AGENT)
                .map(|value| String::from_utf8_lossy(value.as_bytes()))
                .unwrap_or_default();
            if !allowed_ip {
                if modules.is_none() && contains(&state.block, client_ip) {
                    break 'checks Some(Detection::Ip);
                }
                if let Some(store) = &state.reputation
                    && store.is_banned(client_ip).await
                {
                    break 'checks Some(Detection::Reputation);
                }
                if let Some(response) = state
                    .check_crawler(
                        mode,
                        &ua,
                        client_ip,
                        public_crawler_read,
                        target_uri.path(),
                        &audit,
                    )
                    .await
                {
                    return Err(response);
                }
            }
            if modules.is_some() {
                break 'checks None;
            }
            if !allowed_ip && ua.is_empty() && state.block_empty_user_agent {
                break 'checks Some(Detection::MissingUserAgent);
            }
            if let Some(rule) = rules.user_agent(&ua, &scope) {
                break 'checks Some(Detection::Rule(rule));
            }
            if scope.category_enabled(nextjs::CATEGORY) {
                let path = nextjs::path(&target_uri);
                let normalized_scope = (path != target_uri.path()).then(|| {
                    Scope::decoded(&state.categories, &state.exclusions, method.as_str(), &path)
                });
                let nextjs_scope = normalized_scope.as_ref().unwrap_or(&scope);
                if path == "/_next/image"
                    && nextjs_scope.permits_check(nextjs::CATEGORY, "nextjs-image-private-target")
                    && nextjs::image_target_dns_denied(
                        target_uri.query().unwrap_or_default(),
                        &site.site.nextjs_image_hosts,
                        Duration::from_millis(500),
                    )
                    .await
                {
                    break 'checks Some(Detection::NextJs("nextjs-image-private-target"));
                }
                if let Some(name) = nextjs::inspect(
                    &target_uri,
                    &path,
                    &method,
                    request.headers(),
                    content_length.unwrap_or(0),
                    site.site
                        .max_action_bytes
                        .unwrap_or(state.limits.max_action_bytes),
                    nextjs_scope,
                ) {
                    break 'checks Some(Detection::NextJs(name));
                }
            }
            if !allowed_ip {
                match state
                    .limiter
                    .decide(
                        &site.site.name,
                        crate::client_ip::rate_limit_key(client_ip),
                        target_uri.path(),
                        &method,
                        request.headers(),
                    )
                    .await
                {
                    RateDecision::Allow => {}
                    RateDecision::Limited(violation) => {
                        break 'checks Some(Detection::Rate(violation));
                    }
                    RateDecision::Unavailable => {
                        return Err(error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "rate limiter unavailable",
                        ));
                    }
                }
            }
            let original_scope = (&target_uri != request.uri()).then(|| {
                Scope::new(
                    &state.categories,
                    &state.exclusions,
                    &method,
                    request.uri().path(),
                )
            });
            original_scope
                .as_ref()
                .and_then(|scope| rules.request_head(request.uri(), request.headers(), scope))
                .or_else(|| rules.request_head(&target_uri, request.headers(), &scope))
                .map(Detection::Rule)
        };
        let inspect_requests = detection.is_none() || mode == Mode::Monitor;
        let has_detection = detection.is_some();
        if let Some(detection) = detection
            && let Some(response) = detection.apply(&audit, mode, false).await
        {
            return Err(response);
        }
        Ok((inspect_requests, has_detection))
    }
}
