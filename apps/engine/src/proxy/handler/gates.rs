//! Gates between screening and the body: crawlers, shielded paths, maintenance
//! and the browser challenge.

use super::*;

impl<'a> Exchange<'a> {
    /// Returns the request unless a gate answers it.
    pub(super) async fn pass_gates(
        &self,
        mut request: Request<Body>,
        admitted: &Admitted<'a>,
        screened: &Screened<'a>,
        scope: &Scope<'_>,
        method: &Method,
    ) -> Stage<Request<Body>> {
        let crawler_verdict = self
            .crawler_verdict(&mut request, admitted, screened.allowed_ip)
            .await?;
        self.module_shield(&mut request, admitted, scope, method)
            .await?;
        self.maintenance_gates(&mut request, admitted, screened, &crawler_verdict)
            .await?;
        self.module_challenge(&mut request, admitted, screened, &crawler_verdict)
            .await?;
        self.local_challenge(request, admitted, screened, scope, method, &crawler_verdict)
            .await
    }

    /// The crawler module's verdict, applying its denial.
    async fn crawler_verdict(
        &self,
        request: &mut Request<Body>,
        admitted: &Admitted<'a>,
        allowed_ip: bool,
    ) -> Stage<Option<modular_proxy::BotVerdict>> {
        let &Exchange {
            state,
            mode,
            modules,
            client_ip,
            ..
        } = self;
        let audit = &self.audit;
        let target_uri = admitted.target_uri.clone();
        let public_crawler_read = admitted.public_crawler_read;
        let remote_crawler = modules.filter(|clients| clients.crawler_enabled());
        let crawler_verdict = if !allowed_ip && let Some(clients) = remote_crawler {
            let verdict = match clients
                .crawler(
                    client_ip,
                    user_agent(request.headers()),
                    public_crawler_read,
                    target_uri.path(),
                )
                .await
            {
                Ok(verdict) => verdict,
                Err(status) => return Err(module_unavailable("crawler", status)),
            };
            if let Some(denial) = &verdict.denial
                && let Some(response) = state
                    .crawler_denial(
                        mode,
                        &audit,
                        denial.category,
                        denial.rule,
                        "",
                        denial.message,
                    )
                    .await
            {
                crate::proxy_metrics::block("crawler");
                record_module_blocked(
                    clients,
                    &audit,
                    "crawler",
                    denial.category,
                    denial.rule,
                    &format!("{}:{}", denial.category, denial.rule),
                    false,
                )
                .await;
                return Err(response);
            }
            Some(verdict)
        } else {
            None
        };
        Ok(crawler_verdict)
    }

    /// Cross-site protection of shielded paths when modules enforce policy.
    async fn module_shield(
        &self,
        request: &mut Request<Body>,
        admitted: &Admitted<'a>,
        scope: &Scope<'_>,
        method: &Method,
    ) -> Stage<()> {
        let &Exchange {
            state,
            mode,
            modules,
            ..
        } = self;
        let audit = &self.audit;
        let target_uri = admitted.target_uri.clone();
        let method = method.clone();
        let forwarded_proto = &admitted.forwarded_proto;
        if let Some(clients) = modules
            && scope.category_enabled("path_shield")
            && let Some(violation) = state.shield_violation(
                &target_uri,
                &method,
                request.headers(),
                original_authority(request.uri(), request.headers()).as_ref(),
                forwarded_proto.to_str().unwrap_or("http"),
            )
        {
            let (rule, _) = violation.decision();
            if let Some(response) = Detection::Shield(violation)
                .apply(&audit, mode, false)
                .await
            {
                crate::proxy_metrics::block("rule-engine");
                record_module_blocked(
                    clients,
                    &audit,
                    "rule-engine",
                    "path_shield",
                    rule,
                    &format!("path_shield:{rule}"),
                    false,
                )
                .await;
                return Err(response);
            }
        }
        Ok(())
    }

    /// Maintenance with a crawler verdict, then through the maintenance module.
    async fn maintenance_gates(
        &self,
        request: &mut Request<Body>,
        admitted: &Admitted<'a>,
        screened: &Screened<'a>,
        crawler_verdict: &Option<modular_proxy::BotVerdict>,
    ) -> Stage<()> {
        let &Exchange {
            state,
            site,
            modules,
            client_ip,
            ..
        } = self;
        let target_uri = admitted.target_uri.clone();
        let public_crawler_read = admitted.public_crawler_read;
        let modular_inspection = &screened.inspection;
        if let Some(verdict) = &crawler_verdict
            && let Some(response) = state
                .local_maintenance(
                    &site.site.name,
                    request.method(),
                    request.headers(),
                    target_uri.path(),
                    std::future::ready(verdict.search_crawler),
                )
                .await
        {
            return Err(response);
        }
        if let (Some(clients), Some(inspection)) = (modules, modular_inspection.as_ref())
            && clients.maintenance_enabled()
        {
            let suspend_maintenance = match &crawler_verdict {
                Some(verdict) => verdict.search_crawler,
                None => {
                    public_crawler_read
                        && state.verified_seo_bot(request.headers(), client_ip).await
                }
            };
            if !suspend_maintenance {
                match clients.maintenance(inspection).await {
                    Ok(Some(response)) => return Err(response),
                    Ok(None) => {}
                    Err(error) => return Err(module_unavailable("maintenance", error)),
                }
            }
        }
        Ok(())
    }

    async fn module_challenge(
        &self,
        mut request: &mut Request<Body>,
        admitted: &Admitted<'a>,
        screened: &Screened<'a>,
        crawler_verdict: &Option<modular_proxy::BotVerdict>,
    ) -> Stage<()> {
        let &Exchange {
            state,
            site,
            modules,
            client_ip,
            ..
        } = self;
        let public_crawler_read = admitted.public_crawler_read;
        let allowed_ip = screened.allowed_ip;
        let modular_inspection = &screened.inspection;
        let forwarded_proto = &admitted.forwarded_proto;
        if let (Some(clients), Some(inspection)) = (modules, modular_inspection.as_ref())
            && clients.challenge_enabled()
            && !allowed_ip
        {
            let verified = if let Some(verdict) = &crawler_verdict {
                verdict.verified
            } else if public_crawler_read && let Some(crawler) = &state.crawler {
                match crawler
                    .challenge_exempt(user_agent(request.headers()), client_ip, &site.site.name)
                    .await
                {
                    Ok(verified) => verified,
                    Err(_) => {
                        return Err(error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "crawler quota unavailable",
                        ));
                    }
                }
            } else {
                false
            };
            match clients
                .challenge(inspection, &mut request, &forwarded_proto, verified)
                .await
            {
                Ok(Some(response)) => return Err(response),
                Ok(None) => {}
                Err(error) => return Err(module_unavailable("challenge", error)),
            }
        }
        Ok(())
    }

    /// The built-in challenge. It consumes a proof submission.
    async fn local_challenge(
        &self,
        request: Request<Body>,
        admitted: &Admitted<'a>,
        screened: &Screened<'a>,
        scope: &Scope<'_>,
        method: &Method,
        crawler_verdict: &Option<modular_proxy::BotVerdict>,
    ) -> Stage<Request<Body>> {
        let &Exchange {
            state,
            site,
            mode,
            client_ip,
            ..
        } = self;
        let audit = &self.audit;
        let target_uri = admitted.target_uri.clone();
        let method = method.clone();
        let public_crawler_read = admitted.public_crawler_read;
        let allowed_ip = screened.allowed_ip;
        let forwarded_proto = &admitted.forwarded_proto;
        if let Some(challenge) = &state.challenge {
            let is_verify = request.uri().path() == challenge::VERIFY_PATH;
            let shielded =
                scope.category_enabled("path_shield") && state.paths.is_shielded(target_uri.path());
            let requires_page = method == Method::GET
                && !challenge.exempt(
                    &site.site.name,
                    target_uri.path(),
                    state.paths.is_static(target_uri.path()),
                );
            let eligible = mode == Mode::Block && !allowed_ip && (shielded || requires_page);
            if (is_verify || eligible) && challenge.enabled_for(&site.site.name).await {
                let decision = challenge.decision(&site.site.name);
                let authority = request
                    .uri()
                    .authority()
                    .map(|value| value.as_str())
                    .or_else(|| {
                        request
                            .headers()
                            .get(header::HOST)
                            .and_then(|host| host.to_str().ok())
                    })
                    .unwrap_or_default();
                let binding = challenge::Scope::new(
                    &site.site.name,
                    forwarded_proto.to_str().expect("proxy scheme"),
                    authority,
                    request.headers(),
                    client_ip,
                    &client_ip.to_string(),
                );
                let database = state.events.database.as_deref();
                if is_verify {
                    let response = challenge
                        .verify(&binding, request, database, &decision)
                        .await;
                    let reason = response
                        .headers()
                        .get("x-waf-challenge-failure")
                        .and_then(|v| v.to_str().ok());
                    if let Some(reason @ ("automation" | "interaction" | "solution")) = reason {
                        audit
                            .record_and_persist(
                                "js_challenge",
                                "proof-rejected",
                                "medium",
                                "blocked",
                                reason,
                            )
                            .await;
                    } else {
                        audit.observe(challenge::Observation::Challenged);
                    }
                    return Err(response);
                }
                let crawler_exempt = if let Some(verdict) = &crawler_verdict {
                    verdict.verified
                } else if decision.required
                    && public_crawler_read
                    && let Some(crawler) = &state.crawler
                {
                    match crawler
                        .challenge_exempt(user_agent(request.headers()), client_ip, &site.site.name)
                        .await
                    {
                        Ok(exempt) => exempt,
                        Err(err) => {
                            tracing::debug!(%err, "crawler quota unavailable");
                            return Err(error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "crawler quota unavailable",
                            ));
                        }
                    }
                } else {
                    false
                };
                if decision.required && !crawler_exempt {
                    // Ahead of clearance cookies and known-visitor exemptions.
                    if challenge::automated_client(request.headers()) {
                        let ray = audit.record(
                            "js_challenge",
                            "automation-client",
                            "medium",
                            "blocked",
                            "",
                        );
                        return Err(with_ray(
                            (
                                StatusCode::FORBIDDEN,
                                axum::Json(serde_json::json!({
                                    "error": "automated clients are not permitted",
                                    "reason": "automation",
                                })),
                            )
                                .into_response(),
                            ray,
                        ));
                    }
                    let Ok(assessment) = challenge
                        .assess(client_ip, &client_ip.to_string(), database, &decision)
                        .await
                    else {
                        return Err(error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "challenge state unavailable",
                        ));
                    };
                    let cleared = challenge.can_pass(&binding, request.headers(), &assessment)
                        || (!shielded
                            && challenge
                                .known(client_ip, &decision, database, &assessment)
                                .await);
                    if !cleared {
                        if shielded {
                            let ray = audit.record(
                                "path_shield",
                                "shield-clearance-required",
                                "medium",
                                "blocked",
                                "",
                            );
                            return Err(with_ray((StatusCode::FORBIDDEN, axum::Json(serde_json::json!({
                        "error": "access requires browser verification", "reason": "path_shield",
                    }))).into_response(), ray));
                        }
                        let ray = crate::events::ray_id();
                        audit.record(
                            "js_challenge",
                            "challenge-issued",
                            "medium",
                            "challenged",
                            &format!("ray={ray}"),
                        );
                        return Err(challenge.page(&binding, &ray, &assessment));
                    }
                }
            } else if is_verify {
                return Err(error(StatusCode::NOT_FOUND, "not found"));
            }
        }
        Ok(request)
    }
}
