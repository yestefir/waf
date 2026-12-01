use super::*;

impl Service {
    pub(super) async fn observe(
        &self,
        context: &CallContext,
        site: &str,
        _ip: IpAddr,
        client_ip: &str,
        kind: &str,
    ) -> Result<(), Status> {
        if site.is_empty() {
            return Err(Status::unknown("challenge site required"));
        }
        let observation = match kind {
            "clean" => Observation::Clean,
            "blocked" => Observation::Blocked,
            "challenged" => Observation::Challenged,
            _ => return Err(Status::unknown("invalid challenge observation")),
        };
        let mut storage_failed = false;
        if matches!(observation, Observation::Blocked) {
            let now = now_ms();
            self.challenge.record_risk(client_ip, now);
            if super::super::grants::mark_shared_risk_with_context(
                &self.challenge,
                client_ip,
                now,
                self.challenge.risk_retention(),
                Some(context),
            )
            .await
            .is_err()
            {
                self.challenge.record_storage_error();
                storage_failed = true;
            }
        }
        if let Some(adaptive) = &self.challenge.adaptive {
            adaptive.observe_raw(site, client_ip, observation);
        }
        let mut gear_error = None;
        if let Some(gear) = &self.gear {
            if let Err(error) = peer_call::<_, Value>(
                gear,
                context,
                "challenge.observe",
                json!({
                    "site": site, "client_ip": client_ip, "type": kind,
                }),
            )
            .await
            {
                gear_error = Some(error);
            }
        }
        if storage_failed {
            return Err(Status::unknown("shared challenge storage unavailable"));
        }
        gear_error.map_or(Ok(()), Err)?;
        Ok(())
    }

    pub(super) async fn decision(
        &self,
        context: &CallContext,
        site: &str,
        client_ip: &str,
        gateway: bool,
    ) -> Result<super::super::Decision, Status> {
        let mut decision = self.challenge.decision(site);
        if gateway && let Some(gear) = &self.gear {
            let always = self.challenge.always_for(site);
            decision = super::super::Decision::fixed(always, self.challenge.difficulty);
            let reply: GearReply = peer_call(
                gear,
                context,
                "challenge.gear",
                json!({
                    "site": site, "client_ip": client_ip, "always_challenge": always,
                }),
            )
            .await?;
            let required = reply.required.unwrap_or(always);
            let difficulty = reply.difficulty.unwrap_or(0);
            if !(0..=20).contains(&difficulty) {
                return Err(Status::unknown("invalid gear difficulty"));
            }
            decision.required = required;
            if always {
                decision.floor = difficulty as u32;
            } else if difficulty > 0 {
                decision.risk_base = difficulty as u32;
            }
        } else if gateway
            && !self.challenge.always_for(site)
            && !self.challenge.sites.contains_key(site)
        {
            return Err(Status::unknown("adaptive-only site not configured"));
        }
        Ok(decision)
    }

    pub(super) async fn dispatch(
        &self,
        context: &CallContext,
        operation: &str,
        raw: Box<RawValue>,
        payload_present: bool,
    ) -> Result<Value, Status> {
        match operation {
            "challenge.status" => {
                let mut status = self.challenge.stats();
                status["ready"] = json!(self.challenge.ready(Some(context)).await);
                return Ok(status);
            }
            "challenge.sites" => {
                let requested = decode_raw::<Option<Sites>>(
                    raw.as_ref(),
                    &[("sites", JsonFieldType::Strings)],
                    &[],
                )?
                .and_then(|requested| requested.sites)
                .unwrap_or_default();
                if requested.len() > 256 {
                    return Err(Status::unknown("too many sites requested"));
                }
                let sites = self
                    .challenge
                    .site_states_with_context(&requested, Some(context))
                    .await?;
                return Ok(json!({"sites": sites}));
            }
            "challenge.site.set" => {
                if !payload_present {
                    return Err(Status::unknown("unexpected end of JSON input"));
                }
                let change = decode_raw::<Option<Change>>(
                    raw.as_ref(),
                    &[
                        ("site", JsonFieldType::String),
                        ("enabled", JsonFieldType::Boolean),
                    ],
                    &["site"],
                )?
                .unwrap_or_default();
                if !valid_site_id(&change.site) {
                    return Err(Status::unknown("invalid site id"));
                }
                if change.enabled == Some(true)
                    && self.gear.is_none()
                    && !self.challenge.always_for(&change.site)
                {
                    return Err(Status::unknown(
                        "adaptive-only site challenge requires challenge-agear",
                    ));
                }
                let updated = if self.gear.is_some() {
                    self.challenge
                        .update_site_with_context(&change.site, change.enabled, Some(context))
                        .await
                        .map(Some)
                } else {
                    self.challenge
                        .set_site_with_context(&change.site, change.enabled, Some(context))
                        .await
                };
                if updated?.is_none() {
                    return Err(Status::unknown("challenge site update refused"));
                }
                let sites = self
                    .challenge
                    .site_states_with_context(std::slice::from_ref(&change.site), Some(context))
                    .await?;
                return Ok(json!({"sites": sites}));
            }
            "challenge.observe" => {
                if !payload_present {
                    return Err(Status::unknown("unexpected end of JSON input"));
                }
                let event = decode_raw::<Option<Event>>(
                    raw.as_ref(),
                    &[
                        ("site", JsonFieldType::String),
                        ("client_ip", JsonFieldType::String),
                        ("type", JsonFieldType::String),
                    ],
                    &["site", "client_ip", "type"],
                )?
                .unwrap_or_default();
                let ip = event
                    .client_ip
                    .parse::<IpAddr>()
                    .map_err(|_| Status::unknown("site and valid client_ip required"))?;
                if event.site.is_empty() {
                    return Err(Status::unknown("site and valid client_ip required"));
                }
                self.observe(
                    context,
                    &event.site,
                    ip.to_canonical(),
                    &event.client_ip,
                    &event.kind,
                )
                .await?;
                return Ok(json!({}));
            }
            "challenge.vouch" => {
                if !payload_present {
                    return Err(Status::unknown("unexpected end of JSON input"));
                }
                let request = decode_raw::<Option<super::super::grants::Vouch>>(
                    raw.as_ref(),
                    &[
                        ("old_ip", JsonFieldType::String),
                        ("new_ip", JsonFieldType::String),
                        ("ttl_seconds", JsonFieldType::Integer),
                    ],
                    &["old_ip", "new_ip", "ttl_seconds"],
                )?
                .unwrap_or_default();
                let vouched = self
                    .grants
                    .issue_with_context(&self.challenge, request, Some(context))
                    .await?;
                return Ok(json!({"vouched": vouched}));
            }
            _ => {}
        }
        if operation == "challenge.check"
            && let Some(redis) = &self.redis
        {
            if let Err(error) = check_redis_for(redis, context).await {
                self.challenge.record_storage_error();
                return Err(
                    if error.code() == tonic::Code::Unknown
                        && error.message() == "Redis service not ready"
                    {
                        Status::unknown(
                            "shared challenge storage unavailable: Redis service not ready",
                        )
                    } else {
                        storage_error(error)
                    },
                );
            }
        }
        if !payload_present {
            return Err(Status::unknown("unexpected end of JSON input"));
        }
        let input = decode_raw::<Option<Call>>(
            raw.as_ref(),
            &[
                ("site", JsonFieldType::String),
                ("method", JsonFieldType::String),
                ("uri", JsonFieldType::String),
                ("ip", JsonFieldType::String),
                ("host", JsonFieldType::String),
                ("header", JsonFieldType::Headers),
                ("body", JsonFieldType::String),
                ("verified", JsonFieldType::Boolean),
            ],
            &["site", "method", "uri", "ip", "host", "body", "verified"],
        )?
        .unwrap_or_default();
        let gateway = operation == "challenge.check";
        let ip = input.ip.parse::<IpAddr>().map_err(|_| {
            Status::unknown(if gateway {
                "site and valid resolved IP required"
            } else {
                "invalid client IP"
            })
        })?;
        if gateway && input.site.is_empty() {
            return Err(Status::unknown("site and valid resolved IP required"));
        }
        let ip = ip.to_canonical();
        let (method, target) = if gateway {
            let target = request_target(input.uri.as_deref().unwrap_or_default())?;
            if input.method.as_deref().unwrap_or_default().is_empty() {
                return Err(Status::unknown("method required"));
            }
            let method = input
                .method
                .as_deref()
                .and_then(|method| method.parse::<Method>().ok())
                .ok_or_else(|| Status::unknown("invalid challenge method"))?;
            (method, target)
        } else if operation == "challenge.verify" {
            (
                Method::POST,
                RequestTarget {
                    uri: Uri::from_static(VERIFY_PATH),
                    path: VERIFY_PATH.into(),
                },
            )
        } else {
            (
                Method::GET,
                RequestTarget {
                    uri: Uri::from_static("/"),
                    path: "/".into(),
                },
            )
        };
        let verified = input.verified && matches!(method, Method::GET | Method::HEAD);
        let verification = target.path == VERIFY_PATH;
        if operation == "challenge.verify" && input.body.len() > 64 * 1024 {
            return Err(Status::unknown("verification body exceeds 64 KiB"));
        }
        if matches!(operation, "challenge.page" | "challenge.clearance")
            && input.body.len() > 64 * 1024
        {
            return Err(Status::unknown("verification body exceeds 64 KiB"));
        }
        if gateway
            && !self
                .challenge
                .enabled_for_with_context(&input.site, Some(context))
                .await
        {
            return Ok(json!({"allowed": true}));
        }
        let decision = self
            .decision(context, &input.site, &input.ip, gateway)
            .await?;
        if gateway
            && !verification
            && (verified
                || self.challenge.exempt(&input.site, &target.path, false)
                || !decision.required)
        {
            return Ok(json!({"allowed": true}));
        }
        if gateway && verification && input.body.len() > 4096 {
            return Err(Status::unknown("verification body exceeds 4096 bytes"));
        }
        let headers = decode_go_headers(input.header.unwrap_or_default())?;
        let scheme = if headers.get("x-forwarded-proto").is_some_and(|value| {
            waf::module::go_json_field_eq(&String::from_utf8_lossy(value.as_bytes()), "https")
        }) {
            "https"
        } else {
            "http"
        };
        let scope = Scope::new(&input.site, scheme, &input.host, &headers, ip, &input.ip);
        let response = if verification {
            let mut request = Request::new(Body::from(input.body));
            *request.method_mut() = method;
            *request.uri_mut() = target.uri;
            *request.headers_mut() = headers;
            let response = self
                .challenge
                .verify_with_context(&scope, request, None, &decision, Some(context))
                .await;
            if gateway {
                let blocked = response
                    .headers()
                    .get("x-waf-challenge-failure")
                    .is_some_and(|reason| {
                        matches!(
                            reason.to_str(),
                            Ok("automation" | "interaction" | "solution")
                        )
                    });
                self.observe(
                    context,
                    &input.site,
                    ip,
                    &input.ip,
                    if blocked { "blocked" } else { "challenged" },
                )
                .await?;
            }
            response
        } else {
            let assessment = self
                .challenge
                .assess_with_context(ip, &input.ip, None, &decision, Some(context))
                .await
                .map_err(|_| Status::unknown("shared challenge storage unavailable"))?;
            // Automation gets the page but never a clearance or an exemption.
            let cleared = !super::super::automated_client(&headers)
                && (self.challenge.can_pass(&scope, &headers, &assessment)
                    || (gateway && self.challenge.known(ip, &decision, None, &assessment).await)
                    || (operation != "challenge.page"
                        && self.challenge.adaptive.is_some()
                        && assessment.level != super::super::risk::Level::Malicious
                        && self
                            .grants
                            .active_with_context(
                                &self.challenge,
                                &input.ip,
                                &assessment.signal,
                                Some(context),
                            )
                            .await?));
            if operation == "challenge.clearance" || (gateway && cleared) {
                return Ok(json!({"allowed": cleared}));
            }
            if gateway {
                self.observe(context, &input.site, ip, &input.ip, "challenged")
                    .await?;
            }
            self.challenge
                .page(&scope, &crate::events::ray_id(), &assessment)
        };
        if response
            .headers()
            .get("x-waf-challenge-failure")
            .is_some_and(|reason| reason.as_bytes().eq_ignore_ascii_case(b"storage"))
        {
            return Err(Status::unknown("shared challenge storage unavailable"));
        }
        page_result(gateway, response).await
    }
}

pub(super) async fn page_result(gateway: bool, response: Response<Body>) -> Result<Value, Status> {
    let page = Page::capture(response).await?;
    if gateway {
        Ok(json!(Gate {
            allowed: false,
            page: Some(page)
        }))
    } else {
        Ok(json!(page))
    }
}
