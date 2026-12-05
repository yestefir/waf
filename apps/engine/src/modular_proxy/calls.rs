use super::*;

pub(super) async fn timed_call<T: DeserializeOwned>(
    stage: &str,
    client: &Client,
    method: &str,
    input: impl Serialize,
    timeout: Duration,
) -> Result<T, Status> {
    let started = Instant::now();
    let result = client.call_with_timeout(method, input, timeout).await;
    crate::proxy_metrics::observe(stage, started.elapsed(), result.is_err());
    result
}

impl Decision {
    pub fn status(&self) -> StatusCode {
        self.status
            .and_then(|code| StatusCode::from_u16(code).ok())
            .filter(|status| status.is_client_error() || status.is_server_error())
            .unwrap_or(StatusCode::SERVICE_UNAVAILABLE)
    }
}

impl Clients {
    pub fn stop_token(&self) -> CancellationToken {
        self.host.context()
    }

    pub(super) async fn connect(
        host: &Host,
        timeout: Duration,
        crawler_timeout: Duration,
        bots: BotPolicy,
    ) -> Result<Self, Status> {
        let ip = host.service("client-ip")?;
        let limits = host.service("request-limits")?;
        let rate = host.service("rate-limit")?;
        let filter = host.service("ip-filter")?;
        let rules = host.service("rule-engine")?;
        let maintenance = host.optional_service("maintenance")?;
        let challenge = host.optional_service("challenge")?;
        let crawler = host.optional_service("crawler")?;
        let reputation = host.optional_service("reputation")?;
        let identity = host.optional_service("identity")?;
        let events = host.optional_service("events")?;
        let postgres = host.optional_service("postgres")?;
        let required = [
            ("client-ip", &ip),
            ("request-limits", &limits),
            ("rate-limit", &rate),
            ("ip-filter", &filter),
            ("rule-engine", &rules),
        ];
        for (id, client) in required.into_iter().chain(
            [
                ("maintenance", maintenance.as_ref()),
                ("challenge", challenge.as_ref()),
                ("crawler", crawler.as_ref()),
                ("reputation", reputation.as_ref()),
                ("identity", identity.as_ref()),
                ("events", events.as_ref()),
                ("postgres", postgres.as_ref()),
            ]
            .into_iter()
            .filter_map(|(id, client)| client.map(|client| (id, client))),
        ) {
            let status: ModuleStatus = client
                .call_with_timeout("runtime.status", (), timeout)
                .await?;
            if !status.ready {
                return Err(Status::unknown(format!("{id} not ready")));
            }
        }
        let settings: RuleSettings = rules
            .call_with_timeout("rules.settings", (), timeout)
            .await?;
        if !(crate::body_inspect::MIN_STREAM_SAMPLE_BYTES..=256 * 1024)
            .contains(&settings.max_inspect_bytes)
        {
            return Err(Status::unknown("invalid rule inspection limit"));
        }
        let mut limit: LimitSettings = limits
            .call_with_timeout("request-limits.settings", (), timeout)
            .await?;
        limit.validate()?;
        Ok(Self {
            host: host.clone(),
            ip,
            limits,
            rate,
            filter,
            rules,
            maintenance,
            challenge,
            crawler,
            reputation: reputation
                .map(|client| Arc::new(reputation::rpc::Peer::new(client, timeout))),
            identity,
            events,
            postgres,
            crawler_timeout,
            bots,
            timeout,
            sample_bytes: settings.max_inspect_bytes,
            max_header_bytes: limit.max_header_bytes as usize,
        })
    }

    pub async fn resolve(&self, request: &HeaderMap, peer: SocketAddr) -> Result<Resolved, Status> {
        let headers = encode_headers(request, |key| {
            matches!(key, "x-forwarded-for" | "cf-connecting-ip")
        });
        timed_call(
            "client-ip",
            &self.ip,
            "client-ip.resolve",
            json!({"remote_addr": peer, "header": headers}),
            self.timeout,
        )
        .await
    }

    pub async fn identity_assertion(&self, ip: IpAddr) -> Result<Option<String>, Status> {
        let Some(identity) = &self.identity else {
            return Ok(None);
        };
        let result: Assertion = identity
            .call_with_timeout("identity.assert", json!({"ip":ip}), self.timeout)
            .await?;
        if result.assertion.len() > 8192
            || !result.assertion.starts_with("v1.")
            || result.assertion.contains(['\r', '\n'])
        {
            return Err(Status::invalid_argument("invalid identity assertion"));
        }
        Ok(Some(result.assertion))
    }

    pub async fn record_request(&self) {
        if let Some(events) = &self.events
            && let Err(error) = events
                .call_with_timeout::<_, Value>("events.count-request", json!({}), self.timeout)
                .await
        {
            tracing::warn!(code = %error.code(), "event request count failed");
        }
        if let Some(postgres) = &self.postgres
            && let Err(error) = postgres
                .call_with_timeout::<_, Value>("postgres.requests.add", json!({}), self.timeout)
                .await
        {
            tracing::warn!(code = %error.code(), "PostgreSQL request count failed");
        }
    }

    pub async fn record_blocked(
        &self,
        event: Value,
        site: &str,
        ip: IpAddr,
        reason: &str,
        stage: &str,
        emit: bool,
    ) {
        if let Some(events) = &self.events
            && let Err(error) = events
                .call_with_timeout::<_, Value>("events.add", event.clone(), self.timeout)
                .await
        {
            tracing::warn!(code = %error.code(), "event write failed");
        }
        if let Some(postgres) = &self.postgres {
            match postgres
                .call_with_timeout::<_, Value>(
                    "postgres.events.add",
                    json!({"event":event}),
                    self.timeout,
                )
                .await
            {
                Ok(result) if result["queued"] == false => {
                    tracing::warn!("PostgreSQL event queue full; event dropped")
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(code = %error.code(), "PostgreSQL event write failed")
                }
            }
        }
        if emit
            && let Err(error) = self.host.emit(
                "request.blocked",
                json!({
                    "site":site,"ip":ip,"client_ip":ip,"reason":reason,"stage":stage
                }),
            )
        {
            tracing::warn!(code = %error.code(), "blocked event delivery failed");
        }
    }

    pub fn limit_input(
        site: &str,
        request: &Request<Body>,
        content_length: Option<u64>,
        nextjs_active: bool,
    ) -> Result<Value, Status> {
        let body = request.body().size_hint().exact() != Some(0);
        let length = match content_length {
            Some(value) => i64::try_from(value)
                .map_err(|_| Status::invalid_argument("invalid content length"))?,
            None if body => -1,
            None => 0,
        };
        let host = request
            .uri()
            .authority()
            .map(|value| value.as_str())
            .or_else(|| {
                request
                    .headers()
                    .get(header::HOST)
                    .and_then(|value| value.to_str().ok())
            });
        let header_bytes = 8
            + host.map_or(0, str::len)
            + request
                .headers()
                .iter()
                .filter(|(name, _)| **name != header::HOST)
                .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
                .sum::<usize>();
        Ok(json!({
            "site": site, "method": request.method().as_str(),
            "uri": request.uri().path_and_query().map_or("/", |uri| uri.as_str()),
            "path": percent_decode_str(request.uri().path()).decode_utf8_lossy(),
            "content_type": request.headers().get(header::CONTENT_TYPE).map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned()).unwrap_or_default(),
            "next_action": nextjs_active && request.headers().get("next-action").is_some_and(|value| !String::from_utf8_lossy(value.as_bytes()).trim().is_empty()),
            "length": length, "has_body": body, "header_bytes": header_bytes,
        }))
    }

    pub async fn limits(&self, input: Value) -> Result<RequestPolicy, Status> {
        timed_call(
            "request-limits",
            &self.limits,
            "request-limits.check",
            input,
            self.timeout,
        )
        .await
    }

    pub async fn rate(&self, inspect: &Inspection<'_>) -> Result<Decision, Status> {
        timed_call(
            "rate-limit",
            &self.rate,
            "request.inspect",
            json!({
                "site": inspect.site,
                "client_ip": inspect.client_ip,
                "method": inspect.method,
                "uri": inspect.uri,
                "header": inspect.header,
            }),
            self.timeout,
        )
        .await
    }

    pub async fn filter(&self, inspect: &Inspection<'_>) -> Result<Decision, Status> {
        timed_call(
            "ip-filter",
            &self.filter,
            "ipfilter.inspect",
            inspect,
            self.timeout,
        )
        .await
    }
}

impl Admission {
    pub fn acquire(active: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (limit == 0 || count < limit).then_some(())?;
                count.checked_add(1)
            })
            .ok()?;
        Some(Self(active.clone()))
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}
