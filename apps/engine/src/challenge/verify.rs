use super::*;

impl Challenge {
    pub async fn verify(
        &self,
        scope: &Scope,
        request: http::Request<Body>,
        database: Option<&Database>,
        decision: &Decision,
    ) -> Response<Body> {
        self.verify_with_context(scope, request, database, decision, None)
            .await
    }

    pub async fn verify_with_context(
        &self,
        scope: &Scope,
        request: http::Request<Body>,
        database: Option<&Database>,
        decision: &Decision,
        context: Option<&CallContext>,
    ) -> Response<Body> {
        self.attempts.fetch_add(1, Relaxed);
        let response = self
            .handle_proof(scope, request, database, decision, context)
            .await;
        if let Some(reason) = response
            .headers()
            .get("x-waf-challenge-failure")
            .and_then(|value| value.to_str().ok())
        {
            self.record_rejection(reason);
        }
        response
    }

    pub(super) async fn handle_proof(
        &self,
        scope: &Scope,
        request: http::Request<Body>,
        database: Option<&Database>,
        decision: &Decision,
        context: Option<&CallContext>,
    ) -> Response<Body> {
        if request.method() != Method::POST {
            let mut response = reject(
                StatusCode::METHOD_NOT_ALLOWED,
                "method",
                "method not allowed",
            );
            response
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("POST"));
            return response;
        }
        if !scope.allows_origin(request.headers()) {
            return reject(
                StatusCode::FORBIDDEN,
                "origin",
                "cross-origin verification forbidden",
            );
        }
        if request
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|value| {
                !value
                    .to_str()
                    .ok()
                    .and_then(|text| text.parse::<mime::Mime>().ok())
                    .is_some_and(|media| {
                        media.type_() == mime::APPLICATION && media.subtype() == mime::JSON
                    })
            })
        {
            return reject(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "content_type",
                "JSON body required",
            );
        }
        if let Some(encoding) = request.headers().get(header::CONTENT_ENCODING) {
            let encoding = encoding.to_str().unwrap_or("").trim();
            if !encoding.is_empty() && !encoding.eq_ignore_ascii_case("identity") {
                return reject(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "content_encoding",
                    "encoded request bodies are not supported",
                );
            }
        }
        let automated = automated_client(request.headers());
        let body =
            match tokio::time::timeout(Duration::from_secs(5), to_bytes(request.into_body(), 4096))
                .await
            {
                Ok(Ok(body)) => body,
                Ok(Err(error)) => {
                    let too_large = std::error::Error::source(&error)
                        .is_some_and(|source| source.is::<http_body_util::LengthLimitError>());
                    return if too_large {
                        reject(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "body_size",
                            "verification body too large",
                        )
                    } else {
                        reject(StatusCode::BAD_REQUEST, "body", "bad request")
                    };
                }
                Err(_) => {
                    return reject(
                        StatusCode::REQUEST_TIMEOUT,
                        "body",
                        "verification body timed out",
                    );
                }
            };
        let normalized = waf::module::go_json_lossy_bytes(&body);
        let Ok(mut proof) = serde_json::from_slice::<Submission>(&normalized) else {
            return reject(StatusCode::BAD_REQUEST, "body", "bad request");
        };
        proof.behavior.webdriver |= automated;
        match self
            .verify_proof(scope, proof, database, decision, context)
            .await
        {
            Ok(cookie) => {
                self.verified.fetch_add(1, Relaxed);
                let mut response = json_response(StatusCode::OK, serde_json::json!({"ok":true}));
                response
                    .headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                response.headers_mut().insert(
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                );
                response.headers_mut().insert(
                    header::SET_COOKIE,
                    HeaderValue::from_bytes(cookie.as_bytes()).expect("valid challenge cookie"),
                );
                response
            }
            Err(error) => error.into_response(),
        }
    }

    pub(super) async fn verify_proof(
        &self,
        scope: &Scope,
        proof: Submission,
        database: Option<&Database>,
        decision: &Decision,
        context: Option<&CallContext>,
    ) -> Result<String, Rejection> {
        let forbidden = |reason, message| rejection(StatusCode::FORBIDDEN, reason, message);
        let payload = self
            .decode(&proof.token)
            .ok_or_else(|| forbidden("token", "invalid token"))?;
        let fields: Vec<_> = payload.split('|').collect();
        let [
            "challenge2",
            timestamp,
            ip,
            difficulty,
            mode,
            target,
            binding,
        ] = fields.as_slice()
        else {
            return Err(forbidden("token_type", "invalid token type"));
        };
        let timestamp = timestamp
            .parse::<i64>()
            .map_err(|_| forbidden("token", "invalid token"))?;
        let difficulty = difficulty
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=20).contains(n))
            .ok_or_else(|| forbidden("token", "invalid token"))?;
        let mode = ProofMode::parse(mode).ok_or_else(|| forbidden("token", "invalid token"))?;
        if !matches_ip(ip, scope.ip) {
            return Err(forbidden("ip", "ip mismatch"));
        }
        if *binding != scope.fingerprint {
            return Err(forbidden("scope", "challenge scope mismatch"));
        }
        let age = OffsetDateTime::now_utc()
            .unix_timestamp_nanos()
            .saturating_sub(i128::from(timestamp) * 1_000_000);
        if !(-i128::from(SKEW_MS) * 1_000_000..=i128::from(FRESH_MS) * 1_000_000).contains(&age) {
            return Err(forbidden("expired", "token expired"));
        }
        let assessment = self
            .assess_with_context(scope.ip, &scope.raw_ip, database, decision, context)
            .await
            .map_err(|_| storage_error())?;
        if timestamp <= assessment.signal.cutoff() {
            return Err(forbidden("risk", "risk elevated"));
        }
        if !mode.satisfies(assessment.mode) || difficulty < assessment.difficulty {
            return Err(forbidden("difficulty", "difficulty mismatch"));
        }
        if proof.target_id != *target {
            return Err(forbidden("target", "challenge target mismatch"));
        }
        if proof.behavior.webdriver {
            if self.mark_risk(&scope.raw_ip, context).await.is_err() {
                return Err(storage_error());
            }
            return Err(forbidden("automation", "automated browser detected"));
        }
        if mode == ProofMode::Interactive {
            if !proof.behavior.valid() {
                if self.mark_risk(&scope.raw_ip, context).await.is_err() {
                    return Err(storage_error());
                }
                return Err(forbidden("interaction", "interaction verification failed"));
            }
            if age < 500_000_000
                || i128::from(proof.behavior.elapsed_ms) * 1_000_000 > age + 250_000_000
            {
                return Err(forbidden("interaction_time", "interaction timing mismatch"));
            }
        }
        if !valid_pow(&proof.token, &proof.nonce, difficulty) {
            if self.mark_risk(&scope.raw_ip, context).await.is_err() {
                return Err(storage_error());
            }
            return Err(forbidden("solution", "invalid solution"));
        }
        self.consume(&proof.token, context).await?;
        let risk = self
            .risk_with_context(scope.ip, &scope.raw_ip, database, context)
            .await
            .map_err(|_| storage_error())?;
        if timestamp <= risk.cutoff() {
            return Err(forbidden("risk", "new risk detected"));
        }
        let issued = now_ms();
        let trust_ttl = if assessment.level == risk::Level::Clean {
            self.trust_ttl
        } else {
            self.trust_ttl.min(self.risky_ttl)
        };
        if !grants::grant_proof_with_context(self, &scope.raw_ip, timestamp, trust_ttl, context)
            .await
            .map_err(|_| storage_error())?
        {
            return Err(forbidden("risk", "new risk detected"));
        }
        let ttl = if assessment.level != risk::Level::Clean
            || risk.observed_at > issued - self.risky_ttl * 1000
        {
            self.ttl.min(self.risky_ttl)
        } else {
            self.ttl
        };
        let token = self.sign(&format!(
            "clearance2|{}|{issued}|{}|{}|{difficulty}|{}",
            issued / 1000 + ttl,
            scope.raw_ip,
            scope.fingerprint,
            mode.label()
        ));
        let secure = if scope.secure { "; Secure" } else { "" };
        let solve_ns = age.max(0) as u64;
        self.solve_sum_ns.fetch_add(solve_ns, Relaxed);
        for (upper, count) in BUCKETS.iter().zip(&self.solve_buckets) {
            if age <= i128::from(*upper) * 1_000_000 {
                count.fetch_add(1, Relaxed);
            }
        }
        Ok(format!(
            "{COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl}{secure}"
        ))
    }

    pub(super) async fn consume(
        &self,
        token: &str,
        context: Option<&CallContext>,
    ) -> Result<(), Rejection> {
        let digest = digest(&SHA256, token.as_bytes());
        let mut hash = [0; 32];
        hash.copy_from_slice(digest.as_ref());
        let replay = || rejection(StatusCode::FORBIDDEN, "replay", "token replay detected");
        let now = Instant::now();
        {
            let mut local = self.local.lock().expect("challenge state");
            while local
                .expiry
                .peek()
                .is_some_and(|Reverse((expiry, _))| *expiry <= now)
            {
                if let Some(Reverse((expiry, expired_hash))) = local.expiry.pop()
                    && local.used.get(&expired_hash) == Some(&expiry)
                {
                    local.used.remove(&expired_hash);
                }
            }
            if local.used.get(&hash).is_some_and(|expiry| *expiry > now) {
                return Err(replay());
            }
            if local.used.len() >= self.max_entries {
                return Err(rejection(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "capacity",
                    "verification capacity exhausted",
                ));
            }
            let expiry = now + Duration::from_millis((FRESH_MS + SKEW_MS) as u64);
            local.used.insert(hash, expiry);
            local.expiry.push(Reverse((expiry, hash)));
        }
        if let Some(redis) = &self.redis {
            let direct = redis.is_direct();
            let now_ns = OffsetDateTime::now_utc().unix_timestamp_nanos() as u64;
            if direct && now_ns < self.nonce_retry_at.load(Relaxed) {
                return Err(storage_error());
            }
            let key = format!("{}:nonce:{}", self.prefix, hex(&hash));
            let request = redis.compare_and_swap_for(context, &key, None, "used", REPLAY_TTL);
            let consumed = if direct {
                match tokio::time::timeout(Duration::from_millis(200), request).await {
                    Ok(Ok(consumed)) => Some(consumed),
                    _ => None,
                }
            } else {
                match request.await {
                    Ok(consumed) => Some(consumed),
                    Err(_) => None,
                }
            };
            match consumed {
                Some(true) => return Ok(()),
                Some(false) => return Err(replay()),
                None if direct => {
                    self.nonce_retry_at.store(
                        (OffsetDateTime::now_utc().unix_timestamp_nanos() + 1_000_000_000) as u64,
                        Relaxed,
                    );
                    self.record_storage_error();
                    return Err(storage_error());
                }
                None => {
                    self.record_storage_error();
                    return Err(storage_error());
                }
            }
        }
        Ok(())
    }
}

pub(super) fn valid_pow(token: &str, nonce: &str, difficulty: u32) -> bool {
    if nonce.parse::<u64>().is_err() {
        return false;
    }
    let mut hash = Context::new(&SHA256);
    hash.update(token.as_bytes());
    hash.update(b":");
    hash.update(nonce.as_bytes());
    let sum = hash.finish();
    let bytes = sum.as_ref();
    let full = (difficulty / 8) as usize;
    bytes[..full].iter().all(|byte| *byte == 0) && bytes[full].leading_zeros() >= difficulty % 8
}

/// Whether the request headers announce browser automation. Browsers driven in
/// headed mode send ordinary headers and are only caught by the challenge page.
pub fn automated_client(headers: &HeaderMap) -> bool {
    const MARKERS: [&str; 5] = [
        "headlesschrome",
        "playwright",
        "puppeteer",
        "phantomjs",
        "selenium",
    ];
    [header::USER_AGENT.as_str(), "sec-ch-ua"]
        .into_iter()
        .flat_map(|name| headers.get_all(name))
        .any(|value| {
            let value = String::from_utf8_lossy(value.as_bytes()).to_ascii_lowercase();
            MARKERS.iter().any(|marker| value.contains(marker))
        })
}
