use super::*;

impl Clients {
    pub async fn ready(&self, _mode: crate::config::Mode) -> bool {
        if let Some(reputation) = &self.reputation
            && !reputation.ready().await
        {
            return false;
        }
        if self.reputation.is_some()
            && let Some(postgres) = &self.postgres
        {
            let status = postgres
                .call_with_timeout::<_, Value>("postgres.status", (), self.timeout)
                .await;
            if !status.is_ok_and(|status| status["ready"].as_bool() == Some(true)) {
                return false;
            }
        }
        if let Some(identity) = &self.identity {
            let result = identity
                .call_with_timeout::<_, ModuleStatus>("runtime.status", (), self.timeout)
                .await;
            if !result.is_ok_and(|status| status.ready) {
                return false;
            }
            let dependencies = identity
                .call_with_timeout::<_, Value>("identity.status", (), self.timeout)
                .await;
            if !dependencies.is_ok_and(|status| status["ready"].as_bool() == Some(true)) {
                return false;
            }
        }
        if let Some(challenge) = &self.challenge {
            let result = challenge
                .call_with_timeout::<_, Value>("challenge.status", (), self.timeout)
                .await;
            if !result.is_ok_and(|status| status["ready"].as_bool() == Some(true)) {
                return false;
            }
        }
        for client in [
            &self.ip,
            &self.limits,
            &self.rate,
            &self.filter,
            &self.rules,
        ]
        .into_iter()
        .chain(self.challenge.as_ref())
        .chain(self.crawler.as_ref())
        {
            let result = client
                .call_with_timeout::<_, ModuleStatus>("runtime.status", (), self.timeout)
                .await;
            if !result.is_ok_and(|status| status.ready) {
                return false;
            }
        }
        if let Some(client) = &self.maintenance {
            return client
                .call_with_timeout::<_, crate::maintenance::State>(
                    "maintenance.state",
                    (),
                    self.timeout,
                )
                .await
                .is_ok();
        }
        true
    }

    pub async fn maintenance(
        &self,
        request: &Inspection<'_>,
    ) -> Result<Option<Response<Body>>, Status> {
        let Some(client) = &self.maintenance else {
            return Ok(None);
        };
        let result: Gate = timed_call(
            "maintenance",
            client,
            "maintenance.check",
            json!({
                "site": request.site,
                "method": request.method,
                "uri": request.uri,
                "header": request.header.get("Cookie").map(|cookie| json!({"Cookie": cookie})),
            }),
            self.timeout,
        )
        .await?;
        if result.allowed {
            return Ok(None);
        }
        let page = result
            .page
            .filter(|page| page.status == 503)
            .ok_or_else(|| Status::failed_precondition("maintenance page must return 503"))?;
        page.into_response().map(Some)
    }

    pub fn maintenance_enabled(&self) -> bool {
        self.maintenance.is_some()
    }

    pub fn challenge_enabled(&self) -> bool {
        self.challenge.is_some()
    }

    pub fn crawler_enabled(&self) -> bool {
        self.crawler.is_some()
    }

    pub async fn crawler(
        &self,
        ip: IpAddr,
        ua: &str,
        public_read: bool,
        path: &str,
    ) -> Result<BotVerdict, Status> {
        let Some(client) = &self.crawler else {
            return Ok(BotVerdict::default());
        };
        let result: CheckResult<'static> = timed_call(
            "crawler",
            client,
            "crawler.verify",
            json!({"ip": ip, "user_agent": ua}),
            self.crawler_timeout,
        )
        .await?;
        Ok(self.bots.judge(result, public_read, path))
    }

    pub async fn observe_challenge(
        &self,
        site: &str,
        ip: IpAddr,
        kind: &str,
    ) -> Result<(), Status> {
        if let Some(client) = &self.challenge {
            client
                .call_with_timeout::<_, Value>(
                    "challenge.observe",
                    json!({
                        "site": site, "client_ip": ip, "type": kind,
                    }),
                    self.timeout,
                )
                .await?;
        }
        Ok(())
    }

    pub async fn challenge(
        &self,
        inspect: &Inspection<'_>,
        request: &mut Request<Body>,
        forwarded_proto: &HeaderValue,
        verified: bool,
    ) -> Result<Option<Response<Body>>, Status> {
        use crate::challenge::VERIFY_PATH;
        let Some(client) = &self.challenge else {
            return Ok(None);
        };
        let verification = request.uri().path() == VERIFY_PATH;
        let mut content = String::new();
        if verification {
            if request.method() != Method::POST {
                return Ok(Some(
                    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response(),
                ));
            }
            if request
                .headers()
                .get_all(header::CONTENT_ENCODING)
                .iter()
                .any(|value| !value.as_bytes().eq_ignore_ascii_case(b"identity"))
            {
                return Ok(Some(StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response()));
            }
            if request.body().size_hint().lower() > 4096 {
                return Ok(Some(StatusCode::PAYLOAD_TOO_LARGE.into_response()));
            }
            let body = std::mem::replace(request.body_mut(), Body::empty());
            content = match tokio::time::timeout(self.timeout, to_bytes(body, 4096)).await {
                Ok(Ok(body)) => match String::from_utf8(body.to_vec()) {
                    Ok(text) => text,
                    Err(_) => return Ok(Some(StatusCode::BAD_REQUEST.into_response())),
                },
                Ok(Err(_)) => return Ok(Some(StatusCode::PAYLOAD_TOO_LARGE.into_response())),
                Err(_) => return Ok(Some(StatusCode::REQUEST_TIMEOUT.into_response())),
            };
        }
        let mut headers = inspect.header.clone();
        headers.remove("X-Forwarded-Proto");
        if forwarded_proto == "https" {
            headers.insert("X-Forwarded-Proto".into(), vec!["https".into()]);
        }
        let host = request
            .uri()
            .authority()
            .map(|authority| authority.as_str())
            .or_else(|| {
                request
                    .headers()
                    .get(header::HOST)
                    .and_then(|host| host.to_str().ok())
            })
            .unwrap_or_default();
        let result: Gate = timed_call(
            "challenge",
            client,
            "challenge.check",
            json!({
                "site": inspect.site,
                "ip": inspect.client_ip,
                "host": host,
                "method": inspect.method,
                "uri": if verification { VERIFY_PATH } else { &inspect.uri },
                "header": headers,
                "body": content,
                "verified": verified,
            }),
            self.timeout,
        )
        .await?;
        if result.allowed {
            return Ok(verification.then(|| StatusCode::NOT_FOUND.into_response()));
        }
        let page = result
            .page
            .ok_or_else(|| Status::failed_precondition("missing challenge page"))?;
        page.into_response().map(Some)
    }
}

pub async fn status_response(
    host: Host,
    token: Option<String>,
    headers: HeaderMap,
    timeout: Duration,
) -> Response<Body> {
    use subtle::ConstantTimeEq;
    let Some(token) = token else {
        return proxy_not_found();
    };
    let expect = format!("Bearer {token}");
    if !headers
        .get(header::AUTHORIZATION)
        .is_some_and(|value| bool::from(value.as_bytes().ct_eq(expect.as_bytes())))
    {
        return proxy_json_response(
            StatusCode::UNAUTHORIZED,
            serde_json::json!({"error": "unauthorized"}),
        );
    }
    match tokio::time::timeout(timeout, host.statuses()).await {
        Ok(Ok(states)) => proxy_json_response(StatusCode::OK, states),
        Ok(Err(_)) | Err(_) => proxy_json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({"error": "module status unavailable"}),
        ),
    }
}

pub(super) fn proxy_json_response(status: StatusCode, value: impl Serialize) -> Response<Body> {
    use axum::response::IntoResponse;
    let body = serde_json::to_string(&value)
        .unwrap_or_default()
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    let mut response = (status, format!("{body}\n")).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

pub(super) fn proxy_not_found() -> Response<Body> {
    use axum::response::IntoResponse;
    let mut response = (StatusCode::NOT_FOUND, "404 page not found\n").into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    response
}
