use super::*;

impl CachedReadiness {
    pub(super) fn response(&self) -> Response {
        let mut response = Response::new(Body::from(self.body.clone()));
        *response.status_mut() = self.status;
        *response.headers_mut() = self.headers.clone();
        response
    }
}

impl<'de> Deserialize<'de> for ProviderResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ProviderResponseVisitor;

        impl<'de> Visitor<'de> for ProviderResponseVisitor {
            type Value = ProviderResponse;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a REST provider response")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(ProviderResponse::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut response = ProviderResponse::default();
                while let Some(key) = map.next_key::<String>()? {
                    if module::go_json_field_eq(&key, "status") {
                        let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                        if raw.get().trim() != "null" {
                            response.status =
                                serde_json::from_str(raw.get()).map_err(de::Error::custom)?;
                        }
                    } else if module::go_json_field_eq(&key, "header") {
                        response.header = map.next_value()?;
                    } else if module::go_json_field_eq(&key, "body") {
                        let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                        response.body = if raw.get().trim() == "null" {
                            Vec::new()
                        } else {
                            let encoded: String =
                                serde_json::from_str(raw.get()).map_err(de::Error::custom)?;
                            module::go_bytes::decode(&encoded).map_err(de::Error::custom)?
                        };
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(response)
            }
        }

        deserializer.deserialize_any(ProviderResponseVisitor)
    }
}

pub(super) async fn health() -> Response {
    go_json_response(StatusCode::OK, &json!({"status": "ok"}))
}

pub(super) async fn response_policy(request: Request<Body>, next: Next) -> Response {
    let head_request = request.method() == axum::http::Method::HEAD;
    let content_length_buffer = match request.version() {
        axum::http::Version::HTTP_10 | axum::http::Version::HTTP_11 => 2048,
        axum::http::Version::HTTP_2 => 4096,
        _ => usize::MAX,
    };
    let mut response = next.run(request).await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        "no-store".parse().expect("valid cache header"),
    );
    if !response.headers().contains_key(header::DATE) {
        let date = httpdate::fmt_http_date(SystemTime::now());
        response.headers_mut().insert(
            header::DATE,
            HeaderValue::from_str(&date).expect("valid HTTP date"),
        );
    }
    if head_request {
        let status = response.status();
        if status != StatusCode::NO_CONTENT
            && status != StatusCode::NOT_MODIFIED
            && !response.headers().contains_key(header::CONTENT_LENGTH)
            && let Some(length) = response
                .body()
                .size_hint()
                .exact()
                .filter(|length| *length > 0 && *length <= content_length_buffer as u64)
        {
            response
                .headers_mut()
                .insert(header::CONTENT_LENGTH, length.into());
        }
        *response.body_mut() = Body::empty();
    } else if response.status().as_u16() >= 200
        && response.status() != StatusCode::NO_CONTENT
        && response.status() != StatusCode::NOT_MODIFIED
        && !response.headers().contains_key(header::CONTENT_LENGTH)
        && response
            .body()
            .size_hint()
            .exact()
            .is_some_and(|length| length > content_length_buffer as u64)
    {
        let body = std::mem::replace(response.body_mut(), Body::empty());
        *response.body_mut() = Body::from_stream(body.into_data_stream());
    }
    response
}

pub(super) async fn dispatch(State(state): State<HttpState>, request: Request<Body>) -> Response {
    use axum::body::to_bytes;
    let headers = request.headers().clone();
    let header_bytes = match request.version() {
        axum::http::Version::HTTP_10 | axum::http::Version::HTTP_11 => {
            let version_len = if request.version() == axum::http::Version::HTTP_10 {
                "HTTP/1.0".len()
            } else {
                "HTTP/1.1".len()
            };
            let request_line = request.method().as_str().len()
                + 1
                + request.uri().to_string().len()
                + 1
                + version_len
                + 2;
            headers
                .iter()
                .fold(request_line + 2, |total, (name, value)| {
                    total.saturating_add(name.as_str().len() + 2 + value.as_bytes().len() + 2)
                })
        }
        _ => headers
            .iter()
            .map(|(name, value)| name.as_str().len() + value.as_bytes().len())
            .sum(),
    };
    if header_bytes > MAX_HEADER_BYTES {
        return api_error(
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "request headers too large",
        );
    }
    let uri = request.uri().clone();
    let path = match go_request_path(uri.path()) {
        Some(path) => path,
        None => return api_error(StatusCode::BAD_REQUEST, "invalid path"),
    };
    let mut method = request.method().as_str().to_owned();
    if method == "HEAD" {
        method = "GET".into();
    }
    let context = CallContext::with_timeout(state.timeout);
    if matches!(path.as_str(), "/healthz" | "/readyz") && method != "GET" {
        return api_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    let module_status = path == "/__waf/modules" && method == "GET";
    let route = state.routes.get(&format!("{} {path}", method)).cloned();
    if route.is_none() && !module_status && !matches!(path.as_str(), "/healthz" | "/readyz") {
        let mut methods: Vec<_> = state
            .routes
            .values()
            .filter(|route| route.path == path)
            .map(|route| route.method.as_str())
            .collect();
        if path == "/__waf/modules" {
            methods.push("GET");
        }
        methods.sort_unstable();
        methods.dedup();
        if !methods.is_empty() {
            let mut response = api_error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
            if let Ok(value) = methods.join(", ").parse() {
                response.headers_mut().insert(header::ALLOW, value);
            }
            return response;
        }
        return api_error(StatusCode::NOT_FOUND, "not found");
    }
    let (request, principal) = match verify_hmac_request(&state, request).await {
        Ok(value) => value,
        Err(response) => return response,
    };
    if path == "/healthz" {
        return health().await;
    }
    if path == "/readyz" {
        return ready(&state, &context).await;
    }
    if module_status {
        return match state.host.statuses_with_context(&context).await {
            Ok(statuses) => go_json_response(StatusCode::OK, &statuses),
            Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "module status unavailable"),
        };
    }
    let route = route.expect("route checked");
    let body = match tokio::time::timeout(
        Duration::from_secs(10),
        to_bytes(request.into_body(), 64 * 1024),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) | Err(_) => {
            return api_error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
        }
    };
    let key = format!("{} {path}", method);
    let client = match state.providers.read().ok().and_then(|registry| {
        registry
            .providers
            .get(&route.provider)
            .filter(|p| p.endpoints.contains(&key))
            .map(|p| p.client.clone())
    }) {
        Some(client) => client,
        None => return api_error(StatusCode::SERVICE_UNAVAILABLE, "service unavailable"),
    };
    let mut forwarded = serde_json::Map::new();
    for name in [header::CONTENT_TYPE, header::ACCEPT] {
        if let Some(value) = headers.get(&name) {
            let value = go_lossy_utf8(value.as_bytes());
            if !value.is_empty() {
                forwarded.insert(name.as_str().into(), json!([value]));
            }
        }
    }
    let mut provider_request = json!({
        "method": method,
        "uri": uri.to_string(),
        "header": forwarded,
        "principal": principal
    });
    if !body.is_empty() {
        provider_request["body"] = json!(BASE64.encode(body.as_ref()));
    }
    let result: ProviderResponse = match client
        .call_with_context::<_, ProviderResponse>(&context, "rest-api.handle", provider_request)
        .await
    {
        Ok(result) => result,
        Err(_) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "service unavailable"),
    };
    if !(200..=599).contains(&result.status) || result.body.len() > MAX_BODY {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "service unavailable");
    }
    let mut response = Response::builder()
        .status(StatusCode::from_u16(result.status as u16).unwrap())
        .header(header::CACHE_CONTROL, "no-store");
    for name in [header::CONTENT_TYPE, header::RETRY_AFTER] {
        let map_name = if name == header::CONTENT_TYPE {
            "Content-Type"
        } else {
            "Retry-After"
        };
        if result.status == i64::from(StatusCode::NOT_MODIFIED.as_u16())
            && name == header::CONTENT_TYPE
        {
            continue;
        }
        if let Some(Some(values)) = result
            .header
            .as_ref()
            .and_then(|headers| headers.get(map_name))
        {
            for value in values {
                response = response.header(&name, value);
            }
        }
    }
    response
        .body(Body::from(result.body))
        .unwrap_or_else(|_| api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))
}

pub(super) async fn ready(state: &HttpState, context: &CallContext) -> Response {
    let Ok(mut readiness) = state.readiness.try_lock() else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "readiness check in progress",
        );
    };
    if let Some(cached) = readiness
        .as_ref()
        .filter(|cached| cached.checked_at.elapsed() < READINESS_CACHE_TTL)
    {
        return cached.response();
    }
    let response = ready_uncached(state, context).await;
    let (parts, body) = response.into_parts();
    let Ok(body) = to_bytes(body, MAX_BODY).await else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "readiness response unavailable",
        );
    };
    let cached = CachedReadiness {
        checked_at: Instant::now(),
        status: parts.status,
        headers: parts.headers,
        body,
    };
    *readiness = Some(cached.clone());
    cached.response()
}

pub(super) async fn ready_uncached(state: &HttpState, context: &CallContext) -> Response {
    match state.host.statuses_with_context(context).await {
        Ok(_) => {}
        Err(_) => return api_error(StatusCode::SERVICE_UNAVAILABLE, "modules unavailable"),
    };
    let providers: BTreeSet<_> = state.routes.values().map(|r| r.provider.clone()).collect();
    for (key, route) in &state.routes {
        let ready_key = format!("{} {}", route.method, route.path);
        let available = state
            .providers
            .read()
            .ok()
            .and_then(|p| {
                p.providers
                    .get(&route.provider)
                    .map(|p| p.endpoints.contains(&ready_key))
            })
            .unwrap_or(false);
        if !available {
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider unavailable");
        }
        let _ = key;
    }
    for id in providers {
        let client = state
            .providers
            .read()
            .ok()
            .and_then(|p| p.providers.get(&id).map(|p| p.client.clone()));
        let Some(client) = client else {
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider unavailable");
        };
        let management = id == state.default_provider;
        if management {
            let ready_endpoint = state
                .providers
                .read()
                .ok()
                .and_then(|providers| {
                    providers
                        .providers
                        .get(&id)
                        .map(|provider| provider.endpoints.contains("GET /readyz"))
                })
                .unwrap_or(false);
            if !ready_endpoint {
                return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider unavailable");
            }
            let response = client
                .call_with_context::<_, ProviderResponse>(
                    context,
                    "rest-api.handle",
                    json!({"method":"GET","uri":"/readyz"}),
                )
                .await;
            let Ok(response) = response else {
                return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider unavailable");
            };
            if !(200..=599).contains(&response.status) || response.body.len() > MAX_BODY {
                return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider unavailable");
            }
            if response.status != 200 {
                return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider unavailable");
            }
            continue;
        }
        let ready = {
            client
                .call_with_context::<_, waf::module::ModuleStatus>(context, "runtime.status", ())
                .await
                .map(|status| status.ready)
                .unwrap_or(false)
        };
        if !ready {
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "provider unavailable");
        }
    }
    go_json_response(StatusCode::OK, &json!({"status":"ready", "ready":true}))
}

pub(super) fn api_error(status: StatusCode, message: &str) -> Response {
    go_json_response(status, &json!({"error": message}))
}

pub(super) fn go_json_response(status: StatusCode, value: &impl Serialize) -> Response {
    let body = module::go_json_to_vec(value)
        .map(|mut body| {
            body.push(b'\n');
            body
        })
        .unwrap_or_default();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/json".parse().expect("valid JSON content type"),
    );
    response
}

pub(super) fn go_lossy_utf8(bytes: &[u8]) -> String {
    let mut value = String::with_capacity(bytes.len());
    let mut remaining = bytes;
    while !remaining.is_empty() {
        match std::str::from_utf8(remaining) {
            Ok(valid) => {
                value.push_str(valid);
                break;
            }
            Err(error) => {
                let valid = error.valid_up_to();
                value.push_str(std::str::from_utf8(&remaining[..valid]).expect("valid prefix"));
                value.push('\u{fffd}');
                remaining = &remaining[valid + 1..];
            }
        }
    }
    value
}
