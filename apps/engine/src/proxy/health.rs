use super::*;

pub async fn health(State(state): State<Arc<AppState>>, request: Request<Body>) -> Response<Body> {
    // Liveness probes address the listener, which need not match any site's hosts.
    let body = match state.site(&request) {
        Some(site) => serde_json::json!({"status": "ok", "site": site.site.name}),
        None => serde_json::json!({"status": "ok"}),
    };
    let body = serde_json::to_string(&body)
        .unwrap_or_default()
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    let mut response = Response::new(Body::from(format!("{body}\n")));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

pub async fn modules_status(
    state: &AppState,
    request: Request<Body>,
    host: waf::module::Host,
    token: Option<String>,
    timeout: Duration,
) -> Response<Body> {
    let Some(site) = state.site(&request) else {
        return unknown_host();
    };
    if !site.site.allowed_paths.permits(request.uri().path()) {
        crate::proxy_metrics::block("request-limits");
        return (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "application/json")],
            r#"{"error":"not found"}"#,
        )
            .into_response();
    }
    modular_proxy::status_response(host, token, request.headers().clone(), timeout).await
}

pub async fn ready(State(state): State<Arc<AppState>>) -> (StatusCode, &'static str) {
    if let Some(modules) = &state.modules
        && !modules.ready(state.mode).await
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "protection module unavailable\n",
        );
    }
    if let Some(reputation) = &state.reputation
        && !reputation.ready().await
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "reputation service unavailable\n",
        );
    }
    if let Some(challenge) = &state.challenge
        && !challenge.ready(None).await
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "challenge service unavailable\n",
        );
    }
    if let Some(identity) = &state.identity
        && identity.requires_dependencies()
    {
        let history_ready = match &state.visitor_history {
            Some(history) => history.ready().await,
            None => true,
        };
        if !identity.ready().await || !history_ready {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "identity dependency unavailable\n",
            );
        }
    }
    if state
        .maintenance
        .as_ref()
        .is_some_and(|store| store.state().is_none())
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "maintenance state unavailable\n",
        );
    }
    if state.limiter.ready().await {
        (StatusCode::OK, "ready\n")
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "rate limiter unavailable\n",
        )
    }
}
