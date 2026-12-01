use super::*;

pub(super) fn inspection_failure(
    failure: body_inspect::Failure<Box<Response<Body>>>,
) -> Response<Body> {
    match failure {
        body_inspect::Failure::Blocked(response) => *response,
        body_inspect::Failure::Invalid => error(StatusCode::BAD_REQUEST, "invalid request body"),
        body_inspect::Failure::UnsafeXml => {
            error(StatusCode::BAD_REQUEST, "unsupported XML entity syntax")
        }
    }
}

pub(super) async fn module_gate(
    clients: &Clients,
    audit: &Audit<'_>,
    stage: &str,
    mode: Mode,
    result: Result<modular_proxy::Decision, tonic::Status>,
    response_body: bool,
    body_inspection: bool,
) -> Option<Response<Body>> {
    match result {
        Ok(decision) if decision.allowed => None,
        Ok(decision) => {
            if mode == Mode::Monitor && matches!(stage, "rate-limit" | "ip-filter" | "rule-engine")
            {
                let reason = decision.reason.as_deref().unwrap_or("rejected");
                let (category, rule) = reason.split_once(':').unwrap_or((stage, reason));
                audit.record(category, rule, "medium", "monitored", "");
                record_module_monitored(clients, audit, stage, category, rule, reason).await;
                return None;
            }
            if matches!(
                decision.status(),
                StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
            ) && let Err(status) = clients
                .observe_challenge(audit.site, audit.client_ip(), "blocked")
                .await
            {
                warn!(code = %status.code(), "challenge observation failed");
            }
            if stage == "rule-engine"
                && !response_body
                && decision.status() == StatusCode::FORBIDDEN
                && let Some((category, rule)) = decision
                    .reason
                    .as_deref()
                    .and_then(|reason| reason.split_once(':'))
                && let Some(reputation) = &clients.reputation
                && let Err(status) = reputation
                    .strike(audit.client_ip(), audit.site, category, rule)
                    .await
            {
                warn!(code = %status.code(), "reputation strike failed");
            }
            Some(module_rejection(audit, stage, &decision, response_body, Some(clients)).await)
        }
        Err(_status) if response_body => Some(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "response protection unavailable",
        )),
        Err(_status) if body_inspection => Some(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "body protection unavailable",
        )),
        Err(error) => Some(module_unavailable(stage, error)),
    }
}

pub(super) async fn module_rejection(
    audit: &Audit<'_>,
    stage: &str,
    decision: &modular_proxy::Decision,
    response_body: bool,
    clients: Option<&Clients>,
) -> Response<Body> {
    crate::proxy_metrics::block(stage);
    let reason = decision.reason.as_deref().unwrap_or("rejected");
    let (category, rule) = reason.split_once(':').unwrap_or((stage, reason));
    let ray = audit
        .record_and_persist(category, rule, "medium", "blocked", "")
        .await;
    if let Some(clients) = clients {
        let emit = !response_body;
        record_module_blocked(clients, audit, stage, category, rule, reason, emit).await;
    }
    if response_body {
        return withheld_response();
    }
    let status = decision.status();
    let body = if matches!(
        status,
        StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
    ) {
        let response_category = reason.split(':').next().unwrap_or(reason);
        serde_json::json!({"error":"request blocked by waf", "reason":response_category})
    } else {
        serde_json::json!({"error":reason})
    };
    let mut response = (status, axum::Json(body)).into_response();
    if let Some(retry) = decision.retry_after.filter(|retry| *retry != 0) {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(retry));
    }
    with_ray(response, ray)
}

pub(super) async fn record_module_blocked(
    clients: &Clients,
    audit: &Audit<'_>,
    stage: &str,
    category: &str,
    rule: &str,
    reason: &str,
    emit: bool,
) {
    let event = audit.module_event(stage, category, rule, "blocked");
    clients
        .record_blocked(event, audit.site, audit.client_ip(), reason, stage, emit)
        .await;
}

pub(super) async fn record_module_monitored(
    clients: &Clients,
    audit: &Audit<'_>,
    stage: &str,
    category: &str,
    rule: &str,
    reason: &str,
) {
    let event = audit.module_event(stage, category, rule, "monitored");
    clients
        .record_blocked(event, audit.site, audit.client_ip(), reason, stage, false)
        .await;
}

pub(super) fn module_unavailable(stage: &str, status: tonic::Status) -> Response<Body> {
    warn!(stage, code = %status.code(), "WAF protection module unavailable");
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "protection module unavailable",
    )
}
