use super::*;

impl Detection<'_> {
    pub(super) async fn apply(
        self,
        audit: &Audit<'_>,
        mode: Mode,
        response: bool,
    ) -> Option<Response<Body>> {
        let (rule, category, severity) = match &self {
            Self::Rule(rule) => (
                rule.name.as_str(),
                rule.category.as_str(),
                rule.severity.as_str(),
            ),
            Self::Ip => ("ip-blocklist", "ip_block", "medium"),
            Self::Reputation => ("reputation-ban", "reputation", "medium"),
            Self::NextJs(name) => (*name, nextjs::CATEGORY, "high"),
            Self::Shield(violation) => (violation.decision().0, "path_shield", "medium"),
            Self::MissingUserAgent => ("empty-user-agent", "bad_user_agent", "medium"),
            Self::UnsupportedMethod => ("unsupported-http-method", "protocol", "medium"),
            Self::RequestTargetOverride => ("request-target-override", "protocol", "medium"),
            Self::ArchiveExtractionRisk => ("archive-extraction-risk", "path_traversal", "high"),
            Self::UnsafeXml => ("xml-entity-not-supported", "protocol", "high"),
            Self::Rate(violation) => (
                if violation.banned {
                    "rate-limit-ban"
                } else {
                    "rate-limit-exceeded"
                },
                "rate_limit",
                "medium",
            ),
        };
        let action = if mode == Mode::Block {
            "blocked"
        } else {
            "monitored"
        };
        let detail = match &self {
            Self::Rate(violation) => {
                format!("profile={} level={}", violation.profile, violation.level)
            }
            Self::Shield(violation) => violation.decision().1.into(),
            Self::ArchiveExtractionRisk => {
                "archive entry path or link may escape its extraction root".into()
            }
            _ if response => "response rule matched".into(),
            _ => String::new(),
        };
        let ray = if action == "blocked" {
            audit
                .record_and_persist(category, rule, severity, action, &detail)
                .await
        } else {
            audit.record(category, rule, severity, action, &detail)
        };
        if let Self::Rate(violation) = &self {
            warn!(site = %audit.site, rule, category, action, ?ray, profile = %violation.profile, level = violation.level, "WAF rate limit matched");
        } else {
            warn!(site = %audit.site, rule, category, severity, response, action, ?ray, "WAF policy matched");
        }
        if mode == Mode::Monitor {
            return None;
        }
        let response = match self {
            Self::Ip | Self::Reputation => error(StatusCode::FORBIDDEN, "client IP blocked"),
            Self::MissingUserAgent => error(StatusCode::FORBIDDEN, "user-agent required"),
            Self::UnsupportedMethod => error(StatusCode::FORBIDDEN, "HTTP method is not permitted"),
            Self::RequestTargetOverride => error(
                StatusCode::FORBIDDEN,
                "request target override is not permitted",
            ),
            Self::ArchiveExtractionRisk if response => withheld_response(),
            Self::ArchiveExtractionRisk => error(
                StatusCode::FORBIDDEN,
                "archive path escapes extraction root",
            ),
            Self::Rate(violation) => {
                let mut response = error(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
                response.headers_mut().insert(
                    header::RETRY_AFTER,
                    HeaderValue::from(violation.retry_after),
                );
                response
            }
            Self::Rule(_) if response => withheld_response(),
            Self::Rule(_) | Self::NextJs(_) | Self::UnsafeXml => {
                error(StatusCode::FORBIDDEN, "request blocked by waf")
            }
            Self::Shield(violation) => (
                StatusCode::FORBIDDEN,
                axum::Json(
                    serde_json::json!({"error": violation.decision().1, "reason": "path_shield"}),
                ),
            )
                .into_response(),
        };
        Some(with_ray(response, ray))
    }
}

pub(super) async fn blocked(
    audit: &Audit<'_>,
    category: &str,
    rule: &str,
    response: Response<Body>,
) -> Response<Body> {
    with_ray(
        response,
        audit
            .record_and_persist(category, rule, "medium", "blocked", "")
            .await,
    )
}

pub(super) fn with_ray(mut response: Response<Body>, ray: Option<String>) -> Response<Body> {
    if let Some(ray) = ray.and_then(|ray| HeaderValue::from_str(&ray).ok()) {
        response.headers_mut().insert("x-waf-ray", ray);
    }
    response
}

pub(super) fn withheld_response() -> Response<Body> {
    let mut out = (
        StatusCode::INTERNAL_SERVER_ERROR,
        axum::Json(serde_json::json!({"error": "response withheld by waf"})),
    )
        .into_response();
    out.headers_mut()
        .insert("x-waf-response-blocked", HeaderValue::from_static("1"));
    out
}

pub(super) fn body_too_large() -> Response<Body> {
    error(
        StatusCode::PAYLOAD_TOO_LARGE,
        "request body exceeds configured limit",
    )
}

pub(super) fn error(status: StatusCode, message: &'static str) -> Response<Body> {
    let mut response = Response::new(Body::from(format!("{message}\n")));
    *response.status_mut() = status;
    response
}

pub(super) fn unknown_host() -> Response<Body> {
    let mut response = error(StatusCode::MISDIRECTED_REQUEST, "unknown host");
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
