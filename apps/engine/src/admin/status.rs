use super::*;

impl CachedReadiness {
    pub(super) fn response(&self) -> Response {
        (self.status, private_json(self.public_body.clone())).into_response()
    }

    pub(super) fn details_response(&self) -> Response {
        (self.status, private_json(self.details_body.clone())).into_response()
    }
}

pub(super) async fn auth_verify(State(state): State<AdminState>) -> Response {
    private_json(serde_json::json!({
        "authenticated": true,
        "api_version": "v1",
        "access_key_id": state.access_key,
        "permissions": ["data.read", "bans.write"],
    }))
}

pub(super) async fn rate_limit(State(state): State<AdminState>) -> Response {
    private_json(state.limiter.status())
}

pub(super) async fn rule_categories(State(state): State<AdminState>) -> Response {
    private_json(state.rules.status().categories)
}

pub(super) async fn rule_status(State(state): State<AdminState>) -> Response {
    private_json(state.rules.status())
}

pub(super) async fn runtime_status(State(state): State<AdminState>) -> Response {
    private_json(serde_json::json!({
        "available": true, "persistent": false, "version": 0, "updated_at": null,
        "mode": state.mode, "challenge_enabled": state.challenge.is_some(),
        "rate_limit_enabled": state.limiter.status().enabled,
        "categories": state.rules.status().categories, "applied_version": 0,
    }))
}

pub(super) async fn migrations(State(state): State<AdminState>) -> Response {
    let Some(database) = state.events.database.as_deref() else {
        return private_json(serde_json::json!({"enabled": false}));
    };
    match database.migration_summary().await {
        Ok(status) => private_json(serde_json::json!({"enabled": true, "status": status})),
        Err(_) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "migration status unavailable",
        ),
    }
}

pub(super) async fn stats(State(state): State<AdminState>) -> Response {
    let database = state.events.database.as_deref();
    let Some(stats) = event_stats(&state).await else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "event stats unavailable");
    };
    let (log_dropped, log_write_errors) = state.events.log_stats();
    let mut data = serde_json::json!({
        "stats": stats,
        "mode": state.mode,
        "db": database.is_some(),
        "capabilities": {"database": database.is_some(), "reputation": state.reputation.is_some(), "challenge": state.challenge.is_some(), "maintenance": state.maintenance.is_some()},
        "rate_limit": state.limiter.status(),
        "rules": state.rules.status(),
        "log_dropped": log_dropped,
        "log_write_errors": log_write_errors,
    });
    if let Some(database) = database
        && let serde_json::Value::Object(fields) = serde_json::json!(database.write_stats())
    {
        data.as_object_mut()
            .expect("stats JSON object")
            .extend(fields);
    }
    private_json(data)
}

pub(super) async fn event_stats(state: &AdminState) -> Option<crate::events::Stats> {
    match state.events.database.as_deref() {
        Some(database) => database.stats().await.ok(),
        None => Some(state.events.stats()),
    }
}

pub(super) async fn readiness_snapshot(state: &AdminState) -> Result<CachedReadiness, Response> {
    let Ok(mut readiness) = state.readiness.try_lock() else {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "readiness check in progress",
        ));
    };
    if let Some(cached) = readiness
        .as_ref()
        .filter(|cached| cached.checked_at.elapsed() < READINESS_CACHE_TTL)
    {
        return Ok(cached.clone());
    }
    let (rate_ready, database, redis, reputation_ready, challenge_ready, proxy_modules_ready) = tokio::join!(
        state.limiter.ready(),
        async {
            match state.events.database.as_deref() {
                Some(db) if db.ready().await => "ok",
                Some(_) => "degraded",
                None => "disabled",
            }
        },
        async {
            match state.redis_state.as_ref() {
                Some(store) if store.ping().await.is_ok() => "ok",
                Some(_) => "degraded",
                None => "disabled",
            }
        },
        async {
            match state.reputation.as_ref() {
                Some(reputation) if reputation.ready().await => "ok",
                Some(_) => "unavailable",
                None => "disabled",
            }
        },
        async {
            match state.challenge.as_ref() {
                Some(challenge) if challenge.ready(None).await => "ok",
                Some(_) => "unavailable",
                None => "disabled",
            }
        },
        async {
            match state.proxy_modules.as_ref() {
                Some(modules) if modules.ready(state.mode).await => "ok",
                Some(_) => "unavailable",
                None => "disabled",
            }
        }
    );
    let rate_degraded = state.limiter.status().fallback;
    let rules = state.rules.status();
    let rules_ready = rules.version != 0 && !rules.digest.is_empty();
    let maintenance = state
        .maintenance
        .as_ref()
        .map_or("disabled", |store| store.status());
    let ready = rate_ready
        && rules_ready
        && maintenance != "unavailable"
        && reputation_ready != "unavailable"
        && challenge_ready != "unavailable"
        && proxy_modules_ready != "unavailable";
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let cached = CachedReadiness {
        checked_at: Instant::now(),
        status,
        public_body: serde_json::json!({
            "status": if ready { "ready" } else { "not_ready" },
            "ready": ready,
        }),
        details_body: serde_json::json!({
            "status": if ready { "ready" } else { "not_ready" },
            "ready": ready,
            "checks": {
                "rules": if rules_ready { "ok" } else { "not_ready" },
                "database": database,
                "redis": redis,
                "maintenance": maintenance,
                "rate_limit": if rate_degraded { "degraded" } else if rate_ready { "ok" } else { "unavailable" },
                "reputation": reputation_ready,
                "challenge": challenge_ready,
                "protection_modules": proxy_modules_ready,
            },
            "rules": {"version": rules.version, "digest": rules.digest},
        }),
    };
    *readiness = Some(cached.clone());
    Ok(cached)
}

pub(super) async fn ready(State(state): State<AdminState>) -> Response {
    match readiness_snapshot(&state).await {
        Ok(snapshot) => snapshot.response(),
        Err(response) => response,
    }
}

pub(super) async fn readiness_details(State(state): State<AdminState>) -> Response {
    match readiness_snapshot(&state).await {
        Ok(snapshot) => snapshot.details_response(),
        Err(response) => response,
    }
}

pub(super) async fn metrics(State(state): State<AdminState>) -> Response {
    fn metric(out: &mut String, name: &str, kind: &str, value: impl std::fmt::Display) {
        let _ = writeln!(out, "# TYPE {name} {kind}\n{name} {value}");
    }

    let Some(stats) = event_stats(&state).await else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "event stats unavailable");
    };
    let rules = state.rules.status();
    let rate = state.limiter.status();
    let (dropped, write_errors) = state.events.log_stats();
    let mut out = String::new();
    metric(
        &mut out,
        "waf_requests_total",
        "counter",
        stats.total_requests,
    );
    metric(&mut out, "waf_events_total", "counter", stats.total_events);
    metric(
        &mut out,
        "waf_rule_reload_attempts_total",
        "counter",
        rules.reload_attempts,
    );
    metric(
        &mut out,
        "waf_rule_reload_successes_total",
        "counter",
        rules.reload_successes,
    );
    metric(
        &mut out,
        "waf_rule_reload_failures_total",
        "counter",
        rules.reload_failures,
    );
    metric(
        &mut out,
        "waf_rule_snapshot_version",
        "gauge",
        rules.version,
    );
    metric(
        &mut out,
        "waf_rule_persistent_version",
        "gauge",
        rules.persistent_version,
    );
    metric(
        &mut out,
        "waf_rule_request_count",
        "gauge",
        rules.request_rules,
    );
    metric(
        &mut out,
        "waf_rule_response_count",
        "gauge",
        rules.response_rules,
    );
    metric(
        &mut out,
        "waf_rate_limit_enabled",
        "gauge",
        u8::from(rate.enabled),
    );
    metric(
        &mut out,
        "waf_rate_limit_configurable",
        "gauge",
        u8::from(rate.configurable),
    );
    metric(
        &mut out,
        "waf_rate_limit_fallback",
        "gauge",
        u8::from(rate.fallback),
    );
    metric(
        &mut out,
        "waf_rate_limit_redis_errors",
        "counter",
        rate.redis_errors,
    );
    metric(&mut out, "waf_event_log_dropped_total", "counter", dropped);
    metric(
        &mut out,
        "waf_event_log_write_errors_total",
        "counter",
        write_errors,
    );
    if let Some(database) = state.events.database.as_deref() {
        let db = database.write_stats();
        for (name, count) in [
            ("waf_db_written_total", db.db_written),
            ("waf_db_dropped_total", db.db_dropped),
            ("waf_db_write_errors_total", db.db_write_errors),
            (
                "waf_db_request_write_errors_total",
                db.db_request_write_errors,
            ),
            ("waf_db_request_dropped_total", db.db_request_dropped),
        ] {
            metric(&mut out, name, "counter", count);
        }
    }
    out.push_str("# TYPE waf_events_by_category counter\n");
    for (category, count) in stats.by_category {
        let label = category
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n");
        let _ = writeln!(
            out,
            "waf_events_by_category{{category=\"{label}\"}} {count}"
        );
    }
    (
        [
            (header::CONTENT_TYPE, "text/plain; version=0.0.4"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        out,
    )
        .into_response()
}
