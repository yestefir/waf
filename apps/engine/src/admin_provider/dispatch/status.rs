use super::*;

pub(super) async fn verify_credentials(_: Call) -> Result<Response, Status> {
    let (status, body): (u16, Value) = (200, json!({"authenticated":true,"api_version":"v1"}));
    make_response(status, body)
}

pub(super) async fn readiness(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        ..
    } = call;
    let (status, body): (u16, Value) = {
        let mut checks = serde_json::Map::new();
        let mut ready = true;
        let mut rules = json!({"version":0,"digest":""});
        match services.rules.as_ref() {
            None => {
                checks.insert("rules".into(), json!("not_configured"));
                ready = false;
            }
            Some(client) => match client
                .call_with_context_timeout::<_, Value>(&context, "rules.status", json!({}), timeout)
                .await
            {
                Ok(state)
                    if state["version"].as_u64().unwrap_or(0) > 0
                        && state["digest"].as_str().is_some_and(|d| !d.is_empty()) =>
                {
                    checks.insert("rules".into(), json!("ok"));
                    rules = json!({"version":state["version"],"digest":state["digest"]});
                }
                _ => {
                    checks.insert("rules".into(), json!("not_ready"));
                    ready = false;
                }
            },
        }
        if let Some(client) = services.maintenance.as_ref() {
            if client
                .call_with_context_timeout::<_, Value>(
                    &context,
                    "maintenance.state",
                    json!({}),
                    timeout,
                )
                .await
                .is_ok()
            {
                checks.insert("maintenance".into(), json!("ok"));
            } else {
                checks.insert("maintenance".into(), json!("unavailable"));
                ready = false;
            }
        } else {
            checks.insert("maintenance".into(), json!("disabled"));
        }
        match services.postgres.as_ref() {
            None => {
                checks.insert("database".into(), json!("disabled"));
                false
            }
            Some(client) => {
                let healthy = client
                    .call_with_context_timeout::<_, Value>(
                        &context,
                        "postgres.status",
                        json!({}),
                        timeout,
                    )
                    .await
                    .is_ok_and(|v| v["ready"].as_bool() == Some(true));
                checks.insert(
                    "database".into(),
                    if healthy {
                        json!("ok")
                    } else {
                        json!("degraded")
                    },
                );
                healthy
            }
        };
        match services.rate.as_ref() {
            None => {
                checks.insert("rate_limit".into(), json!("disabled"));
                false
            }
            Some(client) => {
                let healthy = client
                    .call_with_context_timeout::<_, Value>(
                        &context,
                        "rate-limit.status",
                        json!({}),
                        timeout,
                    )
                    .await
                    .is_ok_and(|v| v["fallback"].as_bool() != Some(true));
                checks.insert(
                    "rate_limit".into(),
                    if healthy {
                        json!("ok")
                    } else {
                        json!("degraded")
                    },
                );
                healthy
            }
        };
        (
            if ready { 200 } else { 503 },
            json!({"status":if ready{"ready"}else{"not_ready"},"ready":ready,"checks":checks,"rules":rules}),
        )
    };
    make_response(status, body)
}

pub(super) async fn rule_categories(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        ..
    } = call;
    {
        let Some(client) = services.rules.as_ref() else {
            return make_response(503, json!({"error":"waf data unavailable"}));
        };
        match client
            .call_with_context_timeout::<_, Box<RawValue>>(
                &context,
                "rules.categories",
                json!({}),
                timeout,
            )
            .await
        {
            Ok(value) => return make_raw_response(200, value),
            Err(_) => return make_response(503, json!({"error":"waf data unavailable"})),
        }
    }
}

pub(super) async fn rule_status(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        ..
    } = call;
    {
        let Some(client) = services.rules.as_ref() else {
            return make_response(503, json!({"error":"waf data unavailable"}));
        };
        match client
            .call_with_context_timeout::<_, Box<RawValue>>(
                &context,
                "rules.status",
                json!({}),
                timeout,
            )
            .await
        {
            Ok(value) => return make_raw_response(200, value),
            Err(_) => return make_response(503, json!({"error":"waf data unavailable"})),
        }
    }
}

pub(super) async fn runtime_status(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        ..
    } = call;
    let (status, body): (u16, Value) = {
        let (mode, categories, applied_version) = match services.rules.as_ref() {
            None => ("block".to_owned(), json!({}), 0),
            Some(client) => {
                let runtime = match client
                    .call_with_context_timeout::<_, Value>(
                        &context,
                        "rules.runtime",
                        json!({}),
                        timeout,
                    )
                    .await
                {
                    Ok(value) => value,
                    Err(_) => {
                        return make_response(503, json!({"error":"waf data unavailable"}));
                    }
                };
                (
                    runtime["mode"].as_str().unwrap_or("").to_owned(),
                    runtime.get("categories").cloned().unwrap_or(Value::Null),
                    runtime["applied_version"].as_u64().unwrap_or(0),
                )
            }
        };
        let challenge = optional_call(
            &context,
            services.challenge.as_ref(),
            "challenge.status",
            json!({}),
            timeout,
        )
        .await
        .ok()
        .flatten()
        .unwrap_or(json!({}));
        let rate = optional_call(
            &context,
            services.rate.as_ref(),
            "rate-limit.status",
            json!({}),
            timeout,
        )
        .await
        .ok()
        .flatten()
        .unwrap_or(json!({}));
        (
            200,
            json!({"available":true,"persistent":false,"version":0,"updated_at":null,"mode":mode,"challenge_enabled":challenge["enabled"].as_bool().unwrap_or(false),"rate_limit_enabled":rate["enabled"].as_bool().unwrap_or(false),"categories":categories,"applied_version":applied_version}),
        )
    };
    make_response(status, body)
}

pub(super) async fn rate_limit_status(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        ..
    } = call;
    let (status, body): (u16, Value) = {
        let fallback = json!({"enabled":false,"configurable":false,"profiles":[],"skip_paths":[],"backend":"none","fallback":false,"redis_errors":0,"active_bans":[],"ban_scope":"observed_on_this_instance"});
        if let Some(client) = services.rate.as_ref() {
            if let Ok(value) = client
                .call_with_context_timeout::<_, Box<RawValue>>(
                    &context,
                    "rate-limit.status",
                    json!({}),
                    timeout,
                )
                .await
            {
                return make_raw_response(200, value);
            }
        }
        (200, fallback)
    };
    make_response(status, body)
}

pub(super) async fn defense_status(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        ..
    } = call;
    let (status, body): (u16, Value) = match services.gear.as_ref() {
        Some(client) => {
            let state = match client
                .call_with_context_timeout::<_, Value>(
                    &context,
                    "challenge.status",
                    json!({}),
                    timeout,
                )
                .await
            {
                Ok(state) => state,
                Err(_) => return make_response(503, json!({"error":"waf data unavailable"})),
            };
            let sites = state["sites"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|site| {
                    let mut mapped = json!({
                        "site":site["site"].as_str().unwrap_or(""),
                        "level":site["gear"].as_str().unwrap_or(""),
                        "level_num":site["gear_num"].as_i64().unwrap_or(0),
                        "difficulty_floor":site["difficulty_floor"].as_i64().unwrap_or(0),
                        "window_requests":site["window_requests"].as_u64().unwrap_or(0),
                        "window_blocked":site["window_blocked"].as_u64().unwrap_or(0),
                        "window_offenders":site["window_offenders"].as_i64().unwrap_or(0),
                        "rps":site["rps"].as_f64().unwrap_or(0.0),
                        "baseline_rps":site["baseline_rps"].as_f64().unwrap_or(0.0),
                        "escalations_total":site["escalations_total"].as_u64().unwrap_or(0)
                    });
                    if let Some(value) = site["attack_since_unix"].as_i64().filter(|v| *v != 0) {
                        mapped["attack_since_unix"] = json!(value);
                    }
                    if let Some(value) = site["last_reason"].as_str().filter(|v| !v.is_empty()) {
                        mapped["last_reason"] = json!(value);
                    }
                    mapped
                })
                .collect::<Vec<_>>();
            (
                200,
                json!({"enabled":true,"known_visitors_tracked":state["known_visitors_tracked"].as_i64().unwrap_or(0),"store_enabled":state["store_enabled"].as_bool().unwrap_or(false),"store_errors_total":state["store_errors_total"].as_u64().unwrap_or(0),"sites":sites}),
            )
        }
        None => (
            200,
            json!({"enabled":false,"known_visitors_tracked":0,"store_enabled":false,"store_errors_total":0,"sites":[]}),
        ),
    };
    make_response(status, body)
}
