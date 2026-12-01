use super::*;

pub(super) async fn list_bans(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        ..
    } = call;
    pass(
        &context,
        services.reputation.as_ref(),
        "reputation.bans.list",
        timeout,
        json!({"error":"reputation kapalı"}),
    )
    .await
}

pub(super) async fn migrations(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        ..
    } = call;
    let (status, body): (u16, Value) = match services.postgres.as_ref() {
        Some(client) => {
            let status = client
                .call_with_context_timeout::<_, Box<RawValue>>(
                    &context,
                    "postgres.migrations",
                    json!({}),
                    timeout,
                )
                .await;
            let status = match status {
                Ok(value) => value,
                Err(_) => {
                    return make_response(503, json!({"error":"migration status unavailable"}));
                }
            };
            let body = format!(r#"{{"enabled":true,"status":{}}}"#, status.get());
            let body = match RawValue::from_string(body) {
                Ok(body) => body,
                Err(_) => return Err(Status::internal("invalid migration status response")),
            };
            return make_raw_response(200, body);
        }
        None => (200, json!({"enabled":false})),
    };
    make_response(status, body)
}

pub(super) async fn events(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        url,
        ..
    } = call;
    {
        let (rpc, input) = match url.path() {
            "/v1/top-ips" => {
                let hours = match query_number(&url, "hours", 24, 1, 8760) {
                    Ok(v) => v,
                    Err(e) => return make_response(400, json!({"error":e})),
                };
                let limit = match query_number(&url, "limit", 20, 1, 200) {
                    Ok(v) => v,
                    Err(e) => return make_response(400, json!({"error":e})),
                };
                (
                    "postgres.events.top-ips",
                    json!({"hours":hours,"limit":limit}),
                )
            }
            _ => {
                let limit = match query_number(&url, "limit", 100, 1, 1000) {
                    Ok(v) => v,
                    Err(e) => return make_response(400, json!({"error":e})),
                };
                let before = match query_number(&url, "before_id", 0, 1, i64::MAX) {
                    Ok(v) => v,
                    Err(e) => return make_response(400, json!({"error":e})),
                };
                let ray = query_value_str(&url, "ray").trim().to_lowercase();
                if !ray.is_empty()
                    && (ray.len() != 16 || !ray.bytes().all(|b| b.is_ascii_hexdigit()))
                {
                    return make_response(
                        400,
                        json!({"error":"ray must contain 16 hexadecimal characters"}),
                    );
                }
                (
                    "postgres.events.history",
                    json!({"site":query_value_str(&url,"site"),"category":query_value_str(&url,"category"),"severity":query_value_str(&url,"severity"),"ip":query_value_str(&url,"ip"),"ray":ray,"before_id":before,"limit":limit}),
                )
            }
        };
        let Some(client) = services.postgres.as_ref() else {
            return make_response(200, json!([]));
        };
        let data = match client
            .call_with_context_timeout::<_, Box<RawValue>>(&context, rpc, input, timeout)
            .await
        {
            Ok(data) => data,
            Err(_) if url.path() == "/v1/top-ips" => {
                return make_response(503, json!({"error":"waf data unavailable"}));
            }
            Err(_) => return make_response(503, json!({"error":"event history unavailable"})),
        };
        return make_raw_response(200, data);
    }
}

pub(super) async fn add_ban(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        request,
        ..
    } = call;
    let (status, body): (u16, Value) = {
        let Some(client) = services.reputation.as_ref() else {
            return make_response(503, json!({"error":"reputation kapalı"}));
        };
        let input = match strict_json(&request.body, &["ip", "reason", "hours"], &[]) {
            Ok(v) => v,
            Err(_) => return make_response(400, json!({"error":"ip gerekli"})),
        };
        if input.get("reason").is_some_and(|value| !value.is_string())
            || input
                .get("hours")
                .is_some_and(|value| value.as_i64().is_none())
        {
            return make_response(400, json!({"error":"ip gerekli"}));
        }
        let Some(raw_ip) = input.get("ip").and_then(Value::as_str) else {
            return make_response(400, json!({"error":"ip gerekli"}));
        };
        let Ok(ip) = raw_ip.trim().parse::<std::net::IpAddr>() else {
            return make_response(400, json!({"error":"geçerli bir IP adresi gerekli"}));
        };
        let ip = ip.to_string();
        let hours = match input.get("hours") {
            None => 0,
            Some(v) => match v.as_i64() {
                Some(n) => n,
                None => {
                    return make_response(
                        400,
                        json!({"error":"süre 0 ile 8760 saat arasında olmalı"}),
                    );
                }
            },
        };
        if !(0..=8760).contains(&hours) {
            return make_response(400, json!({"error":"süre 0 ile 8760 saat arasında olmalı"}));
        }
        let reason = input
            .get("reason")
            .and_then(Value::as_str)
            .filter(|r| !r.is_empty())
            .unwrap_or("manuel ban");
        if client
            .call_with_context_timeout::<_, Value>(
                &context,
                "reputation.bans.add",
                json!({"ip":ip,"reason":reason,"hours":hours}),
                timeout,
            )
            .await
            .is_err()
        {
            return make_response(503, json!({"error":"waf data unavailable"}));
        }
        (200, json!({"status":"banned","ip":ip}))
    };
    make_response(status, body)
}

pub(super) async fn remove_ban(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        url,
        ..
    } = call;
    let (status, body): (u16, Value) = {
        let Some(client) = services.reputation.as_ref() else {
            return make_response(503, json!({"error":"reputation kapalı"}));
        };
        let Some(raw_ip) = url
            .query_pairs()
            .find(|(key, _)| key == "ip")
            .map(|(_, v)| v.into_owned())
        else {
            return make_response(400, json!({"error":"ip gerekli"}));
        };
        let Ok(ip) = raw_ip.trim().parse::<std::net::IpAddr>() else {
            return make_response(400, json!({"error":"ip gerekli"}));
        };
        let ip = ip.to_string();
        if client
            .call_with_context_timeout::<_, Value>(
                &context,
                "reputation.bans.remove",
                json!({"ip":ip}),
                timeout,
            )
            .await
            .is_err()
        {
            return make_response(503, json!({"error":"waf data unavailable"}));
        }
        (200, json!({"status":"unbanned","ip":ip}))
    };
    make_response(status, body)
}
