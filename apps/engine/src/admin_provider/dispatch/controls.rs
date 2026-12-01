use super::*;

pub(super) async fn challenge_status(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        ..
    } = call;
    pass(
        &context,
        services.challenge.as_ref(),
        "challenge.status",
        timeout,
        json!({"error":"challenge yapılandırılmamış"}),
    )
    .await
}

pub(super) async fn maintenance_state(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        url,
        ..
    } = call;
    {
        let Some(client) = services.maintenance.as_ref() else {
            return make_response(503, json!({"error":"maintenance state unavailable"}));
        };
        let payload = match url.query_pairs().find(|(name, _)| name == "site") {
            Some((_, site)) => json!({"site":site}),
            None => json!({}),
        };
        match client
            .call_with_context_timeout::<_, Box<RawValue>>(
                &context,
                "maintenance.state",
                payload,
                timeout,
            )
            .await
        {
            Ok(value) => return make_raw_response(200, value),
            Err(_) => {
                return make_response(503, json!({"error":"maintenance state unavailable"}));
            }
        }
    }
}

pub(super) async fn challenge_sites(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        url,
        ..
    } = call;
    {
        let sites = url
            .query_pairs()
            .filter(|(k, _)| k == "site")
            .map(|(_, v)| v.into_owned())
            .collect::<Vec<_>>();
        if sites.len() > 64 || sites.iter().any(|site| !valid_site(site)) {
            return make_response(400, json!({"error":"invalid site"}));
        }
        let Some(client) = services.challenge.as_ref() else {
            return make_response(503, json!({"error":"challenge yapılandırılmamış"}));
        };
        match client
            .call_with_context_timeout::<_, Box<RawValue>>(
                &context,
                "challenge.sites",
                json!({"sites":sites}),
                timeout,
            )
            .await
        {
            Ok(value) => return make_raw_response(200, value),
            Err(_) => return make_response(503, json!({"error":"waf data unavailable"})),
        }
    }
}

pub(super) async fn set_challenge_site(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        request,
        ..
    } = call;
    {
        let Some(client) = services.challenge.as_ref() else {
            return make_response(503, json!({"error":"challenge yapılandırılmamış"}));
        };
        let input = match strict_json(&request.body, &["site", "enabled"], &["enabled"]) {
            Ok(v) => v,
            Err(_) => {
                return make_response(
                    400,
                    json!({"error":"site ve enabled (true, false veya null) gerekli"}),
                );
            }
        };
        let site = input["site"]
            .as_str()
            .filter(|site| valid_site(site))
            .ok_or_else(|| Status::invalid_argument("invalid site"));
        let site = match site {
            Ok(site) => site,
            Err(_) => {
                return make_response(
                    400,
                    json!({"error":"site ve enabled (true, false veya null) gerekli"}),
                );
            }
        };
        let enabled = input
            .get("enabled")
            .cloned()
            .filter(|value| value.is_null() || value.is_boolean());
        let Some(enabled) = enabled else {
            return make_response(400, json!({"error":"enabled true, false veya null olmalı"}));
        };
        match client
            .call_with_context_timeout::<_, Box<RawValue>>(
                &context,
                "challenge.site.set",
                json!({"site":site,"enabled":enabled}),
                timeout,
            )
            .await
        {
            Ok(value) => return make_raw_response(200, value),
            Err(_) => return make_response(503, json!({"error":"waf data unavailable"})),
        }
    }
}

pub(super) async fn set_maintenance(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        request,
        ..
    } = call;
    let (status, body): (u16, Value) = {
        let Some(client) = services.maintenance.as_ref() else {
            return make_response(503, json!({"error":"maintenance state unavailable"}));
        };
        let fields = ["site", "enabled", "version"];
        let input = match strict_json(&request.body, &fields, &["enabled"]) {
            Ok(v) => v,
            Err(_) => {
                return make_response(400, json!({"error":"enabled ve pozitif version gerekli"}));
            }
        };
        if input["enabled"].as_bool().is_none()
            || input["version"].as_u64().unwrap_or(0) == 0
            || input.get("site").is_some_and(|site| !site.is_string())
        {
            return make_response(400, json!({"error":"enabled ve pozitif version gerekli"}));
        }
        let state = json!({"enabled":input["enabled"],"version":input["version"]});
        let mut update = state.clone();
        if let Some(site) = input.get("site") {
            update["site"] = site.clone();
        }
        if let Err(error) = client
            .call_with_context_timeout::<_, Value>(&context, "maintenance.set", update, timeout)
            .await
        {
            for (status, message) in [
                (409, "stale maintenance version"),
                (404, "unknown maintenance site"),
                (400, "site is excluded from maintenance"),
            ] {
                if error.message().contains(message) {
                    return make_response(status, json!({"error":message}));
                }
            }
            return make_response(503, json!({"error":"maintenance state unavailable"}));
        }
        (200, state)
    };
    make_response(status, body)
}

pub(super) async fn link_identity(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        identity_ttl,
        request,
        ..
    } = call;
    let (status, body): (u16, Value) = {
        if identity_ttl <= 0 {
            return make_response(503, json!({"error":"identity linking is not enabled"}));
        }
        let Some(client) = services.challenge.as_ref() else {
            return make_response(503, json!({"error":"identity linking is not enabled"}));
        };
        let input = match strict_json(&request.body, &["account_ref", "old_ip", "new_ip"], &[]) {
            Ok(v) => v,
            Err(_) => {
                return make_response(400, json!({"error":"account_ref and new_ip are required"}));
            }
        };
        if ["account_ref", "old_ip", "new_ip"]
            .iter()
            .any(|field| input.get(*field).is_some_and(|value| !value.is_string()))
        {
            return make_response(400, json!({"error":"account_ref and new_ip are required"}));
        }
        let account = input["account_ref"]
            .as_str()
            .filter(|v| valid_account_ref(v))
            .ok_or_else(|| Status::invalid_argument("account_ref and new_ip are required"));
        let account = match account {
            Ok(value) => value,
            Err(_) => {
                return make_response(400, json!({"error":"account_ref and new_ip are required"}));
            }
        };
        let new_ip = input["new_ip"]
            .as_str()
            .filter(|v| is_public_ip(v))
            .ok_or_else(|| Status::invalid_argument("new_ip must be a public IP address"));
        let new_ip = match new_ip {
            Ok(value) => canonical_ip(value.parse().expect("validated public IP")),
            Err(_) => {
                return make_response(400, json!({"error":"new_ip must be a public IP address"}));
            }
        };
        let raw_old_ip = input["old_ip"].as_str().unwrap_or("");
        if !raw_old_ip.is_empty() && !is_public_ip(raw_old_ip) {
            return make_response(400, json!({"error":"old_ip must be a public IP address"}));
        }
        let old_ip = if raw_old_ip.is_empty() {
            String::new()
        } else {
            canonical_ip(raw_old_ip.parse().expect("validated public IP"))
        };
        let result = client
            .call_with_context_timeout::<_, Value>(
                &context,
                "challenge.vouch",
                json!({"old_ip":old_ip,"new_ip":new_ip,"ttl_seconds":identity_ttl}),
                timeout,
            )
            .await;
        let result = match result {
            Ok(value) => value,
            Err(_) => return make_response(503, json!({"error":"waf data unavailable"})),
        };
        let vouched = result["vouched"].as_bool().unwrap_or(false);
        if let Some(db) = services.postgres.as_ref() {
            if let Err(error) = db
                    .call_with_timeout::<_, Value>(
                        "postgres.identity.link",
                        json!({"account_ref":account,"old_ip":old_ip,"new_ip":new_ip,"vouched":vouched}),
                        Duration::from_secs(2),
                    )
                    .await
                {
                    tracing::warn!(%error, "admin: identity link kaydedilemedi");
                }
        }
        (200, json!({"vouched":vouched}))
    };
    make_response(status, body)
}
