use super::*;

pub(super) async fn challenge_status(State(state): State<AdminState>) -> Response {
    match state.challenge.as_ref() {
        Some(challenge) => private_json(challenge.stats()),
        None => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "challenge yapılandırılmamış",
        ),
    }
}

pub(super) async fn defense_status(State(state): State<AdminState>) -> Response {
    match state
        .challenge
        .as_ref()
        .and_then(|challenge| challenge.adaptive_status(state.events.database.as_deref()))
    {
        Some(status) => private_json(status),
        None => private_json(
            serde_json::json!({"enabled": false, "known_visitors_tracked": 0, "store_enabled": false, "store_errors_total": 0, "sites": []}),
        ),
    }
}

pub(super) async fn challenge_sites(
    State(state): State<AdminState>,
    RawQuery(query): RawQuery,
) -> Response {
    let Some(challenge) = &state.challenge else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "challenge yapılandırılmamış",
        );
    };
    let sites: Vec<_> = url::form_urlencoded::parse(query.as_deref().unwrap_or("").as_bytes())
        .filter(|(name, _)| name == "site")
        .map(|(_, site)| site.into_owned())
        .take(65)
        .collect();
    if sites.len() > 64 || sites.iter().any(|site| !challenge::valid_site_id(site)) {
        return api_error(StatusCode::BAD_REQUEST, "invalid challenge sites");
    }
    match challenge.site_states(&sites).await {
        Ok(sites) => private_json(serde_json::json!({"sites":sites})),
        Err(_) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "challenge sites unavailable",
        ),
    }
}

pub(super) async fn set_challenge_site(
    State(state): State<AdminState>,
    request: Request,
) -> Response {
    let Some(challenge) = &state.challenge else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "challenge yapılandırılmamış",
        );
    };
    let invalid = || {
        api_error(
            StatusCode::BAD_REQUEST,
            "site ve enabled (true, false veya null) gerekli",
        )
    };
    let Ok(body) = bounded_body(request, 4096, state.request_body_timeout).await else {
        return invalid();
    };
    let Ok(update) = serde_json::from_slice::<ChallengeSiteUpdate>(&body) else {
        return invalid();
    };
    let enabled = update.enabled.as_bool();
    if !challenge::valid_site_id(&update.site) || (enabled.is_none() && !update.enabled.is_null()) {
        return invalid();
    }
    match challenge.set_site(&update.site, enabled).await {
        Ok(Some(site)) => private_json(serde_json::json!({"sites":{(update.site):site}})),
        Ok(None) | Err(_) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "challenge site update unavailable",
        ),
    }
}

pub(super) async fn maintenance_state(
    State(state): State<AdminState>,
    RawQuery(query): RawQuery,
) -> Response {
    let unavailable = || {
        api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "maintenance state unavailable",
        )
    };
    let Some(store) = state.maintenance.as_ref() else {
        return unavailable();
    };
    let site = url::form_urlencoded::parse(query.as_deref().unwrap_or_default().as_bytes())
        .find_map(|(name, value)| (name == "site").then(|| value.into_owned()));
    if site.as_deref().is_some_and(|site| !store.accepts(site)) {
        return api_error(StatusCode::NOT_FOUND, "unknown maintenance site");
    }
    let Some(current) = store.current_state(site.as_deref(), None).await else {
        return unavailable();
    };
    if site.is_some() {
        return private_json(current);
    }
    private_json(serde_json::json!({
        "enabled": current.enabled,
        "version": current.version,
        "sites": store.site_views(None).await,
    }))
}

pub(super) async fn set_maintenance(State(state): State<AdminState>, request: Request) -> Response {
    let Some(store) = state.maintenance.as_ref() else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "maintenance state unavailable",
        );
    };
    let invalid = || {
        api_error(
            StatusCode::BAD_REQUEST,
            "enabled ve pozitif version gerekli",
        )
    };
    let Ok(body) = bounded_body(request, 64 * 1024, state.request_body_timeout).await else {
        return invalid();
    };
    let Ok(update) = serde_json::from_slice::<MaintenanceUpdate>(&body) else {
        return invalid();
    };
    let next = maintenance::State {
        enabled: update.enabled,
        version: update.version,
    };
    if next.version == 0 {
        return invalid();
    }
    match store.set(update.site.as_deref(), next, None).await {
        Ok(()) => private_json(next),
        Err(maintenance::SetError::Stale) => {
            api_error(StatusCode::CONFLICT, "stale maintenance version")
        }
        Err(maintenance::SetError::Unavailable) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "maintenance state unavailable",
        ),
        Err(maintenance::SetError::UnknownSite) => {
            api_error(StatusCode::NOT_FOUND, "unknown maintenance site")
        }
        Err(maintenance::SetError::ExcludedSite) => {
            api_error(StatusCode::BAD_REQUEST, "site is excluded from maintenance")
        }
    }
}

pub(super) async fn link_identity(State(state): State<AdminState>, request: Request) -> Response {
    let Some(callback) = state.callback.as_ref() else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "identity linking is not enabled",
        );
    };
    let invalid = || {
        api_error(
            StatusCode::BAD_REQUEST,
            "account_ref and new_ip are required",
        )
    };
    let Ok(body) = bounded_body(request, 64 * 1024, state.request_body_timeout).await else {
        return invalid();
    };
    let Ok(link) = serde_json::from_slice::<IdentityLink>(&body) else {
        return invalid();
    };
    if !(1..=128).contains(&link.account_ref.len())
        || !link
            .account_ref
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
    {
        return invalid();
    }
    let Some(new_ip) = public_address(&link.new_ip) else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "new_ip must be a public IP address",
        );
    };
    let old_ip = public_address(&link.old_ip);
    if !link.old_ip.is_empty() && old_ip.is_none() {
        return api_error(
            StatusCode::BAD_REQUEST,
            "old_ip must be a public IP address",
        );
    }
    let Some(database) = state.events.database.as_deref() else {
        return api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "identity linking is not enabled",
        );
    };
    match database
        .vouch_for(&link.account_ref, old_ip, new_ip, callback.hours)
        .await
    {
        Ok(vouched) => private_json(serde_json::json!({"vouched": vouched})),
        Err(error) => {
            tracing::debug!(%error, "identity link write failed");
            api_error(StatusCode::SERVICE_UNAVAILABLE, "waf data unavailable")
        }
    }
}

pub(super) fn public_address(text: &str) -> Option<IpAddr> {
    let ip = text.parse::<IpAddr>().ok()?.to_canonical();
    crate::client_ip::is_globally_routable(ip).then_some(ip)
}

pub(super) async fn list_bans(State(state): State<AdminState>) -> Response {
    let Some(store) = &state.reputation else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "reputation kapalı");
    };
    match store.list().await {
        Some(bans) => private_json(bans),
        None => api_error(StatusCode::SERVICE_UNAVAILABLE, "waf data unavailable"),
    }
}

pub(super) async fn add_ban(State(state): State<AdminState>, request: Request) -> Response {
    let Some(store) = &state.reputation else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "reputation kapalı");
    };
    let body: Bytes = match bounded_body(request, 64 * 1024, state.request_body_timeout).await {
        Ok(body) => body,
        Err(_) => return api_error(StatusCode::BAD_REQUEST, "ip gerekli"),
    };
    let Ok(ban) = serde_json::from_slice::<BanRequest>(&body) else {
        return api_error(StatusCode::BAD_REQUEST, "ip gerekli");
    };
    if ban.ip.is_empty() {
        return api_error(StatusCode::BAD_REQUEST, "ip gerekli");
    }
    let Ok(ip) = ban.ip.trim().parse::<IpAddr>() else {
        return api_error(StatusCode::BAD_REQUEST, "geçerli bir IP adresi gerekli");
    };
    if !(0..=8760).contains(&ban.hours) {
        return api_error(
            StatusCode::BAD_REQUEST,
            "süre 0 ile 8760 saat arasında olmalı",
        );
    }
    let reason = if ban.reason.is_empty() {
        "manuel ban"
    } else {
        &ban.reason
    };
    let ip = ip.to_canonical();
    if store.add(ip, reason, ban.hours).await {
        private_json(serde_json::json!({"status": "banned", "ip": ip}))
    } else {
        api_error(StatusCode::SERVICE_UNAVAILABLE, "waf data unavailable")
    }
}

pub(super) async fn remove_ban(
    State(state): State<AdminState>,
    RawQuery(query): RawQuery,
) -> Response {
    let Some(store) = &state.reputation else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "reputation kapalı");
    };
    let ip = url::form_urlencoded::parse(query.as_deref().unwrap_or_default().as_bytes())
        .find_map(|(name, value)| (name == "ip").then_some(value))
        .and_then(|value| value.trim().parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical());
    let Some(ip) = ip else {
        return api_error(StatusCode::BAD_REQUEST, "ip gerekli");
    };
    if store.remove(ip).await {
        private_json(serde_json::json!({"status": "unbanned", "ip": ip}))
    } else {
        api_error(StatusCode::SERVICE_UNAVAILABLE, "waf data unavailable")
    }
}
