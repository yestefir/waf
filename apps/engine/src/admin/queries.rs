use super::*;

pub(super) async fn list_events(
    State(state): State<AdminState>,
    RawQuery(query): RawQuery,
) -> Response {
    query_events(&state, query.as_deref(), false).await
}

pub(super) async fn history(
    State(state): State<AdminState>,
    RawQuery(query): RawQuery,
) -> Response {
    query_events(&state, query.as_deref(), true).await
}

pub(super) async fn query_events(
    state: &AdminState,
    query: Option<&str>,
    history: bool,
) -> Response {
    let filter = match event_filter(query.unwrap_or_default()) {
        Ok(filter) => filter,
        Err(error) => return api_error(StatusCode::BAD_REQUEST, error),
    };
    match state.events.database.as_deref() {
        Some(database) => match database.history(&filter).await {
            Ok(events) => private_json(events),
            Err(_) if history => api_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "event history query failed",
            ),
            Err(_) => api_error(StatusCode::SERVICE_UNAVAILABLE, "event history unavailable"),
        },
        None => private_json(state.events.recent(&filter)),
    }
}

pub(super) async fn top_ips(
    State(state): State<AdminState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = query.as_deref().unwrap_or_default().as_bytes();
    let bounded = |key, default, max| {
        url::form_urlencoded::parse(query)
            .find_map(|(name, value)| (name == key).then_some(value))
            .filter(|value| !value.is_empty())
            .map_or(Some(default), |value| {
                value.parse::<i32>().ok().filter(|n| (1..=max).contains(n))
            })
    };
    let Some(hours) = bounded("hours", 24, 8760) else {
        return api_error(StatusCode::BAD_REQUEST, "hours must be between 1 and 8760");
    };
    let Some(limit) = bounded("limit", 20, 200) else {
        return api_error(StatusCode::BAD_REQUEST, "limit must be between 1 and 200");
    };
    let Some(database) = state.events.database.as_deref() else {
        return private_json(Vec::<serde_json::Value>::new());
    };
    match database.top_ips(hours, limit).await {
        Ok(rows) => private_json(rows),
        Err(_) => api_error(StatusCode::INTERNAL_SERVER_ERROR, "top ip query failed"),
    }
}

pub(super) fn event_filter(query: &str) -> Result<Filter, &'static str> {
    let mut values = HashMap::new();
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        values.entry(name).or_insert(value);
    }
    let get = |name| values.get(name).map_or("", |value| value.as_ref());
    let limit = match get("limit") {
        "" => 100,
        value => value
            .parse::<usize>()
            .ok()
            .filter(|value| (1..=1000).contains(value))
            .ok_or("limit must be between 1 and 1000")?,
    };
    let before_id = match get("before_id") {
        "" => None,
        value => Some(
            value
                .parse::<i64>()
                .ok()
                .filter(|value| *value >= 1)
                .ok_or("before_id must be between 1 and 9223372036854775807")?,
        ),
    };
    let ray = get("ray").trim();
    if !ray.is_empty() && (ray.len() != 16 || !ray.bytes().all(|byte| byte.is_ascii_hexdigit())) {
        return Err("ray must contain 16 hexadecimal characters");
    }
    Ok(Filter {
        limit,
        before_id,
        site: get("site").into(),
        category: get("category").into(),
        severity: get("severity").into(),
        ip: get("ip").into(),
        ray: ray.to_ascii_lowercase(),
    })
}
