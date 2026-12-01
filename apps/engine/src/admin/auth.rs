use super::*;

pub(crate) fn callback_options(cfg: &Config) -> Result<Option<IdentityCallback>, &'static str> {
    if cfg.data_api.enabled {
        let callback = std::env::var("WAF_CALLBACK_TOKEN")
            .ok()
            .filter(|token| !token.is_empty());
        if callback
            .as_deref()
            .is_some_and(|token| !valid_admin_token(token) || token == cfg.data_api.secret_key)
        {
            return Err("WAF_CALLBACK_TOKEN must be a separate token of at least 32 bytes");
        }
    }
    let hours = cfg.identity.link_trust_hours;
    if hours == 0 {
        return Ok(None);
    }
    if !(1..=720).contains(&hours)
        || !cfg.identity.enabled
        || !cfg.data_api.enabled
        || cfg.postgres.url.is_empty()
    {
        return Err(
            "identity.link_trust_hours requires identity, data_api, postgres and a duration of 1..720 hours",
        );
    }
    let token = std::env::var("WAF_CALLBACK_TOKEN").unwrap_or_default();
    if !valid_admin_token(&token) || token == cfg.data_api.secret_key {
        return Err(
            "identity callback requires a separate WAF_CALLBACK_TOKEN of at least 32 bytes",
        );
    }
    Ok(Some(IdentityCallback { hours }))
}

pub(super) fn valid_admin_token(token: &str) -> bool {
    token.len() >= 32
        && token.trim() == token
        && !token.bytes().any(|byte| byte.is_ascii_whitespace())
        && HeaderValue::from_str(token).is_ok()
}

pub(super) async fn authorize(
    State(state): State<AdminState>,
    request: Request,
    next: Next,
) -> Response {
    match verify_signature(&state, request).await {
        Ok(request) => next.run(request).await,
        Err(response) => response,
    }
}

pub(super) async fn verify_signature(
    state: &AdminState,
    request: Request,
) -> Result<Request, Response> {
    let headers = request.headers();
    let authorization = single_header(headers, header::AUTHORIZATION.as_str())
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("WAF-HMAC-SHA256 Credential="))
        .and_then(|value| value.split_once(", Signature="));
    let Some((access_key, signature)) = authorization else {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    let (access_key, signature) = (access_key.to_owned(), signature.to_owned());
    if access_key != state.access_key || !valid_hex(&signature, 64) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let Some(date) = single_header(headers, "x-waf-date")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i64>().ok())
    else {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or_default();
    if date.abs_diff(now) > 300 {
        return Err(api_error(StatusCode::UNAUTHORIZED, "expired signature"));
    }
    let Some(nonce) = single_header(headers, "x-waf-nonce")
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_hex(value, 32))
        .map(str::to_owned)
    else {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    let Some(expected_body_hash) = single_header(headers, "x-waf-content-sha256")
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_hex(value, 64))
        .map(str::to_owned)
    else {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    let (parts, body) = request.into_parts();
    let body = match tokio::time::timeout(
        state.request_body_timeout,
        to_bytes(body, state.signed_body_limit),
    )
    .await
    {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => {
            return Err(api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            ));
        }
        Err(_) => {
            return Err(api_error(
                StatusCode::REQUEST_TIMEOUT,
                "request body timeout",
            ));
        }
    };
    let body_hash = digest(&SHA256, &body);
    let body_hash = hex(body_hash.as_ref());
    if !bool::from(body_hash.as_bytes().ct_eq(expected_body_hash.as_bytes())) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let target = parts
        .uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or("/");
    let canonical = format!(
        "{}\n{}\n{}\n{}\n{}",
        parts.method.as_str(),
        target,
        date,
        nonce,
        body_hash
    );
    let Some(signature_bytes) = decode_hex(&signature) else {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    if hmac::verify(&state.signing_key, canonical.as_bytes(), &signature_bytes).is_err() {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    match claim_nonce(state, &access_key, &nonce).await {
        Ok(true) => {}
        Ok(false) => return Err(api_error(StatusCode::UNAUTHORIZED, "replayed request")),
        Err(()) => {
            return Err(api_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "replay protection unavailable",
            ));
        }
    }
    Ok(Request::from_parts(parts, Body::from(body)))
}

pub(super) fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a HeaderValue> {
    let name = HeaderName::from_bytes(name.as_bytes()).ok()?;
    let values = headers.get_all(name);
    if values.iter().count() == 1 {
        values.iter().next()
    } else {
        None
    }
}

pub(super) fn valid_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

pub(super) fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !value.len().is_multiple_of(2) || !valid_hex(value, value.len()) {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Some((hex_digit(pair[0])? << 4) | hex_digit(pair[1])?))
        .collect()
}

pub(super) fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

pub(super) fn hex(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

pub(super) async fn claim_nonce(
    state: &AdminState,
    access_key: &str,
    nonce: &str,
) -> Result<bool, ()> {
    if let Some(redis) = &state.redis_state {
        let key = format!("admin-api:nonce:{access_key}:{nonce}");
        return redis
            .set_if_absent(&key, "1", Duration::from_secs(300))
            .await
            .map_err(|_| ());
    }
    let Ok(mut entries) = state.replay_nonces.lock() else {
        return Err(());
    };
    entries.retain(|_, created| created.elapsed() < Duration::from_secs(300));
    if entries.len() >= 100_000 {
        return Err(());
    }
    let key = format!("{access_key}:{nonce}");
    if entries.contains_key(&key) {
        return Ok(false);
    }
    entries.insert(key, Instant::now());
    Ok(true)
}
