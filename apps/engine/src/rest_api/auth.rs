use super::*;

pub(super) async fn verify_hmac_request(
    state: &HttpState,
    request: Request<Body>,
) -> Result<(Request<Body>, String), Response> {
    let headers = request.headers();
    if headers.get_all(header::AUTHORIZATION).iter().count() != 1
        || ["x-waf-date", "x-waf-nonce", "x-waf-content-sha256"]
            .iter()
            .any(|name| headers.get_all(*name).iter().count() != 1)
        || headers.contains_key("x-waf-token")
    {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("WAF-HMAC-SHA256 Credential="))
        .and_then(|value| value.split_once(", Signature="));
    let Some((access_key, signature)) = authorization else {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    };
    if access_key != state.access_key || !valid_hex(signature, 64) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let (access_key, signature) = (access_key.to_owned(), signature.to_owned());
    let date = headers
        .get("x-waf-date")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i64>().ok())
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or_default();
    if date.abs_diff(now) > 300 {
        return Err(api_error(StatusCode::UNAUTHORIZED, "expired signature"));
    }
    let nonce = headers
        .get("x-waf-nonce")
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_hex(value, 32))
        .map(str::to_owned)
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let expected_hash = headers
        .get("x-waf-content-sha256")
        .and_then(|value| value.to_str().ok())
        .filter(|value| valid_hex(value, 64))
        .map(str::to_owned)
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    let (parts, body) = request.into_parts();
    let body = match tokio::time::timeout(Duration::from_secs(10), to_bytes(body, 64 * 1024)).await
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
    let body_hash = hex(digest(&SHA256, &body).as_ref());
    if !bool::from(body_hash.as_bytes().ct_eq(expected_hash.as_bytes())) {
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
    let signature_bytes = decode_hex(&signature)
        .ok_or_else(|| api_error(StatusCode::UNAUTHORIZED, "unauthorized"))?;
    if hmac::verify(&state.signing_key, canonical.as_bytes(), &signature_bytes).is_err() {
        return Err(api_error(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let mut nonces = state.replay_nonces.lock().await;
    nonces.retain(|_, created| created.elapsed() < Duration::from_secs(300));
    if nonces.contains_key(&nonce) {
        return Err(api_error(StatusCode::UNAUTHORIZED, "replayed request"));
    }
    if nonces.len() >= 100_000 {
        return Err(api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "replay protection unavailable",
        ));
    }
    nonces.insert(nonce, Instant::now());
    Ok((Request::from_parts(parts, Body::from(body)), access_key))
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
        use std::fmt::Write;
        let _ = write!(result, "{byte:02x}");
    }
    result
}
