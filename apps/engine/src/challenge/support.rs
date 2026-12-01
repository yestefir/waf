use super::*;

impl Challenge {
    pub(super) fn sign(&self, raw: &str) -> String {
        format!("{}.{}", GO_RAW_URL.encode(raw), self.signature(raw))
    }

    pub(super) fn signature(&self, raw: &str) -> String {
        let signature = hmac::sign(&self.key, raw.as_bytes());
        GO_RAW_URL.encode(signature.as_ref())
    }

    pub(super) fn decode(&self, token: &str) -> Option<String> {
        let (body, signature) = token.split_once('.')?;
        let body = GO_RAW_URL
            .decode(
                body.bytes()
                    .filter(|byte| !matches!(byte, b'\r' | b'\n'))
                    .collect::<Vec<_>>(),
            )
            .ok()?;
        let body = String::from_utf8(body).ok()?;
        let expected = self.signature(&body);
        use subtle::ConstantTimeEq;
        bool::from(expected.as_bytes().ct_eq(signature.as_bytes())).then_some(body)
    }
}

pub(super) fn matches_ip(value: &str, ip: IpAddr) -> bool {
    value
        .parse::<IpAddr>()
        .is_ok_and(|parsed| parsed.to_canonical() == ip || parsed.is_loopback() && ip.is_loopback())
}

pub(super) fn reject(
    status: StatusCode,
    reason: &'static str,
    error: &'static str,
) -> Response<Body> {
    let mut response = json_response(status, serde_json::json!({"ok": false, "error": error}));
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
        .headers_mut()
        .insert("x-waf-challenge-failure", HeaderValue::from_static(reason));
    response
}

pub(super) fn json_response(status: StatusCode, value: serde_json::Value) -> Response<Body> {
    let mut bytes = serde_json::to_vec(&value).expect("serializing JSON value");
    bytes.push(b'\n');
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response<Body> {
        let mut response = reject(self.0, self.1, self.2);
        if let Some(seconds) = match self.1 {
            "storage" => Some("5"),
            "capacity" => Some("60"),
            _ => None,
        } {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static(seconds));
        }
        response
    }
}

pub(super) fn rejection(
    status: StatusCode,
    reason: &'static str,
    error: &'static str,
) -> Rejection {
    Rejection(status, reason, error)
}

pub(super) fn storage_error() -> Rejection {
    rejection(
        StatusCode::SERVICE_UNAVAILABLE,
        "storage",
        "verification storage unavailable",
    )
}

pub(super) fn now_ms() -> i64 {
    (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

pub(super) fn random_hex() -> Result<String, ring::error::Unspecified> {
    let mut bytes = [0; 16];
    SystemRandom::new().fill(&mut bytes)?;
    Ok(hex(&bytes))
}

pub(super) fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}
