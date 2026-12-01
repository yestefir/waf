use super::*;

pub(super) fn make_response(status: u16, body: Value) -> Result<Response, Status> {
    make_serialized_response(status, &body)
}

pub(super) fn make_serialized_response(
    status: u16,
    body: &impl Serialize,
) -> Result<Response, Status> {
    let mut headers = BTreeMap::new();
    headers.insert("Content-Type".into(), vec!["application/json".into()]);
    let mut body = module::go_json_to_vec(body)
        .map_err(|_| Status::internal("admin response serialization failed"))?;
    body.push(b'\n');
    Ok(Response {
        status,
        header: headers,
        body,
    })
}

pub(super) fn disabled_rate_status() -> Box<RawValue> {
    RawValue::from_string(
        r#"{"active_bans":[],"backend":"none","ban_scope":"observed_on_this_instance","configurable":false,"enabled":false,"fallback":false,"profiles":[],"redis_errors":0,"skip_paths":[]}"#.into(),
    )
    .expect("valid disabled rate-limit JSON")
}

pub(super) fn counter_value(value: &Value) -> u64 {
    value.as_i64().unwrap_or(0).max(0) as u64
}

pub(super) fn go_g(value: f64) -> String {
    if value == 0.0 {
        return if value.is_sign_negative() { "-0" } else { "0" }.into();
    }
    if !value.is_finite() {
        if value.is_nan() {
            return "NaN".into();
        }
        return match value.partial_cmp(&0.0) {
            Some(std::cmp::Ordering::Less) => "-Inf".into(),
            _ => "+Inf".into(),
        };
    }
    let scientific = format!("{value:.5e}");
    let (mantissa, exponent) = scientific.split_once('e').unwrap_or((&scientific, "0"));
    let exponent = exponent.parse::<i32>().unwrap_or(0);
    if exponent < -4 || exponent >= 6 {
        let mantissa = mantissa.trim_end_matches('0').trim_end_matches('.');
        let sign = if exponent < 0 { '-' } else { '+' };
        format!("{mantissa}e{sign}{:02}", exponent.unsigned_abs())
    } else {
        let precision = (5 - exponent).max(0) as usize;
        let fixed = format!("{value:.precision$}");
        if fixed.contains('.') {
            fixed.trim_end_matches('0').trim_end_matches('.').to_owned()
        } else {
            fixed
        }
    }
}

pub(super) fn category_totals(value: &Value) -> BTreeMap<String, u64> {
    value
        .as_object()
        .into_iter()
        .flat_map(|categories| categories.iter())
        .filter_map(|(category, count)| {
            count
                .as_i64()
                .filter(|count| *count >= 0)
                .map(|count| (category.clone(), count as u64))
        })
        .collect()
}

pub(super) fn make_raw_response(status: u16, body: Box<RawValue>) -> Result<Response, Status> {
    let mut bytes = body.get().as_bytes().to_vec();
    bytes.push(b'\n');
    Ok(Response {
        status,
        header: BTreeMap::from([("Content-Type".into(), vec!["application/json".into()])]),
        body: bytes,
    })
}

pub(super) fn make_text_response(status: u16, body: String) -> Result<Response, Status> {
    Ok(Response {
        status,
        header: BTreeMap::from([(
            "Content-Type".into(),
            vec!["text/plain; version=0.0.4".into()],
        )]),
        body: body.into_bytes(),
    })
}

pub(super) async fn pass(
    context: &module::CallContext,
    client: Option<&Client>,
    method: &str,
    timeout: Duration,
    fallback: Value,
) -> Result<Response, Status> {
    let Some(client) = client else {
        if fallback.get("error").is_some() {
            return make_response(503, fallback);
        }
        return make_response(200, fallback);
    };
    match client
        .call_with_context_timeout::<_, Box<RawValue>>(context, method, json!({}), timeout)
        .await
    {
        Ok(value) => make_raw_response(200, value),
        Err(_) => make_response(503, json!({"error":"waf data unavailable"})),
    }
}

pub(super) async fn optional_call(
    context: &module::CallContext,
    client: Option<&Client>,
    method: &str,
    input: Value,
    timeout: Duration,
) -> Result<Option<Value>, Status> {
    let Some(client) = client else {
        return Ok(None);
    };
    client
        .call_with_context_timeout(context, method, input, timeout)
        .await
        .map(Some)
}
