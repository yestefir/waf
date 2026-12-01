use super::*;

pub(super) fn convert_site(
    value: Value,
    index: usize,
    root: &Path,
    notices: &mut BTreeSet<String>,
) -> Result<Value> {
    let label = format!("sites[{index}]");
    let mut source = map(value, &label)?;
    let listener = source
        .get("listen")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("{label}.listen is required"))?;
    let listener = if let Some(port) = listener.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else if let Some(port) = listener.strip_prefix("localhost:") {
        format!("127.0.0.1:{port}")
    } else {
        listener.to_owned()
    };
    if listener.parse::<std::net::SocketAddr>().is_err() && !listener.contains("${") {
        return Err(format!("{label}.listen requires a literal socket address").into());
    }
    source.insert("listen".into(), listener.clone().into());
    if !meaningful(source.get("name")) {
        let name = source
            .get("hosts")
            .and_then(Value::as_sequence)
            .and_then(|hosts| hosts.first())
            .and_then(Value::as_str)
            .map(|host| host.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|host| !host.is_empty())
            .unwrap_or(listener);
        source.insert("name".into(), name.into());
    }
    if !meaningful(source.get("upstream")) {
        return Err(format!("{label}.upstream is required").into());
    }
    for key in ["upstream", "ws_upstream"] {
        if let Some(value) = source.get(key).and_then(Value::as_str) {
            if value.is_empty() && key == "ws_upstream" {
                source.remove(key);
            } else if url::Url::parse(value).is_ok_and(|url| {
                !url.username().is_empty() || url.password().is_some() || url.query().is_some()
            }) {
                return Err(
                    format!("{label}.{key} must not contain credentials or a query").into(),
                );
            }
        }
    }
    let per_site_identity = flag(&mut source, "identity")?;
    if flag(&mut source, "data_api")? {
        notices.insert(format!(
            "{label}.data_api: use the shared management listener"
        ));
    }
    for key in ["max_upload_bytes", "max_chunk_bytes"] {
        if integer(source.get(key).cloned(), &format!("{label}.{key}"))?
            .is_some_and(|value| value <= 0)
        {
            source.remove(key);
        }
    }
    let routes = take_sequence(&mut source, "ws_routes")?;
    let routes = convert_rows(
        routes,
        &format!("{label}.ws_routes"),
        &["path", "strip_prefix"],
        notices,
    )?;
    let mut site = Mapping::new();
    copy_same(
        &mut source,
        &mut site,
        &[
            "name",
            "listen",
            "hosts",
            "upstream",
            "ws_upstream",
            "challenge",
            "allowed_paths",
            "max_upload_bytes",
            "max_chunk_bytes",
            "rules_overlay_dir",
        ],
    );
    insert_sequence(&mut site, "ws_routes", routes);
    rebase(&mut site, "rules_overlay_dir", root)?;
    site.insert("identity".into(), per_site_identity.into());
    report(&source, &label, notices);
    Ok(Value::Mapping(site))
}

pub(super) fn convert_limits(
    old: &mut Mapping,
    output: &mut Mapping,
    notices: &mut BTreeSet<String>,
) -> Result<()> {
    let mut limits = take_map(old, "limits")?;
    let mut native = Mapping::new();
    for (from, to, default) in [
        ("max_body_bytes", "max_body_bytes", 1 << 20),
        ("max_nextjs_action_body_bytes", "max_action_bytes", 1 << 20),
        ("max_header_bytes", "max_header_bytes", 65536),
        ("max_url_length", "max_url_length", 8192),
    ] {
        let value = integer(limits.remove(from), from)?
            .filter(|value| *value > 0)
            .unwrap_or(default);
        native.insert(to.into(), value.into());
    }
    copy(
        &mut limits,
        &mut native,
        &[("upload_chunk_paths", "chunk_paths")],
    );
    let concurrency = integer(
        limits.remove("max_concurrent_requests"),
        "limits.max_concurrent_requests",
    )?
    .unwrap_or(0);
    if concurrency > 0 {
        native.insert("max_concurrent_requests".into(), concurrency.into());
    } else {
        notices.insert("limits.max_concurrent_requests: legacy unlimited mode uses Rust's default request concurrency cap".into());
    }
    report(&limits, "limits", notices);
    insert_map(output, "limits", native);
    Ok(())
}

pub(super) fn convert_rate(
    old: &mut Mapping,
    output: &mut Mapping,
    notices: &mut BTreeSet<String>,
) -> Result<()> {
    let mut rate = take_map(old, "rate_limit")?;
    let mut native = Mapping::new();
    native.insert("enabled".into(), flag(&mut rate, "enabled")?.into());
    let rps = number(
        rate.remove("requests_per_second"),
        "rate_limit.requests_per_second",
    )?
    .filter(|value| *value > 0.0)
    .unwrap_or(100.0);
    let burst = number(rate.remove("burst"), "rate_limit.burst")?
        .filter(|value| *value > 0.0)
        .unwrap_or(rps * 3.0);
    native.insert("requests_per_second".into(), serde_yaml::to_value(rps)?);
    native.insert("burst".into(), serde_yaml::to_value(burst)?);
    positive(&mut rate, &mut native, "ban_seconds", 60)?;
    positive(&mut rate, &mut native, "max_ban_seconds", 300)?;
    positive(&mut rate, &mut native, "escalation_window_seconds", 3600)?;
    let profiles = take_sequence(&mut rate, "profiles")?;
    insert_sequence(
        &mut native,
        "profiles",
        convert_rows(
            profiles,
            "rate_limit.profiles",
            &[
                "name",
                "path",
                "methods",
                "header",
                "navigation_only",
                "requests_per_second",
                "burst",
                "ban_seconds",
            ],
            notices,
        )?,
    );
    report(&rate, "rate_limit", notices);
    insert_map(output, "rate_limit", native);
    Ok(())
}

pub(super) fn convert_rows(
    rows: Vec<Value>,
    path: &str,
    fields: &[&str],
    notices: &mut BTreeSet<String>,
) -> Result<Vec<Value>> {
    rows.into_iter()
        .enumerate()
        .map(|(index, row)| {
            let path = format!("{path}[{index}]");
            let mut source = map(row, &path)?;
            let mut target = Mapping::new();
            copy_same(&mut source, &mut target, fields);
            report(&source, &path, notices);
            Ok(Value::Mapping(target))
        })
        .collect()
}
