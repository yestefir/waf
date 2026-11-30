use std::{env, error::Error, ffi::OsString, future::Future, sync::Arc};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{MapAccess, Visitor},
};
use serde_json::{Value, json, value::RawValue};
use tokio::sync::{Mutex, RwLock};
use tonic::Status;
use waf::module::{self, CallContext, Hooks, Manifest};

use super::Database;

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    url_env: String,
    retention_days: i64,
    purge_interval_minutes: i64,
    migrations_run: bool,
    #[serde(default)]
    migrations_allow_drift: bool,
    #[serde(default = "default_migrations_table")]
    migrations_table: String,
    #[serde(default = "default_migrations_lock_timeout")]
    migrations_lock_timeout_seconds: i64,
    #[serde(default = "default_migrations_timeout")]
    migrations_timeout_seconds: i64,
}

fn default_migrations_table() -> String {
    "waf_migrations".into()
}

fn default_migrations_lock_timeout() -> i64 {
    60
}

fn default_migrations_timeout() -> i64 {
    600
}

impl Default for Config {
    fn default() -> Self {
        Self {
            url_env: "WAF_DB_URL".into(),
            retention_days: 90,
            purge_interval_minutes: 60,
            migrations_run: true,
            migrations_allow_drift: false,
            migrations_table: default_migrations_table(),
            migrations_lock_timeout_seconds: default_migrations_lock_timeout(),
            migrations_timeout_seconds: default_migrations_timeout(),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Request {
    #[serde(alias = "IP", alias = "Ip", deserialize_with = "default_on_null")]
    ip: String,
    #[serde(alias = "Reason", deserialize_with = "default_on_null")]
    reason: String,
    #[serde(alias = "Source", deserialize_with = "default_on_null")]
    source: String,
    #[serde(alias = "EXPIRES_AT", with = "::time::serde::rfc3339::option")]
    expires_at: Option<::time::OffsetDateTime>,
    #[serde(alias = "Hours", deserialize_with = "default_on_null")]
    hours: i64,
    #[serde(alias = "Threshold", deserialize_with = "default_on_null")]
    threshold: i64,
    #[serde(alias = "Days", deserialize_with = "default_on_null")]
    days: i64,
    #[serde(alias = "Limit", deserialize_with = "default_on_null")]
    limit: i64,
    #[serde(alias = "BEFORE_ID", deserialize_with = "default_on_null")]
    before_id: i64,
    #[serde(alias = "Site", deserialize_with = "default_on_null")]
    site: String,
    #[serde(alias = "Category", deserialize_with = "default_on_null")]
    category: String,
    #[serde(alias = "Severity", deserialize_with = "default_on_null")]
    severity: String,
    #[serde(alias = "Ray", deserialize_with = "default_on_null")]
    ray: String,
    #[serde(alias = "Event")]
    event: Option<crate::events::Event>,
    #[serde(alias = "Records", default, deserialize_with = "visitor_records")]
    records: Vec<crate::visitors::ReplicatedRecord>,
    #[serde(alias = "Since", default, with = "::time::serde::rfc3339::option")]
    since: Option<::time::OffsetDateTime>,
    #[serde(alias = "Cursor", default, with = "::time::serde::rfc3339::option")]
    cursor: Option<::time::OffsetDateTime>,
    #[serde(alias = "CURSOR_IP", deserialize_with = "default_on_null")]
    cursor_ip: String,
    #[serde(alias = "Before", default, with = "::time::serde::rfc3339::option")]
    before: Option<::time::OffsetDateTime>,
    #[serde(alias = "BEFORE_IP", deserialize_with = "default_on_null")]
    before_ip: String,
    #[serde(alias = "ACCOUNT_REF", deserialize_with = "default_on_null")]
    account_ref: String,
    #[serde(alias = "OLD_IP", deserialize_with = "default_on_null")]
    old_ip: String,
    #[serde(alias = "NEW_IP", deserialize_with = "default_on_null")]
    new_ip: String,
    #[serde(alias = "Vouched", deserialize_with = "default_on_null")]
    vouched: bool,
    #[serde(alias = "Set")]
    set: Value,
    #[serde(alias = "Directory", deserialize_with = "default_on_null")]
    directory: String,
}

fn default_on_null<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn visitor_records<'de, D>(
    deserializer: D,
) -> Result<Vec<crate::visitors::ReplicatedRecord>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(
        Option::<Vec<Option<crate::visitors::ReplicatedRecord>>>::deserialize(deserializer)?
            .unwrap_or_default()
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect(),
    )
}

fn empty_list_as_null<T: Serialize>(items: Vec<T>) -> Value {
    if items.is_empty() {
        Value::Null
    } else {
        json!(items)
    }
}

#[derive(Default)]
struct RawFields(Vec<(String, Box<RawValue>)>);

impl<'de> Deserialize<'de> for RawFields {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FieldsVisitor;

        impl<'de> Visitor<'de> for FieldsVisitor {
            type Value = RawFields;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut fields = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    fields.push((key, map.next_value()?));
                }
                Ok(RawFields(fields))
            }
        }

        deserializer.deserialize_map(FieldsVisitor)
    }
}

const REQUEST_FIELDS: &[&str] = &[
    "ip",
    "reason",
    "source",
    "expires_at",
    "hours",
    "threshold",
    "days",
    "limit",
    "before_id",
    "site",
    "category",
    "severity",
    "ray",
    "event",
    "records",
    "since",
    "cursor",
    "cursor_ip",
    "before",
    "before_ip",
    "account_ref",
    "old_ip",
    "new_ip",
    "vouched",
    "set",
    "directory",
];
const EVENT_FIELDS: &[&str] = &[
    "id",
    "time",
    "site",
    "ip",
    "method",
    "path",
    "category",
    "rule",
    "severity",
    "action",
    "user_agent",
    "detail",
];
const VISITOR_FIELDS: &[&str] = &["IP", "First", "Last", "Strike", "Clean", "Slots"];
const SET_FIELDS: &[&str] = &["Requests", "Responses", "UserAgents", "Digest"];
const PATTERN_FIELDS: &[&str] = &[
    "Name",
    "Category",
    "Pattern",
    "Targets",
    "Severity",
    "MinStatus",
    "Description",
];

fn normalize_object(raw: &RawValue, fields: &[&str]) -> Result<Value, Status> {
    if !raw.get().trim_start().starts_with('{') {
        return serde_json::from_str(raw.get())
            .map_err(|_| Status::unknown("invalid PostgreSQL request"));
    }
    let raw_fields: RawFields = serde_json::from_str(raw.get())
        .map_err(|_| Status::unknown("invalid PostgreSQL request"))?;
    let mut normalized = serde_json::Map::new();
    for (key, value) in raw_fields.0 {
        let canonical = fields
            .iter()
            .find(|field| module::go_json_field_eq(&key, field))
            .copied()
            .unwrap_or(&key);
        if value.get().trim() == "null" && null_preserves(fields, canonical) {
            continue;
        }
        let value = match canonical {
            "event" => normalize_object(&value, EVENT_FIELDS)?,
            "records" => normalize_array(&value, VISITOR_FIELDS)?,
            "set" => normalize_set(&value)?,
            _ => serde_json::from_str(value.get())
                .map_err(|_| Status::unknown("invalid PostgreSQL request"))?,
        };
        if matches!(canonical, "event" | "set")
            && let Some(previous) = normalized.get_mut(canonical)
        {
            merge_json_object(previous, value);
            continue;
        }
        normalized.insert(canonical.to_owned(), value);
    }
    Ok(Value::Object(normalized))
}

fn merge_json_object(target: &mut Value, source: Value) {
    match source {
        Value::Object(source) => {
            if let Value::Object(target) = target {
                for (key, value) in source {
                    if let Some(previous) = target.get_mut(&key) {
                        merge_json_object(previous, value);
                    } else {
                        target.insert(key, value);
                    }
                }
            } else {
                *target = Value::Object(source);
            }
        }
        value => *target = value,
    }
}

fn null_preserves(fields: &[&str], field: &str) -> bool {
    if fields == REQUEST_FIELDS {
        !matches!(field, "expires_at" | "records")
    } else if fields == SET_FIELDS {
        field == "Digest"
    } else if fields == PATTERN_FIELDS {
        field != "Targets"
    } else {
        fields == EVENT_FIELDS || fields == VISITOR_FIELDS
    }
}

fn normalize_set(raw: &RawValue) -> Result<Value, Status> {
    if !raw.get().trim_start().starts_with('{') {
        return serde_json::from_str(raw.get())
            .map_err(|_| Status::unknown("invalid PostgreSQL request"));
    }
    let raw_fields: RawFields = serde_json::from_str(raw.get())
        .map_err(|_| Status::unknown("invalid PostgreSQL request"))?;
    let mut normalized = serde_json::Map::new();
    for (key, value) in raw_fields.0 {
        let canonical = SET_FIELDS
            .iter()
            .find(|field| module::go_json_field_eq(&key, field))
            .copied()
            .unwrap_or(&key);
        if value.get().trim() == "null" && canonical == "Digest" {
            continue;
        }
        let value = if ["Requests", "Responses", "UserAgents"]
            .iter()
            .any(|field| module::go_json_field_eq(canonical, field))
        {
            normalize_array(&value, PATTERN_FIELDS)?
        } else {
            serde_json::from_str(value.get())
                .map_err(|_| Status::unknown("invalid PostgreSQL request"))?
        };
        normalized.insert(canonical.to_owned(), value);
    }
    Ok(Value::Object(normalized))
}

fn normalize_array(raw: &RawValue, fields: &[&str]) -> Result<Value, Status> {
    if !raw.get().trim_start().starts_with('[') {
        return serde_json::from_str(raw.get())
            .map_err(|_| Status::unknown("invalid PostgreSQL request"));
    }
    let items: Vec<Box<RawValue>> = serde_json::from_str(raw.get())
        .map_err(|_| Status::unknown("invalid PostgreSQL request"))?;
    items
        .iter()
        .map(|item| {
            if fields == PATTERN_FIELDS && item.get().trim() == "null" {
                Ok(Value::Object(serde_json::Map::new()))
            } else {
                normalize_object(item, fields)
            }
        })
        .collect::<Result<Vec<_>, _>>()
        .map(|items| json!(items))
}

fn normalize_request(raw: &RawValue) -> Result<Value, Status> {
    if raw.get().trim() == "null" {
        return Ok(Value::Null);
    }
    normalize_object(raw, REQUEST_FIELDS)
}

fn normalize_rule_patterns(mut patterns: Value) -> Value {
    if let Value::Array(patterns) = &mut patterns {
        for pattern in patterns {
            if let Value::Object(pattern) = pattern {
                for field in ["Severity", "Description"] {
                    if pattern.get(field).is_none_or(Value::is_null) {
                        pattern.insert(field.to_owned(), Value::String(String::new()));
                    }
                }
            }
        }
    }
    patterns
}

fn canonical_ip(input: &str) -> Option<String> {
    if let Ok(ip) = input.parse::<std::net::IpAddr>() {
        return Some(ip.to_canonical().to_string());
    }
    let (address, zone) = input.split_once('%')?;
    if zone.is_empty() {
        return None;
    }
    let ip = address.parse::<std::net::Ipv6Addr>().ok()?;
    Some(match ip.to_ipv4_mapped() {
        Some(ip) => ip.to_string(),
        None => format!("{ip}%{zone}"),
    })
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("postgres", "1.1.0");
    manifest.capabilities = vec!["storage.postgres".into(), "postgres.write-stats".into()];
    manifest.requirements = Some(json!({"module":"postgres", "name":"PostgreSQL Persistence",
        "description":"Relational database storage, audit log archiving and schema migrations",
        "provides":manifest.capabilities, "dependencies":[],
        "consumers":["events", "identity", "reputation", "proxy", "rest-api"]}));
    module::run_with_args(manifest, args, |host| {
        let cfg: Config = module::load_config(host.directory())?;
        let retention_days = if cfg.retention_days <= 0 {
            90
        } else {
            cfg.retention_days
        };
        let purge_interval_minutes = if cfg.purge_interval_minutes <= 0 {
            60
        } else {
            cfg.purge_interval_minutes
        };
        let url = env::var(&cfg.url_env).unwrap_or_default();
        if url.is_empty() {
            return Err("PostgreSQL connection secret is missing".into());
        }
        let pg_config = crate::config::Postgres {
            url,
            retention_days,
            purge_interval_minutes,
            migrations_run: cfg.migrations_run,
            migrations_allow_drift: cfg.migrations_allow_drift,
            migrations_table: cfg.migrations_table,
            migrations_lock_timeout_seconds: cfg.migrations_lock_timeout_seconds,
            migrations_timeout_seconds: cfg.migrations_timeout_seconds,
        };
        let options =
            super::options(&pg_config)?.ok_or("PostgreSQL connection secret is missing")?;
        let (database, writer) = Database::start(options, &pg_config);
        let visitors = Arc::new(crate::visitors::History::new(database.clone()));
        let lifecycle = Arc::new(RwLock::new(false));
        let db = database.clone();
        let lifecycle_status = lifecycle.clone();
        host.handle_raw_with_context("postgres.status", move |context, raw| {
            let db = db.clone();
            let lifecycle = lifecycle_status.clone();
            async move {
                let stopped = lifecycle.read().await;
                if *stopped {
                    return Err(Status::unknown("PostgreSQL module stopped"));
                }
                decode_request(normalize_request(raw.as_ref())?)?;
                Ok(json!({"ready":status_ready(&db, &context).await}))
            }
        })?;
        for op in [
            "postgres.events.add",
            "postgres.write.stats",
            "postgres.requests.add",
            "postgres.requests.stats",
            "postgres.events.stats",
            "postgres.events.history",
            "postgres.events.top-ips",
            "postgres.bans.list",
            "postgres.bans.check",
            "postgres.bans.add",
            "postgres.bans.remove",
            "postgres.bans.candidates",
            "postgres.events.offenders",
            "postgres.visitors.touch",
            "postgres.visitors.load",
            "postgres.visitors.changes",
            "postgres.visitors.save",
            "postgres.visitors.purge",
            "postgres.visitors.cursor",
            "postgres.visitors.load-page",
            "postgres.visitors.changes-page",
            "postgres.identity.link",
            "postgres.rules.state",
            "postgres.rules.snapshots",
            "postgres.rules.activate",
            "postgres.migrations",
        ] {
            let db = database.clone();
            let visitor_store = visitors.clone();
            let lifecycle = lifecycle.clone();
            host.handle_raw_with_context(op, move |context, raw| {
                let db = db.clone();
                let visitor_store = visitor_store.clone();
                let lifecycle = lifecycle.clone();
                let op = op.to_owned();
                async move {
                    let local_operation =
                        matches!(op.as_str(), "postgres.events.add" | "postgres.requests.add");
                    let work = async move {
                        let stopped = lifecycle.read().await;
                        if *stopped {
                            return Err(Status::unknown("PostgreSQL module stopped"));
                        }
                        call(&db, &visitor_store, &op, raw).await
                    };
                    if local_operation {
                        work.await
                    } else {
                        with_call_context(context, work).await
                    }
                }
            })?;
        }
        let writer = Arc::new(Mutex::new(Some(writer)));
        let preflight_writer = writer.clone();
        Ok(Hooks {
            preflight: Some(Arc::new(move |host| {
                let writer = preflight_writer.clone();
                Box::pin(async move {
                    let context = host.context();
                    let startup = {
                        let mut writer = writer.lock().await;
                        writer
                            .as_mut()
                            .and_then(|writer| writer.startup.take())
                            .ok_or_else(|| Status::unknown("PostgreSQL startup unavailable"))?
                    };
                    let result = tokio::select! {
                        biased;
                        () = context.cancelled() => Err(Status::cancelled("context canceled")),
                        result = startup => match result {
                            Ok(Ok(())) => Ok(()),
                            Ok(Err(error)) => Err(Status::unknown(error)),
                            Err(_) => Err(Status::unknown("PostgreSQL startup worker stopped")),
                        }
                    };
                    if result.is_err()
                        && let Some(writer) = writer.lock().await.take()
                    {
                        writer.close().await;
                    }
                    result
                })
            })),
            stop: Some(Arc::new(move |_| {
                let writer = writer.clone();
                let lifecycle = lifecycle.clone();
                Box::pin(async move {
                    let mut stopped = lifecycle.write().await;
                    *stopped = true;
                    if let Some(writer) = writer.lock().await.take() {
                        writer.close().await;
                    }
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}

async fn with_call_context<T>(
    context: CallContext,
    work: impl Future<Output = Result<T, Status>>,
) -> Result<T, Status> {
    let cancelled = || {
        if context
            .deadline()
            .is_some_and(|deadline| deadline <= std::time::Instant::now())
        {
            Status::deadline_exceeded("context deadline exceeded")
        } else {
            Status::cancelled("context canceled")
        }
    };
    if let Some(deadline) = context.deadline() {
        tokio::select! {
            biased;
            () = context.cancelled() => Err(cancelled()),
            result = tokio::time::timeout(deadline.saturating_duration_since(std::time::Instant::now()), work) => {
                result.unwrap_or_else(|_| Err(Status::deadline_exceeded("context deadline exceeded")))
            }
        }
    } else {
        tokio::select! {
            biased;
            () = context.cancelled() => Err(cancelled()),
            result = work => result,
        }
    }
}

async fn call(
    db: &Database,
    visitors: &crate::visitors::History,
    op: &str,
    raw: Box<RawValue>,
) -> Result<Value, Status> {
    let value = normalize_request(raw.as_ref())?;
    let event = value
        .as_object()
        .and_then(|object| {
            object
                .iter()
                .find(|(name, _)| module::go_json_field_eq(name, "event"))
        })
        .map(|(_, event)| event.clone());
    let input = decode_request(value)?;
    if op == "postgres.events.add"
        && event
            .as_ref()
            .and_then(Value::as_object)
            .is_none_or(|event| {
                ["ip", "category"].iter().any(|field| {
                    event
                        .iter()
                        .find(|(name, _)| module::go_json_field_eq(name, field))
                        .and_then(|(_, value)| value.as_str())
                        .is_none_or(str::is_empty)
                })
            })
    {
        return Err(Status::unknown("event IP and category required"));
    }
    let hours = input.hours as i32;
    let limit = input.limit as i32;
    let ip = || canonical_ip(&input.ip).ok_or_else(|| Status::unknown("invalid IP"));
    match op {
        "postgres.events.add" => {
            let mut event = input
                .event
                .ok_or_else(|| Status::unknown("event is required"))?;
            event.normalize_module_time().map_err(Status::unknown)?;
            Ok(json!({"queued":db.enqueue(Arc::new(event))}))
        }
        "postgres.write.stats" => Ok(serde_json::to_value(db.write_stats()).map_err(internal)?),
        "postgres.requests.add" => {
            db.count_request();
            Ok(json!({}))
        }
        "postgres.requests.stats" => Ok(json!(db.request_stats().await.map_err(internal)?)),
        "postgres.events.stats" => {
            let (total_events, by_category) = db.event_stats().await.map_err(internal)?;
            Ok(json!({"TotalEvents":total_events,"ByCategory":by_category}))
        }
        "postgres.events.history" => {
            let filter = crate::events::Filter {
                limit: limit as usize,
                before_id: (input.before_id != 0).then_some(input.before_id),
                site: input.site,
                category: input.category,
                severity: input.severity,
                ip: input.ip,
                ray: input.ray,
            };
            Ok(json!(db.history(&filter).await.map_err(internal)?))
        }
        "postgres.events.top-ips" => Ok(json!(db.top_ips(hours, limit).await.map_err(internal)?)),
        "postgres.bans.list" => Ok(json!(db.active_bans().await.map_err(internal)?)),
        "postgres.bans.check" => {
            Ok(json!({"banned":db.is_banned(&ip()?).await.map_err(internal)?}))
        }
        "postgres.bans.add" => {
            let ip = ip()?;
            let result = db
                .add_ban(
                    &ip,
                    &input.reason,
                    if input.source.is_empty() {
                        "manual"
                    } else {
                        &input.source
                    },
                    input.expires_at,
                )
                .await;
            match result {
                Ok(_) => {}
                Err(error) if Database::is_ban_capacity_error(&error) => {
                    return Err(Status::resource_exhausted("active IP ban capacity reached"));
                }
                Err(error) => return Err(internal(error)),
            }
            Ok(json!({}))
        }
        "postgres.bans.remove" => {
            db.remove_ban(&ip()?).await.map_err(internal)?;
            Ok(json!({}))
        }
        "postgres.bans.candidates" => {
            if input.threshold < 1 {
                return Err(Status::unknown("positive threshold required"));
            }
            let candidates = db
                .ban_candidates(hours, input.threshold)
                .await
                .map_err(internal)?;
            Ok(if candidates.is_empty() {
                Value::Null
            } else {
                json!(candidates)
            })
        }
        "postgres.events.offenders" => {
            if input.threshold < 1 || input.days < 1 {
                return Err(Status::unknown(
                    "positive hours, threshold and days required",
                ));
            }
            let offenders = db
                .offenders(hours, input.threshold, input.days)
                .await
                .map_err(internal)?;
            Ok(json!(offenders))
        }
        "postgres.visitors.touch" => {
            let ip = ip()?;
            let first_seen = visitors
                .touch_ip(&ip)
                .await
                .map_err(|_| Status::unknown("visitor history unavailable"))?;
            Ok(
                json!({"first_seen":first_seen.format(&time::format_description::well_known::Rfc3339).map_err(internal)?}),
            )
        }
        "postgres.visitors.load" => {
            let since = input.since.unwrap_or_else(zero_time);
            let (records, cursor) = visitors.load_module(since, limit).await.map_err(internal)?;
            Ok(
                json!({"records":empty_list_as_null(records),"cursor":cursor.format(&time::format_description::well_known::Rfc3339).map_err(internal)?}),
            )
        }
        "postgres.visitors.changes" => {
            let (records, cursor) = visitors
                .changes_module(input.cursor.unwrap_or_else(zero_time))
                .await
                .map_err(internal)?;
            Ok(
                json!({"records":empty_list_as_null(records),"cursor":cursor.format(&time::format_description::well_known::Rfc3339).map_err(internal)?}),
            )
        }
        "postgres.visitors.save" => {
            if input.records.len() > 2000 {
                return Err(Status::unknown("visitor batch too large"));
            }
            visitors
                .save_module(&input.records)
                .await
                .map_err(internal)?;
            Ok(json!({}))
        }
        "postgres.visitors.purge" => {
            let before = input.since.unwrap_or_else(zero_time);
            Ok(json!(
                visitors.purge_module(before).await.map_err(internal)?
            ))
        }
        "postgres.visitors.cursor" => {
            let cursor = visitors.module_cursor().await.map_err(internal)?;
            Ok(
                json!({"cursor":cursor.format(&time::format_description::well_known::Rfc3339).map_err(internal)?}),
            )
        }
        "postgres.visitors.load-page" => {
            let records = visitors
                .load_page_module(
                    input.since.unwrap_or_else(zero_time),
                    input.before.unwrap_or_else(zero_time),
                    &input.before_ip,
                    limit,
                )
                .await
                .map_err(internal)?;
            Ok(json!({"records":empty_list_as_null(records)}))
        }
        "postgres.visitors.changes-page" => {
            let (records, cursor, cursor_ip) = visitors
                .changes_page_module(
                    input.cursor.unwrap_or_else(zero_time),
                    &input.cursor_ip,
                    limit,
                )
                .await
                .map_err(internal)?;
            Ok(
                json!({"records":empty_list_as_null(records),"cursor":cursor.format(&time::format_description::well_known::Rfc3339).map_err(internal)?,"cursor_ip":cursor_ip}),
            )
        }
        "postgres.identity.link" => {
            db.record_identity_link(
                &input.account_ref,
                &input.old_ip,
                &input.new_ip,
                input.vouched,
            )
            .await
            .map_err(internal)?;
            Ok(json!({}))
        }
        "postgres.rules.state" => {
            let state = db.module_rule_state().await.map_err(internal)?;
            match state {
                Some(state) => Ok(json!({
                    "Digest": state.digest,
                    "Version": state.version,
                    "UpdatedAt": state.updated_at
                        .format(&time::format_description::well_known::Rfc3339)
                        .map_err(internal)?,
                })),
                None => Ok(Value::Null),
            }
        }
        "postgres.rules.snapshots" => {
            let pool = db.migrated_pool().map_err(internal)?;
            let rows = sqlx::query_as::<_, (i64, String, String, sqlx::types::Json<Value>, sqlx::types::Json<Value>, sqlx::types::Json<Value>, ::time::OffsetDateTime)>(
                "SELECT id, directory, digest, requests, responses, user_agents, created_at FROM waf_rule_snapshots ORDER BY created_at ASC, id ASC LIMIT 6"
            ).fetch_all(pool).await.map_err(internal)?;
            let mut snapshots = Vec::with_capacity(rows.len());
            for (id, directory, digest, requests, responses, user_agents, created_at) in rows {
                let requests = normalize_rule_patterns(requests.0);
                let responses = normalize_rule_patterns(responses.0);
                let user_agents = normalize_rule_patterns(user_agents.0);
                let created_at = created_at
                    .format(&time::format_description::well_known::Rfc3339)
                    .map_err(internal)?;
                snapshots.push(json!({"ID":id,"Directory":directory,"Set":{"Digest":digest,"Requests":requests,"Responses":responses,"UserAgents":user_agents},"CreatedAt":created_at}));
            }
            Ok(if snapshots.is_empty() {
                Value::Null
            } else {
                json!(snapshots)
            })
        }
        "postgres.rules.activate" => {
            let get_set_value =
                |lower: &str, upper: &str| input.set.get(lower).or_else(|| input.set.get(upper));
            if !input.set.is_null() && !input.set.is_object() {
                return Err(Status::unknown("invalid rule set"));
            }
            let digest = match get_set_value("digest", "Digest") {
                None | Some(Value::Null) => "",
                Some(Value::String(digest)) => digest,
                Some(_) => return Err(Status::unknown("invalid rule set")),
            };
            let core: crate::rules::RulePatterns = serde_json::from_value(json!({
                "requests":get_set_value("requests", "Requests").cloned().unwrap_or(Value::Null),
                "responses":get_set_value("responses", "Responses").cloned().unwrap_or(Value::Null),
                "user_agents":get_set_value("user_agents", "UserAgents").cloned().unwrap_or(Value::Null)
            }))
            .map_err(|_| Status::unknown("invalid rule set"))?;
            let rules = crate::postgres_rules::StoredRules {
                directory: input.directory,
                core,
                sites: None,
            };
            let (version, updated_at) = db
                .activate_rules_rpc(digest, &rules)
                .await
                .map_err(internal)?;
            Ok(json!({
                "Digest": digest,
                "Version": version,
                "UpdatedAt": updated_at
                    .format(&time::format_description::well_known::Rfc3339)
                    .map_err(internal)?,
            }))
        }
        "postgres.migrations" => Ok(serde_json::to_value(
            db.migration_summary().await.map_err(internal)?,
        )
        .map_err(internal)?),
        _ => Err(Status::unimplemented(
            "PostgreSQL operation is not implemented",
        )),
    }
}

fn decode_request(value: Value) -> Result<Request, Status> {
    let mut request = serde_json::from_value::<Option<Request>>(value)
        .map_err(|_| Status::unknown("invalid PostgreSQL request"))?
        .unwrap_or_default();
    if request.limit == 0 {
        request.limit = 100;
    }
    if request.hours == 0 {
        request.hours = 24;
    }
    if !(1..=8760).contains(&request.hours) || !(1..=1000).contains(&request.limit) {
        return Err(Status::unknown("query bounds invalid"));
    }
    Ok(request)
}

fn internal(error: impl std::fmt::Display) -> Status {
    Status::unknown(error.to_string())
}

async fn status_ready(database: &Database, context: &module::CallContext) -> bool {
    if let Some(deadline) = context.deadline() {
        tokio::select! {
            biased;
            () = context.cancelled() => false,
            result = tokio::time::timeout(
                deadline.saturating_duration_since(std::time::Instant::now()),
                database.ping(),
            ) => result.unwrap_or(false),
        }
    } else {
        tokio::select! {
            biased;
            () = context.cancelled() => false,
            ready = database.ping() => ready,
        }
    }
}

fn zero_time() -> ::time::OffsetDateTime {
    ::time::OffsetDateTime::from_unix_timestamp(-62_135_596_800).expect("year 1 timestamp")
}
