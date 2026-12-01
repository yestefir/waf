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

mod wire;
use wire::*;
mod calls;
use calls::*;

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

#[derive(Default)]
struct RawFields(Vec<(String, Box<RawValue>)>);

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
