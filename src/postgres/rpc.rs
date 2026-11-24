use std::{env, error::Error, ffi::OsString, sync::Arc, time::Duration};

use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tonic::Status;
use waf::module::{self, Hooks, Manifest};

use super::Database;

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    url_env: String,
    retention_days: i32,
    purge_interval_minutes: i32,
    migrations_run: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            url_env: "WAF_DB_URL".into(),
            retention_days: 90,
            purge_interval_minutes: 60,
            migrations_run: true,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Request {
    ip: String,
    reason: String,
    source: String,
    #[serde(with = "::time::serde::rfc3339::option")]
    expires_at: Option<::time::OffsetDateTime>,
    hours: i32,
    threshold: i32,
    days: i32,
    limit: i32,
    before_id: i64,
    site: String,
    category: String,
    severity: String,
    ray: String,
    event: Option<crate::events::Event>,
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("postgres", "1.1.0");
    manifest.description = "PostgreSQL persistence and query services".into();
    manifest.capabilities = [
        "storage.postgres",
        "postgres.status",
        "postgres.events.add",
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
        "postgres.migrations",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    manifest.requirements = Some(
        json!({"module":"postgres", "name":"PostgreSQL persistence", "provides":manifest.capabilities,
        "dependencies":[], "consumers":["admin", "events", "identity", "reputation", "proxy", "rest-api"]}),
    );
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
            purge_interval_minutes: purge_interval_minutes as u32,
            migrations_run: cfg.migrations_run,
        };
        let options =
            super::options(&pg_config)?.ok_or("PostgreSQL connection secret is missing")?;
        let (database, writer) =
            Database::start(options.application_name("waf-postgres-module"), &pg_config);
        let visitors = Arc::new(crate::visitors::History::new(database.clone()));
        let db = database.clone();
        host.handle("postgres.status", move |_| {
            let db = db.clone();
            async move { Ok(json!({"ready":db.ready().await})) }
        })?;
        for op in [
            "postgres.events.add",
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
            "postgres.migrations",
        ] {
            let db = database.clone();
            let visitor_store = visitors.clone();
            host.handle(op, move |value| {
                let db = db.clone();
                let visitor_store = visitor_store.clone();
                let op = op.to_owned();
                async move { call(&db, &visitor_store, &op, value).await }
            })?;
        }
        let writer = Arc::new(Mutex::new(Some(writer)));
        Ok(Hooks {
            start: Some(Arc::new(move |_| {
                let db = database.clone();
                Box::pin(async move {
                    tokio::time::timeout(Duration::from_secs(10), async {
                        while !db.ready().await {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    })
                    .await
                    .map_err(|_| Status::unavailable("PostgreSQL initialization timed out"))?;
                    Ok(())
                })
            })),
            stop: Some(Arc::new(move |_| {
                let writer = writer.clone();
                Box::pin(async move {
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

async fn call(
    db: &Database,
    visitors: &crate::visitors::History,
    op: &str,
    value: Value,
) -> Result<Value, Status> {
    if op == "postgres.events.add"
        && value
            .get("event")
            .and_then(|v| v.get("category"))
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
    {
        return Err(Status::invalid_argument("event IP and category required"));
    }
    let input: Request = serde_json::from_value(value)
        .map_err(|_| Status::invalid_argument("invalid PostgreSQL request"))?;
    let hours = if input.hours == 0 { 24 } else { input.hours };
    let limit = if input.limit == 0 { 100 } else { input.limit };
    if !(1..=8760).contains(&hours) || !(1..=1000).contains(&limit) {
        return Err(Status::invalid_argument("query bounds invalid"));
    }
    let ip = || {
        input
            .ip
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.to_canonical().to_string())
            .map_err(|_| Status::invalid_argument("invalid IP"))
    };
    match op {
        "postgres.events.add" => {
            let event = input
                .event
                .ok_or_else(|| Status::invalid_argument("event is required"))?;
            db.enqueue(Arc::new(event));
            Ok(json!({}))
        }
        "postgres.requests.add" => {
            db.count_request();
            Ok(json!({}))
        }
        "postgres.requests.stats" => {
            let pool = db.migrated_pool().map_err(internal)?;
            let count: i64 =
                sqlx::query_scalar("SELECT total_requests FROM waf_request_stats WHERE id")
                    .fetch_one(pool)
                    .await
                    .map_err(internal)?;
            Ok(json!(count.max(0)))
        }
        "postgres.events.stats" => {
            let stats = db.stats().await.map_err(internal)?;
            Ok(json!({"total_events":stats.total_events,"by_category":stats.by_category}))
        }
        "postgres.events.history" => {
            let filter = crate::events::Filter {
                limit: limit as usize,
                before_id: (input.before_id > 0).then_some(input.before_id as u64),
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
            db.add_ban(
                &ip,
                &input.reason,
                if input.source.is_empty() {
                    "manual"
                } else {
                    &input.source
                },
                input.expires_at,
            )
            .await
            .map_err(internal)?;
            Ok(json!({}))
        }
        "postgres.bans.remove" => {
            db.remove_ban(&ip()?).await.map_err(internal)?;
            Ok(json!({}))
        }
        "postgres.bans.candidates" => {
            if input.threshold < 1 {
                return Err(Status::invalid_argument("positive threshold required"));
            }
            Ok(json!(
                db.ban_candidates(hours, input.threshold)
                    .await
                    .map_err(internal)?
            ))
        }
        "postgres.events.offenders" => {
            if input.threshold < 1 || input.days < 1 {
                return Err(Status::invalid_argument(
                    "positive hours, threshold and days required",
                ));
            }
            Ok(json!(
                db.offenders(hours, input.threshold, input.days)
                    .await
                    .map_err(internal)?
            ))
        }
        "postgres.visitors.touch" => {
            let ip = input
                .ip
                .parse::<std::net::IpAddr>()
                .map_err(|_| Status::invalid_argument("invalid IP"))?
                .to_canonical();
            let first_seen = visitors
                .touch(ip)
                .await
                .map_err(|_| Status::unavailable("visitor history unavailable"))?;
            Ok(
                json!({"first_seen":first_seen.format(&time::format_description::well_known::Rfc3339).map_err(internal)?}),
            )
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

fn internal(error: impl std::fmt::Display) -> Status {
    Status::unavailable(error.to_string())
}
