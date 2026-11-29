use std::{
    collections::HashMap,
    error::Error,
    ffi::OsString,
    net::IpAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tonic::Status;
use waf::{
    modruntime::parse_duration,
    module::{self, Client, Hooks, Manifest, ModuleStatus},
};

use super::{Ban, automatic_reason};

const METHODS: [&str; 5] = [
    "reputation.score",
    "reputation.strike",
    "reputation.bans.list",
    "reputation.bans.add",
    "reputation.bans.remove",
];
const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
pub struct Peer {
    client: Client,
    timeout: Duration,
}

impl Peer {
    pub fn new(client: Client, timeout: Duration) -> Self {
        Self { client, timeout }
    }

    pub async fn score(&self, ip: IpAddr) -> Result<bool, Status> {
        let result: Score = self
            .client
            .call_with_timeout("reputation.score", json!({"ip": ip}), self.timeout)
            .await?;
        Ok(result.banned)
    }

    pub async fn ready(&self) -> bool {
        self.client
            .call_with_timeout::<_, ModuleStatus>("runtime.status", (), self.timeout)
            .await
            .is_ok_and(|status| status.ready)
    }

    pub async fn list(&self) -> Result<Vec<Ban>, Status> {
        let result: Option<Vec<Ban>> = self
            .client
            .call_with_timeout("reputation.bans.list", (), TIMEOUT)
            .await?;
        Ok(result.unwrap_or_default())
    }

    pub async fn add(&self, ip: IpAddr, reason: &str, hours: i32) -> Result<(), Status> {
        self.client
            .call_with_timeout::<_, Value>(
                "reputation.bans.add",
                json!({
                    "ip": ip, "reason": reason, "hours": hours,
                }),
                TIMEOUT,
            )
            .await?;
        Ok(())
    }

    pub async fn remove(&self, ip: IpAddr) -> Result<(), Status> {
        self.client
            .call_with_timeout::<_, Value>("reputation.bans.remove", json!({"ip": ip}), TIMEOUT)
            .await?;
        Ok(())
    }

    pub async fn strike(
        &self,
        ip: IpAddr,
        site: &str,
        category: &str,
        rule: &str,
    ) -> Result<(), Status> {
        self.client
            .call_with_timeout::<_, Value>(
                "reputation.strike",
                json!({
                    "ip": ip, "site": site, "category": category, "rule": rule,
                }),
                self.timeout,
            )
            .await?;
        Ok(())
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    window_hours: i32,
    threshold: i64,
    #[serde(default)]
    auto_ban: bool,
    #[serde(default)]
    ban_hours: i32,
    scan_interval: String,
    refresh_interval: String,
}

impl Settings {
    fn validate(&self) -> Result<(Duration, Duration), Box<dyn Error>> {
        if !(1..=8760).contains(&self.window_hours)
            || self.threshold < 1
            || !(0..=8760).contains(&self.ban_hours)
        {
            return Err("invalid reputation policy".into());
        }
        let duration = |input: &str| {
            parse_duration(input)
                .filter(|time| *time >= Duration::from_secs(1))
                .ok_or("reputation intervals must be at least one second")
        };
        Ok((
            duration(&self.scan_interval)?,
            duration(&self.refresh_interval)?,
        ))
    }
}

struct Service {
    postgres: Client,
    policy: Settings,
    bans: Mutex<BanCache>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[derive(Default)]
struct BanCache {
    bans: HashMap<IpAddr, Option<OffsetDateTime>>,
    validated_at: HashMap<IpAddr, tokio::time::Instant>,
}

#[derive(Deserialize, Serialize)]
struct Score {
    banned: bool,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Request {
    #[serde(deserialize_with = "null_default")]
    ip: String,
    #[serde(deserialize_with = "null_default")]
    reason: String,
    #[serde(deserialize_with = "null_default")]
    hours: i32,
    #[serde(deserialize_with = "null_default")]
    site: String,
    #[serde(deserialize_with = "null_default")]
    rule: String,
    #[serde(deserialize_with = "null_default")]
    category: String,
}

fn null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Candidate {
    #[serde(rename = "IP")]
    ip: String,
    count: i64,
    unique_rules: i64,
    unique_categories: i64,
    categories: Vec<String>,
}

impl Service {
    async fn list(&self) -> Result<Vec<Ban>, Status> {
        let records: Option<Vec<Ban>> = self
            .postgres
            .call_with_timeout("postgres.bans.list", (), TIMEOUT)
            .await?;
        Ok(records.unwrap_or_default())
    }

    async fn score(&self, ip: IpAddr) -> Result<Score, Status> {
        self.postgres
            .call_with_timeout("postgres.bans.check", json!({"ip": ip}), TIMEOUT)
            .await
    }

    async fn is_banned(&self, ip: IpAddr) -> bool {
        let now = OffsetDateTime::now_utc();
        {
            let mut bans = self.bans.lock().await;
            let Some(expiry) = bans.bans.get(&ip).copied() else {
                return false;
            };
            if expiry.is_some_and(|expiry| expiry < now) {
                bans.bans.remove(&ip);
                return false;
            }
            if bans
                .validated_at
                .get(&ip)
                .is_some_and(|validated| validated.elapsed() < Duration::from_secs(5))
            {
                return true;
            }
        }
        let active = self
            .postgres
            .call_with_timeout::<_, Score>(
                "postgres.bans.check",
                json!({"ip": ip}),
                Duration::from_secs(1),
            )
            .await;
        match active {
            Ok(active) if active.banned => {
                self.bans
                    .lock()
                    .await
                    .validated_at
                    .insert(ip, tokio::time::Instant::now());
                true
            }
            Ok(_) => {
                let mut bans = self.bans.lock().await;
                bans.bans.remove(&ip);
                bans.validated_at.remove(&ip);
                false
            }
            Err(_) => true,
        }
    }

    async fn ban(
        &self,
        ip: IpAddr,
        reason: &str,
        source: &str,
        hours: i32,
    ) -> Result<Option<OffsetDateTime>, Status> {
        let expiry = (hours != 0)
            .then(|| OffsetDateTime::now_utc() + time::Duration::hours(i64::from(hours)));
        self.postgres.call_with_timeout::<_, Value>("postgres.bans.add", json!({
            "ip": ip, "reason": reason, "source": source, "expires_at": expiry.map(timestamp).transpose()?,
        }), TIMEOUT).await?;
        Ok(expiry)
    }

    async fn refresh(&self) -> Result<(), Status> {
        let next = self
            .list()
            .await?
            .into_iter()
            .filter_map(|record| {
                Some((
                    record.ip.parse::<IpAddr>().ok()?.to_canonical(),
                    record.expires_at,
                ))
            })
            .collect();
        let mut bans = self.bans.lock().await;
        bans.bans = next;
        let current = bans
            .bans
            .keys()
            .copied()
            .collect::<std::collections::HashSet<_>>();
        bans.validated_at.retain(|ip, _| current.contains(ip));
        Ok(())
    }

    async fn scan(&self, cancel: &CancellationToken) -> Result<(), Status> {
        let candidates: Option<Vec<Candidate>> = self
            .postgres
            .call_with_timeout(
                "postgres.bans.candidates",
                json!({"hours": self.policy.window_hours, "threshold": self.policy.threshold}),
                TIMEOUT,
            )
            .await?;
        for candidate in candidates.into_iter().flatten().take(500) {
            if cancel.is_cancelled() {
                break;
            }
            if candidate.count < self.policy.threshold
                || candidate.unique_rules < 2
                || candidate.unique_categories < 1
            {
                continue;
            }
            let Ok(ip) = candidate.ip.parse::<IpAddr>() else {
                continue;
            };
            let ip = ip.to_canonical();
            if cancel.is_cancelled() {
                break;
            }
            if self.bans.lock().await.bans.get(&ip).is_some_and(|expiry| {
                expiry.is_none_or(|expiry| expiry > OffsetDateTime::now_utc())
            }) {
                continue;
            }
            if !self.is_banned(ip).await && !cancel.is_cancelled() {
                let reason = automatic_reason(
                    candidate.count,
                    candidate.unique_rules,
                    &candidate.categories,
                );
                let expiry = self.ban(ip, &reason, "auto", self.policy.ban_hours).await?;
                let mut bans = self.bans.lock().await;
                bans.bans.insert(ip, expiry);
                bans.validated_at.remove(&ip);
            }
        }
        Ok(())
    }

    async fn run(&self, scan_every: Duration, refresh_every: Duration, cancel: CancellationToken) {
        let now = tokio::time::Instant::now();
        let mut scan = tokio::time::interval_at(now, scan_every);
        let mut refresh = tokio::time::interval_at(now + refresh_every, refresh_every);
        scan.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            let result = tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                _ = refresh.tick() => self.refresh().await,
                _ = scan.tick(), if self.policy.auto_ban => self.scan(&cancel).await,
            };
            if let Err(status) = result {
                tracing::debug!(code = %status.code(), "reputation background check failed");
            }
        }
    }

    async fn dispatch(&self, method: &str, input: Value) -> Result<Value, Status> {
        if method == "reputation.bans.list" {
            return Ok(json!(self.list().await?));
        }
        let request = serde_json::from_value::<Option<Request>>(input)
            .map_err(|_| Status::invalid_argument("invalid reputation request"))?
            .unwrap_or_default();
        let ip = request
            .ip
            .parse::<IpAddr>()
            .map_err(|_| Status::invalid_argument("invalid IP"))?
            .to_canonical();
        match method {
            "reputation.score" => return Ok(json!(self.score(ip).await?)),
            "reputation.bans.add" => {
                if !(0..=8760).contains(&request.hours) {
                    return Err(Status::invalid_argument("invalid ban duration"));
                }
                let mut bans = self.bans.lock().await;
                let expiry = self
                    .ban(ip, &request.reason, "manual", request.hours)
                    .await?;
                bans.bans.insert(ip, expiry);
                bans.validated_at.remove(&ip);
            }
            "reputation.bans.remove" => {
                let mut bans = self.bans.lock().await;
                self.postgres
                    .call_with_timeout::<_, Value>(
                        "postgres.bans.remove",
                        json!({"ip": ip}),
                        TIMEOUT,
                    )
                    .await?;
                bans.bans.remove(&ip);
                bans.validated_at.remove(&ip);
            }
            "reputation.strike" => {
                if request.rule.is_empty() || request.category.is_empty() {
                    return Err(Status::invalid_argument("rule and category required"));
                }
                self.postgres.call_with_timeout::<_, Value>("postgres.events.add", json!({"event": {
                    "ip": ip, "site": request.site, "category": request.category, "rule": request.rule,
                    "action": "blocked", "time": timestamp(OffsetDateTime::now_utc())?,
                }}), TIMEOUT).await?;
            }
            _ => return Err(Status::unimplemented("unknown reputation operation")),
        }
        Ok(json!({}))
    }
}

fn timestamp(time: OffsetDateTime) -> Result<String, Status> {
    time.format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| Status::internal("invalid reputation timestamp"))
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("reputation", "1.0.0");
    manifest.description = "Persistent manual and automatic IP bans".into();
    manifest.capabilities = METHODS.map(str::to_owned).into();
    manifest.requires.insert("postgres".into(), "^1.0.0".into());
    manifest.requirements = Some(json!({
        "module": "reputation", "name": "IP Reputation", "provides": manifest.capabilities,
        "description": "Dynamic client threat scoring, strike tracking and automatic ban enforcement",
        "dependencies": [{"module": "postgres", "required": true, "version": "^1.0.0",
            "capabilities_used": ["storage.postgres"], "fallback_behavior": "abort", "active_when_missing": false}],
        "subscribes": ["request.blocked"],
        "consumers": ["rule-engine", "ip-filter", "rest-api"],
    }));
    module::run_with_args(manifest, args, |host| {
        let settings: Settings = module::load_config(host.directory())?;
        let (scan, refresh) = settings.validate()?;
        let service = Arc::new(OnceLock::<Arc<Service>>::new());
        for method in METHODS {
            let service = service.clone();
            host.handle(method, move |value| {
                let service = service.clone();
                async move {
                    service
                        .get()
                        .ok_or_else(|| Status::unavailable("reputation unavailable"))?
                        .dispatch(method, value)
                        .await
                }
            })?;
        }
        let starting = service.clone();
        Ok(Hooks {
            start: Some(Arc::new(move |host| {
                let service = starting.clone();
                let policy = settings.clone();
                Box::pin(async move {
                    let instance = Arc::new(Service {
                        postgres: host.service("postgres")?,
                        policy,
                        bans: Mutex::default(),
                        task: Mutex::new(None),
                    });
                    instance.refresh().await?;
                    let mut task = instance.task.lock().await;
                    if host.context().is_cancelled() {
                        return Err(Status::unavailable("reputation stopping"));
                    }
                    service
                        .set(instance.clone())
                        .map_err(|_| Status::failed_precondition("reputation already started"))?;
                    let worker = instance.clone();
                    let cancel = host.context();
                    *task = Some(tokio::spawn(async move {
                        worker.run(scan, refresh, cancel).await
                    }));
                    Ok(())
                })
            })),
            stop: Some(Arc::new(move |_| {
                let service = service.clone();
                Box::pin(async move {
                    if let Some(service) = service.get()
                        && let Some(task) = service.task.lock().await.take()
                    {
                        task.await
                            .map_err(|_| Status::internal("reputation task failed"))?;
                    }
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}
