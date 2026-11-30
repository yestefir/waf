use std::{
    collections::HashMap,
    error::Error,
    ffi::OsString,
    fmt,
    net::IpAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::DeserializeOwned,
    de::{MapAccess, Visitor},
};
use serde_json::{Value, json, value::RawValue};
use time::OffsetDateTime;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use tonic::Status;
use waf::{
    modruntime::parse_duration,
    module::{self, CallContext, Client, Hooks, Manifest, ModuleStatus},
};

use super::{Ban, automatic_reason};

const METHODS: [&str; 5] = [
    "reputation.score",
    "reputation.strike",
    "reputation.bans.list",
    "reputation.bans.add",
    "reputation.bans.remove",
];
const BAN_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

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

    pub async fn list_with_timeout(&self, timeout: Duration) -> Result<Vec<Ban>, Status> {
        let result: Option<Vec<Ban>> = self
            .client
            .call_with_timeout("reputation.bans.list", (), timeout)
            .await?;
        Ok(result.unwrap_or_default())
    }

    pub async fn list(&self) -> Result<Vec<Ban>, Status> {
        self.list_with_timeout(self.timeout).await
    }

    pub async fn add(&self, ip: IpAddr, reason: &str, hours: i32) -> Result<(), Status> {
        self.client
            .call_with_timeout::<_, Value>(
                "reputation.bans.add",
                json!({
                    "ip": ip, "reason": reason, "hours": hours,
                }),
                BAN_WRITE_TIMEOUT,
            )
            .await?;
        Ok(())
    }

    pub async fn remove(&self, ip: IpAddr) -> Result<(), Status> {
        self.client
            .call_with_timeout::<_, Value>(
                "reputation.bans.remove",
                json!({"ip": ip}),
                BAN_WRITE_TIMEOUT,
            )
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

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    #[serde(deserialize_with = "deserialize_go_i64")]
    window_hours: i64,
    #[serde(deserialize_with = "deserialize_go_i64")]
    threshold: i64,
    #[serde(deserialize_with = "deserialize_null_bool")]
    auto_ban: bool,
    #[serde(deserialize_with = "deserialize_go_i64")]
    ban_hours: i64,
    #[serde(deserialize_with = "deserialize_null_string")]
    scan_interval: String,
    #[serde(deserialize_with = "deserialize_null_string")]
    refresh_interval: String,
}

impl Settings {
    fn validate(&self) -> Result<(Duration, Duration), Box<dyn Error>> {
        let duration =
            |input: &str| parse_duration(input).filter(|time| *time >= Duration::from_secs(1));
        let scan_interval = duration(&self.scan_interval);
        let refresh_interval = duration(&self.refresh_interval);
        if !(1..=8760).contains(&self.window_hours)
            || self.threshold < 1
            || !(0..=8760).contains(&self.ban_hours)
            || scan_interval.is_none()
            || refresh_interval.is_none()
        {
            return Err("invalid reputation policy".into());
        };
        Ok((scan_interval.unwrap(), refresh_interval.unwrap()))
    }
}

fn deserialize_null_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    struct GoBoolVisitor;

    impl<'de> Visitor<'de> for GoBoolVisitor {
        type Value = bool;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a Go YAML boolean value")
        }

        fn visit_bool<E>(self, value: bool) -> Result<bool, E> {
            Ok(value)
        }

        fn visit_unit<E>(self) -> Result<bool, E> {
            Ok(false)
        }

        fn visit_str<E>(self, value: &str) -> Result<bool, E>
        where
            E: serde::de::Error,
        {
            match value {
                "y" | "Y" | "yes" | "Yes" | "YES" | "on" | "On" | "ON" => Ok(true),
                "n" | "N" | "no" | "No" | "NO" | "off" | "Off" | "OFF" => Ok(false),
                _ => Err(E::custom("invalid Go YAML boolean value")),
            }
        }
    }

    deserializer.deserialize_any(GoBoolVisitor)
}

fn deserialize_null_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

fn deserialize_go_i64<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    struct GoIntVisitor;

    impl Visitor<'_> for GoIntVisitor {
        type Value = i64;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an integer-compatible Go YAML value")
        }

        fn visit_i64<E>(self, value: i64) -> Result<i64, E> {
            Ok(value)
        }

        fn visit_u64<E>(self, value: u64) -> Result<i64, E>
        where
            E: serde::de::Error,
        {
            i64::try_from(value).map_err(E::custom)
        }

        fn visit_f64<E>(self, value: f64) -> Result<i64, E>
        where
            E: serde::de::Error,
        {
            if !value.is_finite() || value < i64::MIN as f64 || value >= 9_223_372_036_854_775_808.0
            {
                return Err(E::custom("value out of range for int64"));
            }
            Ok(value as i64)
        }

        fn visit_unit<E>(self) -> Result<i64, E> {
            Ok(0)
        }
    }

    deserializer.deserialize_any(GoIntVisitor)
}

struct Service {
    postgres: Client,
    policy: Settings,
    bans: Mutex<BanCache>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[derive(Default)]
struct BanCache {
    bans: HashMap<String, Option<OffsetDateTime>>,
    validated_at: HashMap<String, tokio::time::Instant>,
}

#[derive(Deserialize, Serialize)]
struct Score {
    banned: bool,
}

#[derive(Default)]
struct Request {
    ip: String,
    reason: String,
    hours: i64,
    site: String,
    rule: String,
    category: String,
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

fn set_request_field<T: DeserializeOwned>(raw: &RawValue, field: &mut T) -> Result<(), Status> {
    if raw.get().trim() != "null" {
        *field = serde_json::from_str(raw.get())
            .map_err(|_| Status::unknown("invalid reputation request"))?;
    }
    Ok(())
}

fn decode_request(raw: &RawValue) -> Result<Request, Status> {
    if raw.get().trim() == "null" {
        return Ok(Request::default());
    }
    let fields: RawFields = serde_json::from_str(raw.get())
        .map_err(|_| Status::unknown("invalid reputation request"))?;
    let mut request = Request::default();
    for (key, value) in fields.0 {
        if waf::module::go_json_field_eq(&key, "ip") {
            set_request_field(&value, &mut request.ip)?;
        } else if waf::module::go_json_field_eq(&key, "reason") {
            set_request_field(&value, &mut request.reason)?;
        } else if waf::module::go_json_field_eq(&key, "hours") {
            set_request_field(&value, &mut request.hours)?;
        } else if waf::module::go_json_field_eq(&key, "site") {
            set_request_field(&value, &mut request.site)?;
        } else if waf::module::go_json_field_eq(&key, "rule") {
            set_request_field(&value, &mut request.rule)?;
        } else if waf::module::go_json_field_eq(&key, "category") {
            set_request_field(&value, &mut request.category)?;
        }
    }
    Ok(request)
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
    async fn call_for_request<T: Serialize, R: DeserializeOwned>(
        &self,
        context: &CallContext,
        method: &str,
        payload: T,
    ) -> Result<R, Status> {
        if context.deadline().is_some() {
            self.postgres
                .call_with_caller_context(context, method, payload)
                .await
        } else {
            self.postgres
                .call_with_context_timeout(context, method, payload, Duration::from_secs(5))
                .await
        }
    }

    async fn list(&self) -> Result<Vec<Ban>, Status> {
        let records: Option<Vec<Ban>> = self
            .postgres
            .call_with_timeout("postgres.bans.list", (), Duration::from_secs(5))
            .await?;
        Ok(records.unwrap_or_default())
    }

    async fn list_for(&self, context: &CallContext) -> Result<Vec<Ban>, Status> {
        let records: Option<Vec<Ban>> = self
            .postgres
            .call_with_context_timeout(context, "postgres.bans.list", (), Duration::from_secs(5))
            .await?;
        Ok(records.unwrap_or_default())
    }

    async fn refresh_before_new_ban(&self, ip: &str) -> Result<(), Status> {
        let should_refresh = {
            let bans = self.bans.lock().await;
            !bans.bans.contains_key(ip)
                && bans.bans.len() >= crate::postgres::MAX_ACTIVE_IP_BANS as usize
        };
        if should_refresh {
            self.refresh().await?;
        }
        Ok(())
    }

    async fn score(&self, context: &CallContext, ip: &str) -> Result<Score, Status> {
        self.call_for_request(context, "postgres.bans.check", json!({"ip": ip}))
            .await
    }

    async fn is_banned(&self, ip: &str) -> bool {
        let now = OffsetDateTime::now_utc();
        {
            let mut bans = self.bans.lock().await;
            let Some(expiry) = bans.bans.get(ip).copied() else {
                return false;
            };
            if expiry.is_some_and(|expiry| expiry < now) {
                bans.bans.remove(ip);
                bans.validated_at.remove(ip);
                return false;
            }
            if bans
                .validated_at
                .get(ip)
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
                    .insert(ip.to_owned(), tokio::time::Instant::now());
                true
            }
            Ok(_) => {
                let mut bans = self.bans.lock().await;
                bans.bans.remove(ip);
                bans.validated_at.remove(ip);
                false
            }
            Err(_) => true,
        }
    }

    async fn ban(
        &self,
        context: Option<&CallContext>,
        ip: &str,
        reason: &str,
        source: &str,
        hours: i64,
    ) -> Result<Option<OffsetDateTime>, Status> {
        self.refresh_before_new_ban(ip).await?;
        let expiry = (hours != 0).then(|| OffsetDateTime::now_utc() + time::Duration::hours(hours));
        let request = json!({
            "ip": ip, "reason": reason, "source": source, "expires_at": expiry.map(timestamp).transpose()?,
        });
        if let Some(context) = context {
            self.postgres
                .call_with_context_timeout::<_, Value>(
                    context,
                    "postgres.bans.add",
                    request,
                    Duration::from_secs(5),
                )
                .await?;
        } else {
            self.postgres
                .call_with_timeout::<_, Value>("postgres.bans.add", request, Duration::from_secs(5))
                .await?;
        }
        Ok(expiry)
    }

    async fn refresh(&self) -> Result<(), Status> {
        let next = self
            .list()
            .await?
            .into_iter()
            .map(|record| (record.ip, record.expires_at))
            .collect();
        let mut bans = self.bans.lock().await;
        bans.bans = next;
        let current = bans
            .bans
            .keys()
            .cloned()
            .collect::<std::collections::HashSet<_>>();
        bans.validated_at.retain(|ip, _| current.contains(ip));
        Ok(())
    }

    async fn scan(&self, cancel: &CancellationToken) -> Result<(), Status> {
        let candidates: Option<Vec<Candidate>> = tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(()),
            result = self.postgres.call_with_timeout(
                "postgres.bans.candidates",
                json!({"hours": self.policy.window_hours, "threshold": self.policy.threshold}),
                Duration::from_secs(10),
            ) => result?,
        };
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
            if cancel.is_cancelled() {
                break;
            }
            if self
                .bans
                .lock()
                .await
                .bans
                .get(&candidate.ip)
                .is_some_and(|expiry| {
                    expiry.is_none_or(|expiry| expiry > OffsetDateTime::now_utc())
                })
            {
                continue;
            }
            if !self.is_banned(&candidate.ip).await && !cancel.is_cancelled() {
                let reason = automatic_reason(
                    candidate.count,
                    candidate.unique_rules,
                    &candidate.categories,
                );
                let result = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Ok(()),
                    result = self.ban(None, &candidate.ip, &reason, "auto", self.policy.ban_hours) => result,
                };
                let expiry = match result {
                    Ok(expiry) => expiry,
                    Err(status) if status.code() == tonic::Code::ResourceExhausted => {
                        tracing::warn!("active IP ban capacity reached; automatic bans paused");
                        break;
                    }
                    Err(status) => {
                        tracing::warn!(ip = %candidate.ip, %status, "automatic reputation ban write failed");
                        continue;
                    }
                };
                let mut bans = self.bans.lock().await;
                bans.bans.insert(candidate.ip.clone(), expiry);
                bans.validated_at.remove(&candidate.ip);
            }
        }
        Ok(())
    }

    async fn run(&self, scan_every: Duration, refresh_every: Duration, cancel: CancellationToken) {
        let refresh_result = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            result = self.refresh() => result,
        };
        if let Err(status) = refresh_result {
            tracing::warn!(%status, "reputation: aktif banlar yüklenemedi");
        }
        if self.policy.auto_ban {
            let scan_result = tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                result = self.scan(&cancel) => result,
            };
            if let Err(status) = scan_result {
                tracing::warn!(%status, "reputation: aday taraması başarısız");
            }
        }
        let now = tokio::time::Instant::now();
        let mut scan = tokio::time::interval_at(now + scan_every, scan_every);
        let mut refresh = tokio::time::interval_at(now + refresh_every, refresh_every);
        scan.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return,
                _ = refresh.tick() => {
                    if let Err(status) = self.refresh().await {
                        tracing::warn!(%status, "reputation: aktif banlar yüklenemedi");
                    }
                }
                _ = scan.tick(), if self.policy.auto_ban => {
                    if let Err(status) = self.scan(&cancel).await {
                        tracing::warn!(%status, "reputation: aday taraması başarısız");
                    }
                }
            }
        }
    }

    async fn dispatch(
        &self,
        context: &CallContext,
        method: &str,
        input: Box<RawValue>,
        payload_present: bool,
    ) -> Result<Value, Status> {
        if method == "reputation.bans.list" {
            return Ok(json!(self.list_for(context).await?));
        }
        if !payload_present {
            return Err(Status::unknown("unexpected end of JSON input"));
        }
        let request = decode_request(&input)?;
        let ip = parse_go_ip(&request.ip).map_err(|_| Status::unknown("invalid IP"))?;
        match method {
            "reputation.score" => return Ok(json!(self.score(context, &ip).await?)),
            "reputation.bans.add" => {
                if !(0..=8760).contains(&request.hours) {
                    return Err(Status::unknown("invalid ban duration"));
                }
                let expiry = self
                    .ban(Some(context), &ip, &request.reason, "manual", request.hours)
                    .await?;
                let mut bans = self.bans.lock().await;
                bans.bans.insert(ip.clone(), expiry);
                bans.validated_at.remove(&ip);
            }
            "reputation.bans.remove" => {
                self.postgres
                    .call_with_context_timeout::<_, Value>(
                        context,
                        "postgres.bans.remove",
                        json!({"ip": ip}),
                        Duration::from_secs(5),
                    )
                    .await?;
                let mut bans = self.bans.lock().await;
                bans.bans.remove(&ip);
                bans.validated_at.remove(&ip);
            }
            "reputation.strike" => {
                if request.rule.is_empty() || request.category.is_empty() {
                    return Err(Status::unknown("rule and category required"));
                }
                self.call_for_request::<_, Value>(context, "postgres.events.add", json!({"event": {
                    "ip": ip, "site": request.site, "category": request.category, "rule": request.rule,
                    "action": "blocked", "time": timestamp(OffsetDateTime::now_utc())?,
                }})).await?;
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

fn parse_go_ip(value: &str) -> Result<String, ()> {
    if let Some((address, zone)) = value.split_once('%') {
        if zone.is_empty() {
            return Err(());
        }
        let address = address.parse::<std::net::Ipv6Addr>().map_err(|_| ())?;
        if let Some(address) = address.to_ipv4_mapped() {
            return Ok(address.to_string());
        }
        return Ok(format!("{address}%{zone}"));
    }
    value
        .parse::<IpAddr>()
        .map(|address| address.to_canonical().to_string())
        .map_err(|_| ())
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
            host.handle_raw_with_context_presence(method, move |context, value, payload_present| {
                let service = service.clone();
                async move {
                    service
                        .get()
                        .ok_or_else(|| Status::unavailable("reputation unavailable"))?
                        .dispatch(&context, method, value, payload_present)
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
                    let cancel = host.context();
                    let preflight = tokio::select! {
                        biased;
                        () = cancel.cancelled() => return Err(Status::cancelled("context canceled")),
                        result = instance.list() => result.map(|_| ()),
                    };
                    preflight?;
                    let mut task = instance.task.lock().await;
                    if cancel.is_cancelled() {
                        return Err(Status::cancelled("context canceled"));
                    }
                    service
                        .set(instance.clone())
                        .map_err(|_| Status::failed_precondition("reputation already started"))?;
                    let worker = instance.clone();
                    *task = Some(tokio::spawn(async move {
                        worker.run(scan, refresh, cancel).await
                    }));
                    Ok(())
                })
            })),
            stop_with_context: Some(Arc::new(move |_, context| {
                let service = service.clone();
                Box::pin(async move {
                    if let Some(service) = service.get()
                        && let Some(mut task) = service.task.lock().await.take()
                    {
                        tokio::select! {
                            biased;
                            result = &mut task => {
                                result.map_err(|_| Status::internal("reputation task failed"))?;
                            }
                            () = context.cancelled() => {
                                return Err(if context.deadline().is_some_and(|deadline| deadline <= std::time::Instant::now()) {
                                    Status::deadline_exceeded("context deadline exceeded")
                                } else {
                                    Status::cancelled("context canceled")
                                });
                            }
                        }
                    }
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}
