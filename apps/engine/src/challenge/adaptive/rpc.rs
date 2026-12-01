use std::{
    error::Error,
    ffi::OsString,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, IgnoredAny, MapAccess, Visitor},
};
use serde_json::{Value, json, value::RawValue};
use tokio::sync::{Mutex, RwLock};
use tonic::Status;
use waf::module::{self, CallContext, Client, Hooks, Manifest};

use super::{Config, Controller, LABELS, Observation, now_ns, persistence::History};

const METHODS: [&str; 3] = ["challenge.gear", "challenge.observe", "challenge.status"];

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ModuleConfig {
    #[serde(deserialize_with = "super::super::default_on_null")]
    exempt_known: bool,
    #[serde(deserialize_with = "super::super::default_on_null")]
    window_seconds: i64,
    #[serde(deserialize_with = "super::super::default_on_null")]
    cooldown_seconds: i64,
    difficulties: Option<Vec<Option<i64>>>,
    #[serde(deserialize_with = "super::super::default_on_null")]
    min_baseline_rps: f64,
    #[serde(deserialize_with = "super::super::default_on_null")]
    max_known_visitors: i64,
    blocked_thresholds: Option<Vec<Option<i64>>>,
    offender_thresholds: Option<Vec<Option<i64>>>,
    #[serde(deserialize_with = "super::super::default_on_null")]
    eval_interval_ms: i64,
}

impl ModuleConfig {
    fn into_config(self) -> Config {
        let defaults = Config::default();
        let difficulties = self
            .difficulties
            .filter(|values| values.len() == 3)
            .map(|values| {
                std::array::from_fn(|index| {
                    if values[index].unwrap_or_default() <= 0 {
                        [9, 13, 17][index]
                    } else {
                        values[index].unwrap_or_default().min(20) as u32
                    }
                })
            })
            .unwrap_or(defaults.difficulties);
        let blocked_thresholds = self
            .blocked_thresholds
            .filter(|values| values.len() == 3)
            .map(|values| {
                std::array::from_fn(|index| {
                    if values[index].unwrap_or_default() <= 0 {
                        [20, 100, 500][index]
                    } else {
                        values[index].unwrap_or_default() as u64
                    }
                })
            })
            .unwrap_or(defaults.blocked_thresholds);
        let offender_thresholds = self
            .offender_thresholds
            .filter(|values| values.len() == 3)
            .map(|values| {
                std::array::from_fn(|index| {
                    if values[index].unwrap_or_default() <= 0 {
                        [5, 20, 100][index]
                    } else {
                        values[index].unwrap_or_default() as usize
                    }
                })
            })
            .unwrap_or(defaults.offender_thresholds);
        Config {
            exempt_known: self.exempt_known,
            window_seconds: if self.window_seconds > 0 {
                self.window_seconds
            } else {
                defaults.window_seconds
            },
            cooldown_seconds: if self.cooldown_seconds > 0 {
                self.cooldown_seconds
            } else {
                defaults.cooldown_seconds
            },
            difficulties,
            blocked_thresholds,
            offender_thresholds,
            min_baseline_rps: if self.min_baseline_rps > 0.0 {
                self.min_baseline_rps
            } else {
                defaults.min_baseline_rps
            },
            max_known_visitors: if self.max_known_visitors > 0 {
                self.max_known_visitors
            } else {
                defaults.max_known_visitors
            },
            eval_interval_ms: if self.eval_interval_ms > 0 {
                self.eval_interval_ms
            } else {
                defaults.eval_interval_ms
            },
            ..defaults
        }
    }
}

struct Service {
    controller: Arc<Controller>,
    history: Option<Arc<History>>,
    redis: Option<Client>,
    shared_failed: AtomicBool,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[derive(Deserialize)]
struct SharedEvaluation {
    total: u64,
    blocked: u64,
    offenders: usize,
    rps: f64,
    baseline: f64,
    gear: usize,
    attack_start: i64,
    escalations: u64,
}

#[derive(Default)]
struct Request {
    site: String,
    client_ip: String,
    always_challenge: bool,
    kind: String,
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequestVisitor;

        impl<'de> Visitor<'de> for RequestVisitor {
            type Value = Request;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an adaptive challenge request object")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Request::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut request = Request::default();
                while let Some(key) = map.next_key::<String>()? {
                    if module::go_json_field_eq(&key, "site") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            request.site = value;
                        }
                    } else if module::go_json_field_eq(&key, "client_ip") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            request.client_ip = value;
                        }
                    } else if module::go_json_field_eq(&key, "always_challenge") {
                        if let Some(value) = map.next_value::<Option<bool>>()? {
                            request.always_challenge = value;
                        }
                    } else if module::go_json_field_eq(&key, "type") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            request.kind = value;
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(RequestVisitor)
    }
}

impl Request {
    fn ip(&self) -> Result<Option<IpAddr>, Status> {
        if self.client_ip.is_empty() {
            return Ok(None);
        }
        self.client_ip
            .parse::<IpAddr>()
            .map(|ip| Some(ip.to_canonical()))
            .map_err(|_| Status::unknown("invalid client_ip"))
    }
}

#[derive(Serialize)]
struct Gear {
    gear: usize,
    difficulty: u32,
    required: bool,
    known_visitor: bool,
    reason: String,
}

impl Service {
    fn monitor(&self, site: &str) -> Result<Arc<super::Monitor>, Status> {
        self.controller.monitor(site).ok_or_else(|| {
            if site.is_empty() {
                Status::unknown("site is required")
            } else if site.len() > super::MAX_SITE_BYTES {
                Status::invalid_argument("site is too long")
            } else {
                Status::resource_exhausted("adaptive site limit reached")
            }
        })
    }

    async fn decide(&self, request: Request, context: &CallContext) -> Result<Gear, Status> {
        if request.site.is_empty() {
            return Err(Status::unknown("site is required"));
        }
        let ip = request.ip()?;
        let monitor = self.monitor(&request.site)?;
        let decision = if let Some(redis) = &self.redis {
            if monitor.claim_shared_evaluation(now_ns(), self.controller.config.eval_interval_ns())
            {
                let evaluation = match self.shared_evaluation(redis, &request.site, context).await {
                    Ok(evaluation) => {
                        self.shared_failed.store(false, Ordering::Release);
                        evaluation
                    }
                    Err(error) => {
                        self.shared_failed.store(true, Ordering::Release);
                        monitor.retry_shared_evaluation(now_ns());
                        return Err(error);
                    }
                };
                self.controller.decide_shared(
                    &request.site,
                    request.always_challenge,
                    0,
                    evaluation.total,
                    evaluation.blocked,
                    evaluation.offenders,
                    evaluation.rps,
                    evaluation.baseline,
                    evaluation.gear,
                    evaluation.attack_start,
                    evaluation.escalations,
                )
            } else {
                if self.shared_failed.load(Ordering::Acquire) {
                    return Err(Status::unavailable("shared adaptive state unavailable"));
                }
                self.controller.decision_for(
                    &monitor.state.lock().expect("adaptive site"),
                    request.always_challenge,
                    0,
                )
            }
        } else {
            monitor.evaluate(now_ns(), &self.controller.config);
            let monitor = monitor.state.lock().expect("adaptive site");
            self.controller
                .decision_for(&monitor, request.always_challenge, 0)
        };
        let gear = monitor.state.lock().expect("adaptive site").gear;
        let known = ip.is_some() && self.controller.known_key(&request.client_ip, &decision);
        let exempt = decision.may_exempt && known;
        let reason = match (decision.required, exempt, gear) {
            (false, _, _) => "traffic_normal".into(),
            (true, true, 0) => "known_visitor_static_exempt".into(),
            (true, true, _) => "known_visitor_exempt".into(),
            (true, false, 0) => "static_challenge".into(),
            (true, false, gear) => format!("gear_{}", LABELS[gear]),
        };
        Ok(Gear {
            gear,
            difficulty: decision.floor,
            required: decision.required && !exempt,
            known_visitor: known,
            reason,
        })
    }

    async fn observe(
        &self,
        site: String,
        client_ip: String,
        kind: Observation,
        context: Option<&CallContext>,
    ) -> Result<(), Status> {
        let monitor = self.monitor(&site)?;
        let ip = (!client_ip.is_empty()).then_some(client_ip.clone());
        if self.redis.is_some() {
            self.controller.observe_shared_raw(&site, &client_ip, kind);
        } else {
            self.controller.observe_on(&monitor, ip, kind, true);
        }
        if let Some(redis) = &self.redis {
            if let Err(error) = self
                .record_shared(
                    redis,
                    &site,
                    &client_ip,
                    Some(matches!(kind, Observation::Blocked)),
                    context,
                )
                .await
            {
                self.shared_failed.store(true, Ordering::Release);
                monitor.retry_shared_evaluation(now_ns());
                return Err(error);
            }
        }
        if matches!(kind, Observation::Blocked)
            && !client_ip.is_empty()
            && let Some(history) = &self.history
        {
            history.strikes.notify_one();
        }
        Ok(())
    }

    async fn record_shared(
        &self,
        redis: &Client,
        site: &str,
        client_ip: &str,
        blocked: Option<bool>,
        context: Option<&CallContext>,
    ) -> Result<(), Status> {
        let epoch = now_ns().div_euclid(super::BUCKET_NS);
        let window_buckets = self.controller.config.window_ns() / super::BUCKET_NS + 1;
        let payload = json!({
            "key": format!("site:{}:{site}", site.len()),
            "epoch": epoch,
            "window_buckets": window_buckets,
            "blocked": blocked.unwrap_or_default(),
            "client_ip": if blocked == Some(true) { client_ip } else { "" },
        });
        match context {
            Some(context) => {
                redis
                    .call_with_context_timeout::<_, Value>(
                        context,
                        "redis.adaptive.observe",
                        payload,
                        Duration::from_millis(500),
                    )
                    .await
            }
            None => {
                redis
                    .call_with_timeout::<_, Value>(
                        "redis.adaptive.observe",
                        payload,
                        Duration::from_millis(500),
                    )
                    .await
            }
        }
        .map(|_| ())
    }

    async fn shared_evaluation(
        &self,
        redis: &Client,
        site: &str,
        context: &CallContext,
    ) -> Result<SharedEvaluation, Status> {
        let config = &self.controller.config;
        let window_buckets = config.window_ns() / super::BUCKET_NS + 1;
        redis
            .call_with_context_timeout(
                context,
                "redis.adaptive.evaluate",
                json!({
                    "key": format!("site:{}:{site}", site.len()),
                    "epoch": now_ns().div_euclid(super::BUCKET_NS),
                    "window_buckets": window_buckets,
                    "cooldown_seconds": config.cooldown_seconds,
                    "blocked_thresholds": config.blocked_thresholds,
                    "offender_thresholds": config.offender_thresholds,
                    "blocked_ratio": config.blocked_ratio,
                    "rps_multipliers": config.rps_multipliers,
                    "min_baseline_rps": config.min_baseline_rps,
                }),
                Duration::from_millis(500),
            )
            .await
    }

    async fn dispatch(
        &self,
        method: &str,
        raw: Option<&RawValue>,
        context: Option<&CallContext>,
    ) -> Result<Value, Status> {
        match method {
            "challenge.gear" => {
                let raw = raw.ok_or_else(|| Status::unknown("unexpected end of JSON input"))?;
                let request = input::<Option<Request>>(raw)?.unwrap_or_default();
                let context =
                    context.ok_or_else(|| Status::unknown("request context is missing"))?;
                serde_json::to_value(self.decide(request, context).await?)
                    .map_err(|_| Status::internal("invalid gear response"))
            }
            "challenge.observe" => {
                let raw = raw.ok_or_else(|| Status::unknown("unexpected end of JSON input"))?;
                let request = input::<Option<Request>>(raw)?.unwrap_or_default();
                if request.site.is_empty() {
                    return Err(Status::unknown("site is required"));
                }
                let kind = match request.kind.as_str() {
                    "clean" => Observation::Clean,
                    "blocked" => Observation::Blocked,
                    "challenged" => Observation::Challenged,
                    _ => {
                        return Err(Status::unknown(format!(
                            "invalid observe type {} (must be clean, blocked, or challenged)",
                            go_quote(&request.kind)
                        )));
                    }
                };
                self.observe(request.site, request.client_ip, kind, context)
                    .await?;
                Ok(json!({"recorded": true}))
            }
            "challenge.status" => {
                let errors = self
                    .history
                    .as_ref()
                    .map(|history| history.errors.load(Ordering::Relaxed));
                let mut status = self.controller.status(errors);
                if status
                    .get("sites")
                    .and_then(Value::as_array)
                    .is_some_and(|sites| {
                        sites.iter().any(|site| {
                            ["rps", "baseline_rps"]
                                .into_iter()
                                .any(|field| site.get(field).is_some_and(Value::is_null))
                        })
                    })
                {
                    return Err(Status::internal("response serialization failed"));
                }
                let fields = status.as_object_mut().expect("adaptive status");
                fields.remove("enabled");
                fields.insert("shared_window_enabled".into(), json!(self.redis.is_some()));
                if let Some(sites) = fields.get_mut("sites").and_then(Value::as_array_mut) {
                    for site in sites {
                        let fields = site.as_object_mut().expect("adaptive site status");
                        let gear = fields.remove("level").expect("adaptive level");
                        let number = fields.remove("level_num").expect("adaptive level number");
                        fields.insert("gear".into(), gear);
                        fields.insert("gear_num".into(), number);
                    }
                }
                Ok(status)
            }
            _ => Err(Status::unimplemented("unknown adaptive challenge RPC")),
        }
    }
}

fn input<T: DeserializeOwned>(raw: &RawValue) -> Result<T, Status> {
    serde_json::from_str(raw.get())
        .map_err(|_| Status::unknown("invalid adaptive challenge request"))
}

fn go_quote(value: &str) -> String {
    use std::fmt::Write;

    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '\u{7}' => quoted.push_str("\\a"),
            '\u{8}' => quoted.push_str("\\b"),
            '\u{c}' => quoted.push_str("\\f"),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            '\u{b}' => quoted.push_str("\\v"),
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            character
                if character.is_ascii() && !character.is_ascii_graphic() && character != ' ' =>
            {
                write!(quoted, "\\x{:02x}", character as u32).unwrap();
            }
            character if character.is_control() => {
                if character as u32 <= 0xffff {
                    write!(quoted, "\\u{:04x}", character as u32).unwrap();
                } else {
                    write!(quoted, "\\U{:08x}", character as u32).unwrap();
                }
            }
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

pub(crate) async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("challenge-agear", "1.2.0");
    manifest.description = "Adaptive challenge gear and shared visitor reputation".into();
    manifest.capabilities = METHODS.map(str::to_owned).into();
    manifest.subscriptions = vec!["request.blocked".into()];
    manifest.optional.insert("postgres".into(), "^1.0.0".into());
    manifest.optional.insert("redis".into(), "^1.1.0".into());
    manifest.requirements = Some(json!({
        "module": "challenge-agear", "name": "Challenge Adaptive Gear", "provides": manifest.capabilities,
        "description": "Adaptive challenge difficulty gears (0-3) and visitor reputation tracking",
        "dependencies": [
            {"module": "events", "required": false, "version": "^1.0.0",
                "active_when_missing": true, "fallback_behavior": "drop_events",
                "capabilities_used": ["events.store"],
                "description": "Optional event publisher for gear change notifications."},
            {"module": "postgres", "required": false, "version": "^1.0.0",
                "active_when_missing": true, "fallback_behavior": "memory_only_history",
                "capabilities_used": ["postgres.visitors.load-page", "postgres.visitors.changes-page",
                    "postgres.visitors.save", "postgres.visitors.purge"],
                "description": "Optional shared visitor history. Without it known-visitor history lives in memory and is lost on restart; with it the history survives restarts and is shared by every instance."},
            {"module": "redis", "required": false, "version": "^1.1.0",
                "active_when_missing": true, "fallback_behavior": "replica_local_adaptive_window",
                "capabilities_used": ["redis.adaptive.observe", "redis.adaptive.snapshot", "redis.adaptive.evaluate"],
                "description": "Optional shared adaptive traffic window. Without Redis each instance evaluates only its local traffic; with Redis, request and blocked totals are aggregated across instances."}
        ],
        "subscribes": manifest.subscriptions, "consumers": ["challenge", "proxy", "rest-api"],
    }));
    module::run_with_args(manifest, args, |host| {
        let settings: ModuleConfig = module::load_config(host.directory())?;
        let mut config = settings.into_config();
        config.normalize();
        config.validate()?;
        let service = Arc::new(RwLock::<Option<Arc<Service>>>::new(None));
        for method in METHODS {
            let service = service.clone();
            host.handle_raw_with_context_presence(method, move |context, raw, payload_present| {
                let service = service.clone();
                async move {
                    if context
                        .deadline()
                        .is_some_and(|deadline| deadline <= std::time::Instant::now())
                    {
                        return Err(Status::deadline_exceeded("context deadline exceeded"));
                    }
                    if context.is_cancelled() {
                        return Err(Status::cancelled("context canceled"));
                    }
                    let service = service
                        .read()
                        .await
                        .clone()
                        .ok_or_else(|| Status::unknown("challenge-agear is not started"))?;
                    if method == "challenge.status" {
                        return service.dispatch(method, None, Some(&context)).await;
                    }
                    if !payload_present {
                        return Err(Status::unknown("unexpected end of JSON input"));
                    }
                    service
                        .dispatch(method, Some(raw.as_ref()), Some(&context))
                        .await
                }
            })?;
        }
        let for_start = service.clone();
        let for_stop = service.clone();
        Ok(Hooks {
            start: Some(Arc::new(move |host| {
                let service = for_start.clone();
                let config = config.clone();
                Box::pin(async move {
                    let history = host
                        .optional_service("postgres")?
                        .map(|client| Arc::new(History::new(client)));
                    let redis = host.optional_service("redis")?;
                    let mut controller = Controller::new(config);
                    controller.persistence = history.is_some();
                    let controller = Arc::new(controller);
                    let mut current = service.write().await;
                    if current.is_some() {
                        return Err(Status::failed_precondition(
                            "adaptive challenge already started",
                        ));
                    }
                    let task = history.as_ref().map(|history| {
                        let (history, controller, cancel) =
                            (history.clone(), controller.clone(), host.context());
                        tokio::spawn(async move { history.run(controller, cancel).await })
                    });
                    *current = Some(Arc::new(Service {
                        controller,
                        history,
                        redis,
                        shared_failed: AtomicBool::new(false),
                        task: Mutex::new(task),
                    }));
                    Ok(())
                })
            })),
            stop: Some(Arc::new(move |_| {
                let service = for_stop.clone();
                Box::pin(async move {
                    if let Some(service) = service.write().await.take() {
                        if let Some(task) = service.task.lock().await.take() {
                            task.await
                                .map_err(|_| Status::internal("visitor history task failed"))?;
                        }
                    }
                    Ok(())
                })
            })),
            event: Some(Arc::new(move |event| {
                let service = service.clone();
                Box::pin(async move {
                    if event.name == "request.blocked" && event.source != "proxy" {
                        let current = service.read().await.clone();
                        if let Some(service) = current
                            && let Ok(event) = input::<Request>(&event.data)
                            && !event.site.is_empty()
                        {
                            service
                                .observe(event.site, event.client_ip, Observation::Blocked, None)
                                .await?;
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
