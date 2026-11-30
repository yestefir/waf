use std::{
    collections::{BTreeMap, VecDeque},
    net::IpAddr,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use http::{HeaderValue, Request, Uri, header};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Deserializer, Serialize, de::IgnoredAny};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{
    fs::OpenOptions,
    io::{AsyncWriteExt, BufWriter},
    sync::mpsc,
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

use crate::{
    challenge::{Challenge, Observation},
    postgres::Database,
};

pub mod rpc;

const RING_SIZE: usize = 1000;
const LOG_QUEUE: usize = 8192;
const FIELD_BYTES: usize = 512;
const MAX_QUERY_PARAMS: usize = 10_000;
const MAX_EVENT_CATEGORIES: usize = 256;
const EVENT_CATEGORY_OVERFLOW: &str = "__other__";

#[derive(Clone, Default, Serialize)]
pub struct Event {
    id: u64,
    time: String,
    site: String,
    ip: String,
    method: String,
    path: String,
    category: String,
    rule: String,
    severity: String,
    action: String,
    user_agent: String,
    detail: String,
}

impl<'de> Deserialize<'de> for Event {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EventVisitor;

        impl<'de> serde::de::Visitor<'de> for EventVisitor {
            type Value = Event;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an event object")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Event::default())
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut event = Event::default();
                while let Some(key) = map.next_key::<String>()? {
                    let field = [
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
                    ]
                    .into_iter()
                    .find(|field| waf::module::go_json_field_eq(&key, field));
                    match field {
                        Some("id") => {
                            if let Some(value) = map.next_value::<Option<u64>>()? {
                                event.id = value;
                            }
                        }
                        Some("time") => set_string(&mut event.time, map.next_value()?),
                        Some("site") => set_string(&mut event.site, map.next_value()?),
                        Some("ip") => set_string(&mut event.ip, map.next_value()?),
                        Some("method") => set_string(&mut event.method, map.next_value()?),
                        Some("path") => set_string(&mut event.path, map.next_value()?),
                        Some("category") => set_string(&mut event.category, map.next_value()?),
                        Some("rule") => set_string(&mut event.rule, map.next_value()?),
                        Some("severity") => set_string(&mut event.severity, map.next_value()?),
                        Some("action") => set_string(&mut event.action, map.next_value()?),
                        Some("user_agent") => set_string(&mut event.user_agent, map.next_value()?),
                        Some("detail") => set_string(&mut event.detail, map.next_value()?),
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(event)
            }
        }

        deserializer.deserialize_any(EventVisitor)
    }
}

fn set_string(target: &mut String, value: Option<String>) {
    if let Some(value) = value {
        *target = value;
    }
}

impl Event {
    pub(crate) fn normalize_module_time(&mut self) -> Result<(), &'static str> {
        let mut parsed = if self.time.is_empty() {
            OffsetDateTime::now_utc()
        } else {
            OffsetDateTime::parse(&self.time, &Rfc3339).map_err(|_| "invalid event time")?
        };
        if parsed
            == OffsetDateTime::from_unix_timestamp(-62_135_596_800)
                .map_err(|_| "invalid event time")?
        {
            parsed = OffsetDateTime::now_utc();
        }
        self.time = parsed.format(&Rfc3339).map_err(|_| "invalid event time")?;
        Ok(())
    }
}

#[derive(Default)]
pub struct Filter {
    pub limit: usize,
    pub before_id: Option<i64>,
    pub site: String,
    pub category: String,
    pub severity: String,
    pub ip: String,
    pub ray: String,
}

impl Filter {
    fn matches(&self, event: &Event) -> bool {
        self.before_id
            .is_none_or(|id| id > 0 && event.id < id as u64)
            && (self.site.is_empty() || event.site == self.site)
            && (self.category.is_empty() || event.category == self.category)
            && (self.severity.is_empty() || event.severity == self.severity)
            && (self.ip.is_empty() || event.ip == self.ip)
            && (self.ray.is_empty()
                || event
                    .detail
                    .strip_prefix("ray=")
                    .and_then(|value| value.split(';').next())
                    .is_some_and(|value| value == self.ray))
    }
}

#[derive(Serialize)]
pub struct Stats {
    pub total_requests: u64,
    pub total_events: u64,
    pub by_category: BTreeMap<String, u64>,
}

#[derive(Default)]
struct State {
    ring: VecDeque<Arc<Event>>,
    sequence: u64,
    by_category: BTreeMap<String, u64>,
}

pub struct Store {
    state: Mutex<State>,
    requests: AtomicU64,
    log: Option<mpsc::Sender<Arc<Event>>>,
    log_dropped: AtomicU64,
    log_errors: Arc<AtomicU64>,
    pub database: Option<Arc<Database>>,
}

impl Store {
    pub async fn open(
        path: Option<&Path>,
        database: Option<Arc<Database>>,
    ) -> std::io::Result<(Self, Option<LogWriter>)> {
        let errors = Arc::new(AtomicU64::new(0));
        let (log, writer) = if let Some(path) = path {
            let mut options = OpenOptions::new();
            options.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let file = options.open(path).await?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .await?;
            }
            let (tx, rx) = mpsc::channel(LOG_QUEUE);
            let stop = CancellationToken::new();
            let task = tokio::spawn(write_log(
                BufWriter::with_capacity(64 * 1024, file),
                rx,
                stop.clone(),
                errors.clone(),
            ));
            (Some(tx), Some(LogWriter { stop, task }))
        } else {
            (None, None)
        };
        Ok((
            Self {
                state: Mutex::new(State::default()),
                requests: AtomicU64::new(0),
                log,
                log_dropped: AtomicU64::new(0),
                log_errors: errors,
                database,
            },
            writer,
        ))
    }

    pub fn audit<'a>(
        &'a self,
        site: &'a str,
        ip: IpAddr,
        request: &Request<impl Sized>,
    ) -> Audit<'a> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        if let Some(database) = &self.database {
            database.count_request();
        }
        Audit {
            store: self,
            site,
            ip,
            uri: request.uri().clone(),
            method: request.method().clone(),
            user_agent: request.headers().get(header::USER_AGENT).cloned(),
            challenge: None,
            classified: AtomicBool::new(false),
        }
    }

    pub fn recent(&self, filter: &Filter) -> Vec<Arc<Event>> {
        let state = self.state.lock().expect("event store mutex poisoned");
        state
            .ring
            .iter()
            .rev()
            .filter(|event| filter.matches(event))
            .take(filter.limit)
            .cloned()
            .collect()
    }

    pub fn stats(&self) -> Stats {
        let state = self.state.lock().expect("event store mutex poisoned");
        Stats {
            total_requests: self.requests.load(Ordering::Relaxed),
            total_events: state.sequence,
            by_category: state.by_category.clone(),
        }
    }

    pub(crate) fn count_module_request(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn add_module_event(&self, mut event: Event) -> Result<Event, &'static str> {
        event.normalize_module_time()?;
        if event.severity.is_empty() {
            event.severity = "medium".into();
        }
        event.path = match event.path.parse::<Uri>() {
            _ if event.path.is_empty() => String::new(),
            Ok(uri)
                if uri.scheme().is_some() || event.path.starts_with('/') || event.path == "*" =>
            {
                redacted_path(&uri)
            }
            Ok(_) if event.path.contains('?') => truncate(&format!(
                "{}?[REDACTED]",
                event.path.split('?').next().unwrap_or_default()
            )),
            Ok(_) => truncate(&event.path),
            Err(_) if event.path.contains('?') => truncate(&format!(
                "{}?[REDACTED]",
                event.path.split('?').next().unwrap_or_default()
            )),
            Err(_) => truncate(&event.path),
        };
        event.user_agent = truncate(&event.user_agent);
        event.detail = truncate(&event.detail);
        event.id = 0;
        self.add(event.clone());
        Ok(event)
    }

    pub fn log_stats(&self) -> (u64, u64) {
        (
            self.log_dropped.load(Ordering::Relaxed),
            self.log_errors.load(Ordering::Relaxed),
        )
    }

    pub fn record_auto_ban(&self, ip: IpAddr, reason: &str) {
        self.add(Event {
            id: 0,
            time: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default(),
            site: "-".into(),
            ip: ip.to_string(),
            method: String::new(),
            path: String::new(),
            category: "reputation".into(),
            rule: "auto-ban".into(),
            severity: "medium".into(),
            action: "banned".into(),
            user_agent: String::new(),
            detail: truncate(reason),
        });
    }

    pub fn record_websocket_rule(
        &self,
        site: &str,
        ip: IpAddr,
        method: &str,
        path: &str,
        category: &str,
        rule: &str,
        severity: &str,
        action: &'static str,
    ) {
        self.add(Event {
            id: 0,
            time: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default(),
            site: site.into(),
            ip: ip.to_string(),
            method: method.into(),
            path: path.into(),
            category: category.into(),
            rule: rule.into(),
            severity: severity.into(),
            action: action.into(),
            user_agent: String::new(),
            detail: "stage=websocket".into(),
        });
    }

    pub fn record_response_stream_rule(
        &self,
        site: &str,
        ip: IpAddr,
        method: &str,
        path: &str,
        category: &str,
        rule: &str,
        severity: &str,
        action: &str,
        user_agent: &str,
    ) {
        self.add(Event {
            id: 0,
            time: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default(),
            site: site.into(),
            ip: ip.to_string(),
            method: method.into(),
            path: path.into(),
            category: category.into(),
            rule: rule.into(),
            severity: severity.into(),
            action: action.into(),
            user_agent: user_agent.into(),
            detail: "stage=response-stream".into(),
        });
    }

    fn add(&self, mut event: Event) {
        event.time = truncate(&event.time);
        event.site = truncate(&event.site);
        event.ip = truncate(&event.ip);
        event.method = truncate(&event.method);
        event.path = truncate(&event.path);
        event.category = truncate(&event.category);
        event.rule = truncate(&event.rule);
        event.severity = truncate(&event.severity);
        event.action = truncate(&event.action);
        event.user_agent = truncate(&event.user_agent);
        event.detail = truncate(&event.detail);

        let mut state = self.state.lock().expect("event store mutex poisoned");
        state.sequence += 1;
        event.id = state.sequence;
        let category = if state.by_category.contains_key(&event.category)
            || state.by_category.len() < MAX_EVENT_CATEGORIES - 1
        {
            event.category.as_str()
        } else {
            EVENT_CATEGORY_OVERFLOW
        };
        *state.by_category.entry(category.to_owned()).or_default() += 1;
        let event = Arc::new(event);
        if state.ring.len() == RING_SIZE {
            state.ring.pop_front();
        }
        state.ring.push_back(event.clone());
        if let Some(database) = &self.database {
            let _ = database.enqueue(event.clone());
        }
        if self
            .log
            .as_ref()
            .is_some_and(|log| log.try_send(event).is_err())
        {
            self.log_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub struct Audit<'a> {
    store: &'a Store,
    pub site: &'a str,
    ip: IpAddr,
    uri: Uri,
    method: http::Method,
    user_agent: Option<HeaderValue>,
    challenge: Option<&'a Challenge>,
    classified: AtomicBool,
}

impl<'a> Audit<'a> {
    pub fn client_ip(&self) -> IpAddr {
        self.ip
    }

    pub(crate) fn module_event(
        &self,
        stage: &str,
        category: &str,
        rule: &str,
        action: &str,
    ) -> Value {
        let category = match stage {
            "request-limits" => "limit",
            "rate-limit" => "rate_limit",
            "ip-filter" => "bad_user_agent",
            _ => category,
        };
        let user_agent = self
            .user_agent
            .as_ref()
            .map(|value| String::from_utf8_lossy(value.as_bytes()));
        let time = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_default();
        json!({
            "time":time,
            "site":self.site,
            "ip":self.ip.to_string(),
            "method":self.method.as_str(),
            "path":self.uri.path(),
            "category":category,
            "rule":rule,
            "severity":"high",
            "action":action,
            "user_agent":truncate(user_agent.as_deref().unwrap_or_default()),
            "detail":truncate(&format!("stage={stage}"))
        })
    }

    pub fn with_challenge(mut self, challenge: Option<&'a Challenge>) -> Self {
        self.challenge = challenge;
        self
    }

    pub fn observe(&self, kind: Observation) {
        if let Some(challenge) = self.challenge
            && !self.classified.swap(true, Ordering::Relaxed)
        {
            challenge.observe(self.site, self.ip, kind, self.store.database.as_deref());
        }
    }

    pub fn record(
        &self,
        category: &str,
        rule: &str,
        severity: &str,
        action: &'static str,
        detail: &str,
    ) -> Option<String> {
        match action {
            "blocked" if rule != "shield-clearance-required" => self.observe(Observation::Blocked),
            "blocked" | "challenged" => self.observe(Observation::Challenged),
            "monitored" => self.classified.store(true, Ordering::Relaxed),
            _ => {}
        }
        let ray = (action == "blocked").then(ray_id);
        let tagged = match (&ray, detail.is_empty()) {
            (Some(ray), true) => format!("ray={ray}"),
            (Some(ray), false) => format!("ray={ray}; {detail}"),
            (None, _) => detail.to_owned(),
        };
        let user_agent = self
            .user_agent
            .as_ref()
            .map(|value| String::from_utf8_lossy(value.as_bytes()));
        self.store.add(Event {
            id: 0,
            time: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default(),
            site: self.site.into(),
            ip: self.ip.to_string(),
            method: self.method.as_str().into(),
            path: redacted_path(&self.uri),
            category: category.into(),
            rule: rule.into(),
            severity: if severity.is_empty() {
                "medium".into()
            } else {
                severity.into()
            },
            action: action.into(),
            user_agent: truncate(user_agent.as_deref().unwrap_or_default()),
            detail: truncate(&tagged),
        });
        ray
    }

    pub async fn record_and_persist(
        &self,
        category: &str,
        rule: &str,
        severity: &str,
        action: &'static str,
        detail: &str,
    ) -> Option<String> {
        let ray = self.record(category, rule, severity, action, detail);
        if action == "blocked"
            && rule != "shield-clearance-required"
            && let Some(challenge) = self.challenge
        {
            challenge.persist_blocked_risk(self.ip).await;
        }
        ray
    }
}

pub(crate) fn ray_id() -> String {
    let mut bytes = [0; 8];
    let _ = SystemRandom::new().fill(&mut bytes);
    let mut ray = String::with_capacity(16);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(ray, "{byte:02x}");
    }
    ray
}

fn redacted_path(uri: &Uri) -> String {
    let path = escape_path_bytes(uri.path());
    let Some(query) = uri.query().filter(|query| !query.is_empty()) else {
        return truncate(&path);
    };
    if query.contains(';')
        || query.bytes().filter(|byte| *byte == b'&').count() + 1 > MAX_QUERY_PARAMS
    {
        return truncate(&format!("{path}?[REDACTED]"));
    }

    let mut names = BTreeMap::<Vec<u8>, usize>::new();
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let Some(name) = decode_query_component(name) else {
            return truncate(&format!("{path}?[REDACTED]"));
        };
        if decode_query_component(value).is_none() {
            return truncate(&format!("{path}?[REDACTED]"));
        }
        *names.entry(name).or_default() += 1;
    }

    let mut redacted = String::new();
    for (name, count) in names {
        for _ in 0..count {
            if !redacted.is_empty() {
                redacted.push('&');
            }
            redacted.push_str(&escape_query_component(&name));
            redacted.push_str("=%5BREDACTED%5D");
        }
    }
    truncate(&format!("{path}?{redacted}"))
}

fn escape_path_bytes(path: &str) -> String {
    let mut escaped = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii() {
            escaped.push(byte as char);
        } else {
            use std::fmt::Write;
            let _ = write!(escaped, "%{byte:02X}");
        }
    }
    escaped
}

fn decode_query_component(component: &str) -> Option<Vec<u8>> {
    let bytes = component.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => decoded.push(b' '),
            b'%' => {
                let hex = bytes.get(index + 1..index + 3)?;
                let high = (hex[0] as char).to_digit(16)? as u8;
                let low = (hex[1] as char).to_digit(16)? as u8;
                decoded.push((high << 4) | low);
                index += 2;
            }
            byte => decoded.push(byte),
        }
        index += 1;
    }
    Some(decoded)
}

fn escape_query_component(component: &[u8]) -> String {
    let mut escaped = String::with_capacity(component.len());
    for byte in component {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                escaped.push(*byte as char);
            }
            b' ' => escaped.push('+'),
            _ => {
                use std::fmt::Write;
                let _ = write!(escaped, "%{byte:02X}");
            }
        }
    }
    escaped
}

fn truncate(field: &str) -> String {
    if field.len() <= FIELD_BYTES {
        return field.to_owned();
    }
    let mut boundary = FIELD_BYTES - 3;
    while !field.is_char_boundary(boundary) {
        boundary -= 1;
    }
    format!("{}...", &field[..boundary])
}

pub struct LogWriter {
    stop: CancellationToken,
    task: JoinHandle<()>,
}

impl LogWriter {
    pub async fn close(self) {
        self.stop.cancel();
        if let Err(err) = self.task.await {
            tracing::warn!(%err, "WAF event log task stopped");
        }
    }
}

async fn write_log(
    mut file: BufWriter<tokio::fs::File>,
    mut queue: mpsc::Receiver<Arc<Event>>,
    stop: CancellationToken,
    errors: Arc<AtomicU64>,
) {
    async fn append(
        file: &mut BufWriter<tokio::fs::File>,
        event: Arc<Event>,
    ) -> std::io::Result<()> {
        let mut line = waf::module::go_json_to_vec(&event)?;
        line.push(b'\n');
        file.write_all(&line).await
    }
    let mut flush = tokio::time::interval(Duration::from_millis(500));
    loop {
        let result = tokio::select! {
            biased;
            () = stop.cancelled() => {
                queue.close();
                while let Some(event) = queue.recv().await {
                    if append(&mut file, event).await.is_err() {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
                file.flush().await
            }
            _ = flush.tick() => file.flush().await,
            event = queue.recv() => match event {
                Some(event) => append(&mut file, event).await,
                None => file.flush().await,
            }
        };
        if let Err(err) = result {
            errors.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(%err, "WAF event log writer failed");
        }
        if stop.is_cancelled() || queue.is_closed() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_path_redacts_every_query_value() {
        let uri = "/x?b=secret&a=one&a=two".parse().unwrap();
        assert_eq!(
            redacted_path(&uri),
            "/x?a=%5BREDACTED%5D&a=%5BREDACTED%5D&b=%5BREDACTED%5D"
        );
        let malformed = "/x?secret=%zz".parse().unwrap();
        assert_eq!(redacted_path(&malformed), "/x?[REDACTED]");
    }

    #[tokio::test]
    async fn event_ring_keeps_recent_events_and_filters_by_ray_and_cursor() {
        let (store, _) = Store::open(None, None).await.unwrap();
        let request = Request::new(());
        let audit = store.audit("site", IpAddr::from([127, 0, 0, 1]), &request);
        for _ in 0..RING_SIZE {
            assert_eq!(audit.record("policy", "rule", "", "monitored", ""), None);
        }
        let ray = audit.record("policy", "rule", "", "blocked", "").unwrap();
        let mut filter = Filter {
            limit: RING_SIZE + 1,
            ..Filter::default()
        };
        let recent = store.recent(&filter);
        assert_eq!(recent.len(), RING_SIZE);
        assert_eq!(recent.last().unwrap().id, 2);
        assert_eq!(store.stats().total_events, RING_SIZE as u64 + 1);

        filter.ray = ray;
        filter.site = "site".into();
        filter.ip = "127.0.0.1".into();
        let filtered = store.recent(&filter);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, recent[0].id);
        filter.before_id = Some(recent[0].id as i64);
        assert!(store.recent(&filter).is_empty());
    }
}
