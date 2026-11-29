use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    net::IpAddr,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use reqwest::{Method, StatusCode};
use ring::rand;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeSeed, MapAccess, Visitor as DeVisitor},
};
use serde_json::{json, value::RawValue};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio_util::sync::CancellationToken;
use waf::module::Client;

use super::{Lists, Policy, reputation};
use crate::ip_share::push::{
    Entry, ReportResult, ReportState, SequenceGap, Status, ban_reason, decode_service_struct,
};

type Error = Box<dyn std::error::Error + Send + Sync>;
type Marks = BTreeMap<String, Stamp>;
const MAX_STATE: u64 = 16 * 1024 * 1024;
const RPC_TIMEOUT: Duration = Duration::from_secs(120);
const VISITOR_PAGE: usize = 1000;
const GO_ZERO_TIME_UNIX_NANOS: i128 = -62_135_596_800_000_000_000;

#[derive(Clone, Copy, Deserialize, Serialize)]
struct Stamp(#[serde(with = "time::serde::rfc3339")] OffsetDateTime);

#[derive(Clone, Default, Serialize)]
struct Batch {
    seq: i64,
    entries: Vec<Entry>,
}

impl<'de> Deserialize<'de> for Batch {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BatchVisitor;

        impl<'de> DeVisitor<'de> for BatchVisitor {
            type Value = Batch;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an IP report batch")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(Batch::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut batch = Batch::default();
                while let Some(key) = map.next_key::<String>()? {
                    let raw = map.next_value::<Box<RawValue>>()?;
                    if waf::module::go_json_field_eq(&key, "seq") {
                        if raw.get().trim() != "null" {
                            batch.seq = serde_json::from_str(raw.get())
                                .map_err(serde::de::Error::custom)?;
                        }
                    } else if waf::module::go_json_field_eq(&key, "entries") {
                        batch.entries = if raw.get().trim() == "null" {
                            Vec::new()
                        } else {
                            serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?
                        };
                    }
                }
                Ok(batch)
            }
        }

        deserializer.deserialize_any(BatchVisitor)
    }
}

#[derive(Clone, Default, Serialize)]
struct State {
    next_seq: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pending: Option<Batch>,
    ban_marks: Marks,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    offender_marks: Marks,
    #[serde(skip)]
    trust_marks: Marks,
}

impl<'de> Deserialize<'de> for State {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StateVisitor;

        impl<'de> DeVisitor<'de> for StateVisitor {
            type Value = State;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("IP share state")
            }

            fn visit_unit<E>(self) -> Result<State, E>
            where
                E: serde::de::Error,
            {
                Ok(State::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<State, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut state = State::default();
                while let Some(key) = map.next_key::<String>()? {
                    let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                    if waf::module::go_json_field_eq(&key, "next_seq") {
                        decode_field::<A::Error, _>(&raw, &mut state.next_seq)?;
                    } else if waf::module::go_json_field_eq(&key, "pending") {
                        if raw.get().trim() == "null" {
                            state.pending = None;
                        } else {
                            let pending = state.pending.get_or_insert_with(Batch::default);
                            merge_batch(raw.get(), pending).map_err(serde::de::Error::custom)?;
                        }
                    } else if waf::module::go_json_field_eq(&key, "ban_marks") {
                        merge_marks::<A::Error>(&raw, &mut state.ban_marks)?;
                    } else if waf::module::go_json_field_eq(&key, "offender_marks") {
                        merge_marks::<A::Error>(&raw, &mut state.offender_marks)?;
                    }
                }
                Ok(state)
            }
        }

        deserializer.deserialize_any(StateVisitor)
    }
}

fn merge_batch(raw: &str, batch: &mut Batch) -> serde_json::Result<()> {
    struct BatchSeed<'a>(&'a mut Batch);

    impl<'de> DeserializeSeed<'de> for BatchSeed<'_> {
        type Value = ();

        fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            struct BatchMergeVisitor<'a>(&'a mut Batch);

            impl<'de> DeVisitor<'de> for BatchMergeVisitor<'_> {
                type Value = ();

                fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    formatter.write_str("an IP report batch")
                }

                fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                where
                    A: MapAccess<'de>,
                {
                    while let Some(key) = map.next_key::<String>()? {
                        let raw = map.next_value::<Box<RawValue>>()?;
                        if waf::module::go_json_field_eq(&key, "seq") {
                            if raw.get().trim() != "null" {
                                self.0.seq = serde_json::from_str(raw.get())
                                    .map_err(serde::de::Error::custom)?;
                            }
                        } else if waf::module::go_json_field_eq(&key, "entries") {
                            self.0.entries = if raw.get().trim() == "null" {
                                Vec::new()
                            } else {
                                serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?
                            };
                        }
                    }
                    Ok(())
                }
            }

            deserializer.deserialize_any(BatchMergeVisitor(self.0))
        }
    }

    let mut deserializer = serde_json::Deserializer::from_str(raw);
    BatchSeed(batch).deserialize(&mut deserializer)?;
    deserializer.end()
}

fn merge_marks<E>(raw: &serde_json::value::RawValue, marks: &mut Marks) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() == "null" {
        marks.clear();
    } else {
        let decoded: Marks = serde_json::from_str(raw.get()).map_err(E::custom)?;
        marks.extend(decoded);
    }
    Ok(())
}

struct Visitor {
    ip: String,
    first: Stamp,
    last: Stamp,
    strike: Stamp,
    clean: i64,
}

impl Default for Visitor {
    fn default() -> Self {
        let zero = Stamp(
            OffsetDateTime::from_unix_timestamp_nanos(GO_ZERO_TIME_UNIX_NANOS)
                .expect("valid Go zero timestamp"),
        );
        Self {
            ip: String::new(),
            first: zero,
            last: zero,
            strike: zero,
            clean: 0,
        }
    }
}

impl<'de> Deserialize<'de> for Visitor {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct VisitorFields;

        impl<'de> DeVisitor<'de> for VisitorFields {
            type Value = Visitor;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a visitor record")
            }

            fn visit_unit<E>(self) -> Result<Visitor, E>
            where
                E: serde::de::Error,
            {
                Ok(Visitor::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Visitor, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut visitor = Visitor::default();
                while let Some(key) = map.next_key::<String>()? {
                    let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                    if waf::module::go_json_field_eq(&key, "IP") {
                        decode_field::<A::Error, _>(&raw, &mut visitor.ip)?;
                    } else if waf::module::go_json_field_eq(&key, "First") {
                        decode_field::<A::Error, _>(&raw, &mut visitor.first)?;
                    } else if waf::module::go_json_field_eq(&key, "Last") {
                        decode_field::<A::Error, _>(&raw, &mut visitor.last)?;
                    } else if waf::module::go_json_field_eq(&key, "Strike") {
                        decode_field::<A::Error, _>(&raw, &mut visitor.strike)?;
                    } else if waf::module::go_json_field_eq(&key, "Clean") {
                        decode_field::<A::Error, _>(&raw, &mut visitor.clean)?;
                    }
                }
                Ok(visitor)
            }
        }

        deserializer.deserialize_any(VisitorFields)
    }
}

fn decode_field<E, T>(raw: &serde_json::value::RawValue, value: &mut T) -> Result<(), E>
where
    E: serde::de::Error,
    T: for<'a> Deserialize<'a>,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

#[derive(Default)]
struct Page {
    records: Option<Vec<Visitor>>,
}

impl<'de> Deserialize<'de> for Page {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct PageVisitor;

        impl<'de> DeVisitor<'de> for PageVisitor {
            type Value = Page;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a visitor page")
            }

            fn visit_unit<E>(self) -> Result<Page, E>
            where
                E: serde::de::Error,
            {
                Ok(Page::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Page, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut page = Page::default();
                while let Some(key) = map.next_key::<String>()? {
                    let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                    if waf::module::go_json_field_eq(&key, "records") {
                        page.records =
                            serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
                    }
                }
                Ok(page)
            }
        }

        deserializer.deserialize_any(PageVisitor)
    }
}

pub(super) struct Reporter {
    path: PathBuf,
    _lock: File,
    lists: Arc<Lists>,
    policy: Arc<Policy>,
    reputation: Option<reputation::rpc::Peer>,
    postgres: Option<Client>,
    state: State,
    visitor_due: OffsetDateTime,
    trust_queue: VecDeque<IpAddr>,
}

impl Reporter {
    pub(super) fn new(
        path: PathBuf,
        lists: Arc<Lists>,
        policy: Arc<Policy>,
        reputation: Option<reputation::rpc::Peer>,
        postgres: Option<Client>,
    ) -> Result<Self, Error> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))?;
        lock.try_lock()
            .map_err(|_| "IP share state is already locked")?;
        let state: State = match File::open(&path) {
            Ok(file) => {
                let mut data = Vec::new();
                file.take(MAX_STATE + 1).read_to_end(&mut data)?;
                if data.len() as u64 > MAX_STATE {
                    return Err("IP share state exceeds size limit".into());
                }
                serde_json::from_slice(&data).map_err(|_| "invalid IP share state file")?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => State::default(),
            Err(error) => return Err(error.into()),
        };
        if state.next_seq < 0
            || state.pending.as_ref().is_some_and(|batch| {
                batch.seq <= 0
                    || batch.seq != state.next_seq
                    || !(1..=1000).contains(&batch.entries.len())
            })
        {
            return Err("invalid IP share state sequence or pending batch".into());
        }
        Ok(Self {
            path,
            _lock: lock,
            lists,
            policy,
            reputation,
            postgres,
            state,
            visitor_due: OffsetDateTime::UNIX_EPOCH,
            trust_queue: VecDeque::new(),
        })
    }

    pub(super) async fn run(mut self, status: &Status, stop: CancellationToken) {
        let mut ticker = tokio::time::interval(self.policy.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_warning = None;
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => return,
                _ = ticker.tick() => {}
            }
            tokio::select! {
                biased;
                () = stop.cancelled() => {
                    status.record(Err(io::Error::other("IP share stopping").into()));
                    return;
                }
                result = tokio::time::timeout(Duration::from_secs(120), self.tick()) => {
                    let result: Result<(), Error> = match result {
                        Ok(result) => result,
                        Err(error) => Err(Box::new(error)),
                    };
                    if let Err(error) = &result
                        && last_warning.is_none_or(|last: tokio::time::Instant| last.elapsed() >= Duration::from_secs(60))
                    {
                        tracing::warn!(%error, "ip-share: push failed");
                        last_warning = Some(tokio::time::Instant::now());
                    }
                    status.record(result);
                }
            }
        }
    }

    async fn tick(&mut self) -> Result<(), Error> {
        let mut budget = 10;
        if self.state.next_seq == 0 {
            let (status, body) = self
                .lists
                .response(self.lists.request(Method::GET, "/v1/reports/state"))
                .await?;
            if status != StatusCode::OK {
                return Err("IP report state request rejected".into());
            }
            let remote: ReportState = decode_service_struct(&body)?;
            let mut state = self.state.clone();
            state.next_seq = next_seq(remote.last_seq.unwrap_or(0))?;
            self.save(state)?;
        }
        if self.state.pending.is_some() {
            self.send().await?;
            budget -= 1;
        }
        for _ in 0..budget {
            let now = OffsetDateTime::now_utc();
            let bans = match &self.reputation {
                Some(peer) => Some(peer.list_with_timeout(RPC_TIMEOUT).await),
                None => None,
            };
            let mut active = BTreeSet::new();
            let new_bans: Vec<_> = bans
                .as_ref()
                .and_then(|result| result.as_ref().ok())
                .into_iter()
                .flatten()
                .filter_map(|ban| {
                    let ip = canonical_ip(&ban.ip)?;
                    active.insert(ip.to_string());
                    if ban.expires_at.is_some_and(|expires| expires <= now) {
                        return None;
                    }
                    Some((ip, ban))
                })
                .collect();
            if bans.as_ref().is_some_and(Result::is_ok) {
                self.state.ban_marks.retain(|ip, _| active.contains(ip));
            } else if let Some(Err(error)) = &bans {
                tracing::warn!(%error, "IP-share active ban refresh failed");
            }
            let mut state = self.state.clone();
            let entries = self.collect(&mut state, &new_bans, now).await;
            if entries.is_empty() {
                self.state = state;
                break;
            }
            state.pending = Some(Batch {
                seq: state.next_seq,
                entries,
            });
            self.save(state)?;
            self.send().await?;
        }
        Ok(())
    }

    async fn collect(
        &mut self,
        state: &mut State,
        bans: &[(IpAddr, &reputation::Ban)],
        now: OffsetDateTime,
    ) -> Vec<Entry> {
        let limit = self.policy.batch_size;
        let mut entries = Vec::with_capacity(limit);
        for &(ip, ban) in bans {
            if entries.len() == limit {
                return entries;
            }
            if state
                .ban_marks
                .get(&ip.to_string())
                .is_none_or(|at| at.0 < ban.created_at)
            {
                state
                    .ban_marks
                    .insert(ip.to_string(), Stamp(ban.created_at));
                entries.push(Entry {
                    ip: ip.to_string(),
                    kind: "attack".into(),
                    weight: self.policy.ban_weight as isize,
                    reason: ban_reason(&ban.reason),
                    observed_at: ban.created_at,
                });
            }
        }
        if entries.len() < limit
            && self.trust_queue.is_empty()
            && now >= self.visitor_due
            && let Some(client) = self.postgres.clone()
        {
            self.visitor_due = now.saturating_add(self.policy.trust_scan);
            match trusted_visitors(&client, &self.policy, now).await {
                Ok(rows) => {
                    state
                        .trust_marks
                        .retain(|_, at| now - at.0 <= self.policy.trust_refresh.saturating_mul(2));
                    self.trust_queue.extend(rows.into_iter().filter(|ip| {
                        state
                            .trust_marks
                            .get(&ip.to_string())
                            .is_none_or(|at| now - at.0 >= self.policy.trust_refresh)
                    }));
                }
                Err(error) => tracing::warn!(%error, "IP-share visitor refresh failed"),
            }
        }
        while entries.len() < limit {
            let Some(ip) = self.trust_queue.pop_front() else {
                break;
            };
            if state
                .trust_marks
                .get(&ip.to_string())
                .is_none_or(|at| now - at.0 >= self.policy.trust_refresh)
            {
                state.trust_marks.insert(ip.to_string(), Stamp(now));
                entries.push(Entry {
                    ip: ip.to_string(),
                    kind: "trust".into(),
                    weight: self.policy.trust_weight as isize,
                    reason: "waf:known-visitor".into(),
                    observed_at: now,
                });
            }
        }
        entries
    }

    async fn send(&mut self) -> Result<(), Error> {
        let mut state = self.state.clone();
        let batch = state
            .pending
            .as_mut()
            .ok_or("missing pending IP report batch")?;
        let (status, body) = self
            .lists
            .response(
                self.lists
                    .request(Method::POST, "/v1/reports/batches")
                    .header("Content-Type", "application/json")
                    .body(serde_json::to_vec(&batch)?),
            )
            .await?;
        match status {
            StatusCode::OK => {
                let result: ReportResult = decode_service_struct(&body)?;
                tracing::info!(
                    "ip-share: batch {} {} ({} accepted, {} rejected)",
                    batch.seq,
                    result.status,
                    result.accepted,
                    result.rejected
                );
                state.next_seq = next_seq(batch.seq)?;
                state.pending = None;
                self.save(state)
            }
            StatusCode::CONFLICT => {
                let gap: SequenceGap = decode_service_struct(&body)?;
                if gap.expected_seq <= 0 || gap.expected_seq == batch.seq {
                    return Err("invalid IP report sequence correction".into());
                }
                batch.seq = gap.expected_seq;
                state.next_seq = gap.expected_seq;
                self.save(state)?;
                Err("IP report sequence corrected for retry".into())
            }
            _ => Err("IP report submission rejected".into()),
        }
    }

    fn save(&mut self, state: State) -> Result<(), Error> {
        self.state = state.clone();
        let data = serde_json::to_vec(&state)?;
        if data.len() as u64 > MAX_STATE {
            return Err("IP share state exceeds size limit".into());
        }
        let random: [u8; 8] = rand::generate(&rand::SystemRandom::new())
            .map_err(|_| "cannot generate IP share state temporary filename")?
            .expose();
        let temp = self
            .path
            .with_extension(format!("{:016x}.tmp", u64::from_ne_bytes(random)));
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp)?;
        let result = file.write_all(&data).and_then(|()| file.sync_all());
        drop(file);
        if let Err(error) = result.and_then(|()| fs::rename(&temp, &self.path)) {
            let _ = fs::remove_file(&temp);
            return Err(error.into());
        }
        #[cfg(unix)]
        File::open(
            self.path
                .parent()
                .ok_or("invalid IP share state directory")?,
        )?
        .sync_all()?;
        Ok(())
    }
}

fn canonical_ip(raw: &str) -> Option<IpAddr> {
    raw.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

fn is_zero_time(value: OffsetDateTime) -> bool {
    value.unix_timestamp_nanos() == GO_ZERO_TIME_UNIX_NANOS
}

fn next_seq(seq: i64) -> Result<i64, Error> {
    seq.checked_add(1)
        .filter(|seq| *seq > 0)
        .ok_or_else(|| "invalid IP report sequence".into())
}

async fn trusted_visitors(
    client: &Client,
    policy: &Policy,
    now: OffsetDateTime,
) -> Result<Vec<IpAddr>, Error> {
    let since = (now - time::Duration::days(7)).format(&Rfc3339)?;
    let mut before: Option<(OffsetDateTime, String)> = None;
    let mut trusted = Vec::new();
    let mut scanned = 0;
    for _ in 0..100 {
        let page: Page = client.call_with_timeout("postgres.visitors.load-page", json!({
            "since": since, "before": before.as_ref().map(|(at, _)| at.format(&Rfc3339)).transpose()?,
            "before_ip": before.as_ref().map(|(_, ip)| ip), "limit": VISITOR_PAGE,
        }), RPC_TIMEOUT).await?;
        let rows = page.records.unwrap_or_default();
        scanned += rows.len();
        for row in &rows {
            if !is_zero_time(row.first.0)
                && now - row.first.0 >= policy.trust_min_age
                && row.clean >= policy.trust_min_clean
                && (is_zero_time(row.strike.0) || now - row.strike.0 > time::Duration::days(30))
                && let Some(ip) = canonical_ip(&row.ip)
            {
                trusted.push(ip);
            }
        }
        if rows.len() < VISITOR_PAGE {
            return Ok(trusted);
        }
        let last = &rows[rows.len() - 1];
        let next = (last.last.0, last.ip.clone());
        before = Some(next);
    }
    Err(format!("ip-share: visitor scan truncated at {scanned} rows").into())
}
