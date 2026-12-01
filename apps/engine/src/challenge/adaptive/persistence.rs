use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339, serde::rfc3339};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tonic::Status;
use waf::module::Client;

use super::{Controller, SLOT_MS, now_ms};

const PAGE: usize = 1_000;
const FLUSH_BATCH: usize = 2_000;
const MAX_STRIKE_ONLY_PER_FLUSH: usize = 5_000;
const RPC_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Record {
    #[serde(rename = "IP")]
    ip: String,
    #[serde(with = "rfc3339")]
    first: OffsetDateTime,
    #[serde(with = "rfc3339")]
    last: OffsetDateTime,
    #[serde(with = "rfc3339")]
    strike: OffsetDateTime,
    clean: i64,
    slots: i64,
}

#[derive(Deserialize)]
struct Page {
    records: Option<Vec<Record>>,
    #[serde(default, with = "rfc3339::option")]
    cursor: Option<OffsetDateTime>,
    #[serde(default)]
    cursor_ip: String,
}

#[derive(Deserialize)]
struct Cursor {
    #[serde(with = "rfc3339")]
    cursor: OffsetDateTime,
}

struct InitialLoad {
    cursor: OffsetDateTime,
    since: OffsetDateTime,
    before: Option<(OffsetDateTime, String)>,
    remaining: usize,
    records: Vec<Record>,
    deadline: tokio::time::Instant,
}

enum Refresh {
    InitialComplete,
    Complete,
    MoreInitial,
    MoreChanges,
}

pub(super) struct History {
    client: Client,
    pub errors: AtomicU64,
    pub strikes: Notify,
    last_warning: std::sync::Mutex<Option<Instant>>,
}

impl History {
    pub fn new(client: Client) -> Self {
        Self {
            client,
            errors: AtomicU64::new(0),
            strikes: Notify::new(),
            last_warning: std::sync::Mutex::new(None),
        }
    }

    pub async fn run(&self, controller: Arc<Controller>, cancel: CancellationToken) {
        let mut cursor = None;
        let mut initial = None;
        let mut continuation = None;
        let mut sync = interval(Duration::from_secs(15), true);
        let mut flush = interval(Duration::from_secs(30), false);
        let mut purge = interval(Duration::from_secs(3600), false);
        let mut strike_at = None;
        let mut startup_ready = false;
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled(), if startup_ready => break,
                () = wait_strike(strike_at), if startup_ready => {
                    strike_at = None;
                    self.flush(&controller, Some(&cancel)).await;
                }
                _ = flush.tick(), if startup_ready => self.flush(&controller, Some(&cancel)).await,
                _ = sync.tick() => {
                    let was_initial = cursor.is_none();
                    let result = self.refresh(&controller, &mut cursor, &mut continuation, &mut initial).await;
                    match result {
                        Ok(Refresh::InitialComplete) => {
                            startup_ready = true;
                            sync.reset();
                            flush.reset();
                            purge.reset();
                        }
                        Ok(Refresh::MoreInitial) => sync.reset_after(Duration::ZERO),
                        Ok(Refresh::Complete | Refresh::MoreChanges) => sync.reset(),
                        Err(error) => {
                            if was_initial {
                                startup_ready = true;
                                sync.reset();
                                flush.reset();
                                purge.reset();
                            }
                            self.failed("refresh", error);
                        }
                    }
                }
                _ = purge.tick(), if startup_ready => {
                    let cutoff = stamp(now_ms() - (controller.config.known_active_seconds + 86_400) * 1000);
                    if let Err(error) = self.client.call_with_timeout::<_, u64>(
                        "postgres.visitors.purge", json!({"since": format(cutoff)}), RPC_TIMEOUT,
                    ).await {
                        self.failed("purge", error);
                    }
                }
                () = self.strikes.notified(), if startup_ready && strike_at.is_none() => {
                    strike_at = Some(tokio::time::Instant::now() + Duration::from_secs(2));
                }
            }
        }
        self.flush(&controller, None).await;
    }

    async fn refresh(
        &self,
        controller: &Controller,
        cursor: &mut Option<OffsetDateTime>,
        continuation: &mut Option<(OffsetDateTime, String)>,
        initial: &mut Option<InitialLoad>,
    ) -> Result<Refresh, Status> {
        let Some(start) = *cursor else {
            if initial.is_none() {
                let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                let start: Cursor = match self
                    .client
                    .call_with_timeout("postgres.visitors.cursor", (), remaining)
                    .await
                {
                    Ok(start) => start,
                    Err(error) => {
                        *cursor = Some(stamp(0));
                        return Err(error);
                    }
                };
                *initial = Some(InitialLoad {
                    cursor: start.cursor,
                    since: stamp(now_ms() - controller.config.known_active_seconds * 1000),
                    before: None,
                    remaining: controller.config.max_known_visitors as usize,
                    records: Vec::new(),
                    deadline,
                });
            }
            let complete = match self
                .load_batch(initial.as_mut().expect("visitor load state"))
                .await
            {
                Ok(complete) => complete,
                Err(error) => {
                    *initial = None;
                    *cursor = Some(stamp(0));
                    return Err(error);
                }
            };
            if complete {
                let load = initial.take().expect("visitor load state");
                controller.merge_records(load.records);
                *cursor = Some(load.cursor);
                return Ok(Refresh::InitialComplete);
            }
            return Ok(Refresh::MoreInitial);
        };
        let mut after = continuation.clone().unwrap_or((start, String::new()));
        let deadline = tokio::time::Instant::now() + RPC_TIMEOUT;
        let mut staged = Vec::new();
        let mut next_cursor = start;
        for _ in 0..100 {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(Status::deadline_exceeded("visitor sync timed out"));
            }
            let page: Page = self
                .client
                .call_with_timeout(
                    "postgres.visitors.changes-page",
                    json!({
                        "cursor": format(after.0), "cursor_ip": after.1, "limit": PAGE,
                    }),
                    remaining.min(RPC_TIMEOUT),
                )
                .await?;
            let page_records = page.records.unwrap_or_default();
            if page_records.is_empty() {
                controller.merge_records(staged);
                *cursor = Some(next_cursor);
                *continuation = None;
                return Ok(Refresh::Complete);
            }
            if page_records.len() > PAGE {
                return Err(Status::data_loss("visitor page exceeds the requested size"));
            }
            let next = (
                page.cursor
                    .ok_or_else(|| Status::data_loss("missing visitor change cursor"))?,
                page.cursor_ip,
            );
            if next.1.is_empty() || (!after.1.is_empty() && next <= after) {
                return Err(Status::data_loss("visitor change cursor did not advance"));
            }
            let end = page_records.len() < PAGE;
            next_cursor = next_cursor.max(next.0);
            staged.extend(page_records);
            after = next;
            if end {
                controller.merge_records(staged);
                *cursor = Some(next_cursor);
                *continuation = None;
                return Ok(Refresh::Complete);
            }
        }
        controller.merge_records(staged);
        *cursor = Some(next_cursor);
        *continuation = Some(after);
        Ok(Refresh::MoreChanges)
    }

    async fn load_batch(&self, load: &mut InitialLoad) -> Result<bool, Status> {
        for _ in 0..100 {
            let remaining = load
                .deadline
                .saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(Status::deadline_exceeded("visitor load timed out"));
            }
            let limit = load.remaining.min(PAGE);
            let prev = load.before.as_ref().map(|(at, _)| format(*at));
            let before_ip = load.before.as_ref().map(|(_, ip)| ip.clone());
            let page: Page = self.client.call_with_timeout("postgres.visitors.load-page", json!({
                "since": format(load.since), "before": prev, "before_ip": before_ip, "limit": limit,
            }), remaining).await?;
            let records = page.records.unwrap_or_default();
            if records.len() > limit {
                return Err(Status::data_loss("visitor page exceeds the requested size"));
            }
            let next = records
                .last()
                .map(|record| (record.last, record.ip.clone()));
            if next.is_some() && next == load.before {
                return Err(Status::data_loss("visitor load cursor did not advance"));
            }
            load.before = next;
            let count = records.len();
            load.records.extend(records);
            load.remaining -= count;
            if count < limit || load.remaining == 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn flush(&self, controller: &Controller, cancel: Option<&CancellationToken>) {
        let mut strike_only = MAX_STRIKE_ONLY_PER_FLUSH;
        loop {
            if cancel.is_some_and(CancellationToken::is_cancelled) {
                return;
            }
            let records =
                controller.pending_records(&mut strike_only, cancel.is_none(), FLUSH_BATCH);
            if records.is_empty() {
                return;
            }
            let deadline = tokio::time::Instant::now() + RPC_TIMEOUT;
            let mut failure = None;
            for page in records.chunks(PAGE) {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    failure = Some(Status::deadline_exceeded("visitor save timed out"));
                    break;
                }
                if let Err(error) = self
                    .client
                    .call_with_timeout::<_, Value>(
                        "postgres.visitors.save",
                        json!({"records": page}),
                        remaining,
                    )
                    .await
                {
                    failure = Some(error);
                    break;
                }
            }
            if let Some(error) = failure {
                controller.requeue_metadata(&records);
                self.failed("save", error);
                return;
            }
        }
    }

    fn failed(&self, operation: &str, error: Status) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        let mut last = self.last_warning.lock().expect("visitor history warning");
        let now = Instant::now();
        if last.is_none_or(|time| now.saturating_duration_since(time) >= Duration::from_secs(60)) {
            *last = Some(now);
            tracing::warn!(operation, code = %error.code(), message = %error.message(), "adaptive visitor history unavailable");
        }
    }
}

impl Controller {
    fn pending_records(
        &self,
        strike_only: &mut usize,
        final_flush: bool,
        limit: usize,
    ) -> Vec<Record> {
        let mut batch = Vec::new();
        for shard in &self.visitors {
            let mut visitors = shard.lock().expect("adaptive visitors");
            for (ip, visitor) in visitors.iter_mut() {
                if !visitor.dirty && !(final_flush && visitor.delta > 0) {
                    continue;
                }
                if visitor.clean == 0 && visitor.slots == 0 {
                    if *strike_only == 0 {
                        continue;
                    }
                    *strike_only -= 1;
                }
                batch.push(Record {
                    ip: ip.clone(),
                    first: stamp(visitor.first),
                    last: stamp(visitor.last),
                    strike: stamp(visitor.strike),
                    clean: i64::from(std::mem::take(&mut visitor.delta)),
                    slots: i64::from(visitor.slots),
                });
                visitor.dirty = false;
                if batch.len() == limit {
                    return batch;
                }
            }
        }
        batch
    }

    fn requeue_metadata(&self, records: &[Record]) {
        // The legacy save RPC adds clean deltas. A lost reply cannot prove the write was rolled back.
        for record in records {
            if let Some(visitor) = self.visitors(&record.ip).get_mut(&record.ip) {
                visitor.dirty = true;
                if let Ok(delta) = u32::try_from(record.clean)
                    && let Some(total) = visitor.delta.checked_add(delta)
                {
                    visitor.delta = total;
                }
            }
        }
    }

    fn merge_records(&self, records: Vec<Record>) {
        let now = now_ms();
        for record in records {
            if record.ip.is_empty() {
                continue;
            }
            let last = millis(record.last).div_euclid(1_000) * 1_000;
            let ip = record.ip.clone();
            let mut visitors = self.visitors(&ip);
            let existed = visitors.contains_key(&ip);
            let visitor = self.entry(&mut visitors, &ip, now);
            let first = millis(record.first).div_euclid(1_000) * 1_000;
            if first > 0 {
                visitor.first = if existed {
                    visitor.first.min(first)
                } else {
                    first
                };
            }
            visitor.last = visitor.last.max(last);
            visitor.strike = visitor
                .strike
                .max(millis(record.strike).div_euclid(1_000) * 1_000);
            visitor.clean = visitor.clean.max(record.clean.clamp(0, 1 << 31) as u32);
            visitor.slots = visitor.slots.max(record.slots.clamp(0, 1 << 15) as u16);
            visitor.last_slot = visitor.last_slot.max(last / SLOT_MS);
        }
    }
}

fn stamp(millis: i64) -> OffsetDateTime {
    if millis == 0 {
        return OffsetDateTime::UNIX_EPOCH
            .replace_year(1)
            .expect("Go zero date");
    }
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(millis) * 1_000_000)
        .expect("visitor timestamp")
}

fn millis(time: OffsetDateTime) -> i64 {
    (time.unix_timestamp_nanos() / 1_000_000) as i64
}

fn format(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).expect("visitor timestamp")
}

fn interval(period: Duration, immediate: bool) -> tokio::time::Interval {
    let start = tokio::time::Instant::now() + if immediate { Duration::ZERO } else { period };
    let mut interval = tokio::time::interval_at(start, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval
}

async fn wait_strike(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}
