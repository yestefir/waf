use std::{
    net::IpAddr,
    sync::{Arc, LazyLock},
    time::Duration,
};

use reqwest::{Method, StatusCode};
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Deserializer, Serialize, de::MapAccess, de::Visitor};
use serde_json::value::RawValue;
use sqlx::{PgConnection, PgPool, types::Json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::watch;

use super::{AtomicU64, Lists, Relaxed};
use crate::postgres::Database;

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Config {
    pub(super) enabled: bool,
    interval_seconds: u64,
    batch_size: i64,
    ban_weight: i32,
    offender_weight: i32,
    offender_window_hours: i32,
    offender_min_events: i64,
    offender_min_days: i64,
    offender_scan_seconds: i32,
    offender_resend_hours: i32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_seconds: 30,
            batch_size: 500,
            ban_weight: 40,
            offender_weight: 30,
            offender_window_hours: 168,
            offender_min_events: 200,
            offender_min_days: 2,
            offender_scan_seconds: 600,
            offender_resend_hours: 24,
        }
    }
}

impl Config {
    pub(super) fn validate(&self) -> Result<(), &'static str> {
        if self.enabled
            && (!(1..=86400).contains(&self.interval_seconds)
                || !(1..=1000).contains(&self.batch_size)
                || !(1..=100).contains(&self.ban_weight)
                || !(0..=100).contains(&self.offender_weight)
                || !(1..=8760).contains(&self.offender_window_hours)
                || self.offender_min_events < 1
                || self.offender_min_days < 1
                || !(60..=86400).contains(&self.offender_scan_seconds)
                || !(1..=8760).contains(&self.offender_resend_hours))
        {
            return Err("invalid ip_share.push settings");
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Status {
    last_ok: AtomicU64,
    last_error: AtomicU64,
    failures: AtomicU64,
}

impl Status {
    pub(super) fn json(&self, enabled: bool) -> serde_json::Value {
        serde_json::json!({
            "enabled": enabled,
            "last_ok": self.last_ok.load(Relaxed),
            "last_error": self.last_error.load(Relaxed),
            "failures": self.failures.load(Relaxed)
        })
    }

    pub(super) fn module_json(&self) -> serde_json::Value {
        serde_json::json!({
            "last_ok": self.last_ok.load(Relaxed),
            "last_error": self.last_error.load(Relaxed),
            "failures": self.failures.load(Relaxed)
        })
    }

    pub(super) fn record(&self, result: Result<(), Box<dyn std::error::Error + Send + Sync>>) {
        let now = OffsetDateTime::now_utc().unix_timestamp() as u64;
        if result.is_ok() {
            self.last_ok.store(now, Relaxed);
        } else {
            self.last_error.store(now, Relaxed);
            self.failures.fetch_add(1, Relaxed);
        }
    }
}

#[derive(Clone, Serialize)]
pub(super) struct Entry {
    pub ip: String,
    pub kind: String,
    pub weight: isize,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(rename = "observedAt", with = "time::serde::rfc3339")]
    pub observed_at: OffsetDateTime,
}

impl Default for Entry {
    fn default() -> Self {
        Self {
            ip: String::new(),
            kind: String::new(),
            weight: 0,
            reason: String::new(),
            observed_at: OffsetDateTime::from_unix_timestamp_nanos(-62_135_596_800_000_000_000)
                .expect("valid Go zero timestamp"),
        }
    }
}

impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut entry = Self::default();
        for (key, raw) in RawFields::deserialize(deserializer)?.0 {
            if waf::module::go_json_field_eq(&key, "ip") {
                decode_scalar::<D::Error, _>(&raw, &mut entry.ip)?;
            } else if waf::module::go_json_field_eq(&key, "kind") {
                decode_scalar::<D::Error, _>(&raw, &mut entry.kind)?;
            } else if waf::module::go_json_field_eq(&key, "weight") {
                decode_scalar::<D::Error, _>(&raw, &mut entry.weight)?;
            } else if waf::module::go_json_field_eq(&key, "reason") {
                decode_scalar::<D::Error, _>(&raw, &mut entry.reason)?;
            } else if waf::module::go_json_field_eq(&key, "observedAt")
                && raw.get().trim() != "null"
            {
                let value: String =
                    serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?;
                entry.observed_at =
                    OffsetDateTime::parse(&value, &Rfc3339).map_err(serde::de::Error::custom)?;
            }
        }
        Ok(entry)
    }
}

#[derive(Default)]
pub(super) struct ReportState {
    pub last_seq: Option<i64>,
}

#[derive(Default)]
pub(super) struct ReportResult {
    pub(super) status: String,
    pub(super) accepted: isize,
    pub(super) rejected: isize,
    _last_seq: i64,
}

#[derive(Default)]
pub(super) struct SequenceGap {
    pub expected_seq: i64,
}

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
                formatter.write_str("an object")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(RawFields(Vec::new()))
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

        deserializer.deserialize_any(FieldsVisitor)
    }
}

fn decode_scalar<E, T>(raw: &RawValue, value: &mut T) -> Result<(), E>
where
    E: serde::de::Error,
    T: for<'a> Deserialize<'a>,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

impl<'de> Deserialize<'de> for ReportState {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut state = Self::default();
        for (key, raw) in RawFields::deserialize(deserializer)?.0 {
            if waf::module::go_json_field_eq(&key, "lastSeq") {
                state.last_seq = if raw.get().trim() == "null" {
                    None
                } else {
                    Some(serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)?)
                };
            }
        }
        Ok(state)
    }
}

impl<'de> Deserialize<'de> for ReportResult {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut result = Self::default();
        for (key, raw) in RawFields::deserialize(deserializer)?.0 {
            if waf::module::go_json_field_eq(&key, "status") {
                decode_scalar::<D::Error, _>(&raw, &mut result.status)?;
            } else if waf::module::go_json_field_eq(&key, "accepted") {
                decode_scalar::<D::Error, _>(&raw, &mut result.accepted)?;
            } else if waf::module::go_json_field_eq(&key, "rejected") {
                decode_scalar::<D::Error, _>(&raw, &mut result.rejected)?;
            } else if waf::module::go_json_field_eq(&key, "lastSeq") {
                decode_scalar::<D::Error, _>(&raw, &mut result._last_seq)?;
            }
        }
        Ok(result)
    }
}

impl<'de> Deserialize<'de> for SequenceGap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut gap = Self::default();
        for (key, raw) in RawFields::deserialize(deserializer)?.0 {
            if waf::module::go_json_field_eq(&key, "expectedSeq") {
                decode_scalar::<D::Error, _>(&raw, &mut gap.expected_seq)?;
            }
        }
        Ok(gap)
    }
}

pub(super) fn decode_service_struct<T>(body: &[u8]) -> Result<T, serde_json::Error>
where
    T: serde::de::DeserializeOwned + Default,
{
    let raw: Box<serde_json::value::RawValue> = serde_json::from_slice(body)?;
    if raw.get().trim() == "null" {
        Ok(T::default())
    } else {
        serde_json::from_str(raw.get())
    }
}

#[derive(Serialize)]
struct Batch<'a> {
    seq: i64,
    entries: &'a serde_json::Value,
}

type Error = Box<dyn std::error::Error + Send + Sync>;

impl Lists {
    pub fn push_enabled(&self) -> bool {
        self.push.enabled
    }

    pub async fn run_push(
        self: Arc<Self>,
        database: Arc<Database>,
        mut stop: watch::Receiver<bool>,
    ) {
        let mut digest = Context::new(&SHA256);
        digest.update(self.base.as_str().trim_end_matches('/').as_bytes());
        digest.update(b"\0");
        digest.update(self.key.as_bytes());
        let stream = digest.finish();
        let mut ticker = tokio::time::interval(Duration::from_secs(self.push.interval_seconds));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_warning = None;
        loop {
            tokio::select! {
                biased;
                _ = stop.wait_for(|stop| *stop) => return,
                _ = ticker.tick() => {}
            }
            tokio::select! {
                biased;
                _ = stop.wait_for(|stop| *stop) => return,
                result = tokio::time::timeout(Duration::from_secs(120), self.push_tick(&database, stream.as_ref())) => {
                    let result = result.unwrap_or_else(|error| Err(error.into()));
                    if let Err(error) = &result
                        && last_warning.is_none_or(|last: tokio::time::Instant| last.elapsed() >= Duration::from_secs(60))
                    {
                        tracing::warn!(%error, "ip-share: push failed");
                        last_warning = Some(tokio::time::Instant::now());
                    }
                    self.push_status.record(result);
                }
            }
        }
    }

    async fn push_tick(&self, database: &Database, stream: &[u8]) -> Result<(), Error> {
        let pool = database.migrated_pool()?;
        sqlx::query(
            "INSERT INTO waf_rust_ip_share_reports (stream) VALUES ($1) ON CONFLICT DO NOTHING",
        )
        .bind(stream)
        .execute(pool)
        .await?;
        for _ in 0..10 {
            if !self.prepare_batch(pool, stream).await? || !self.send_batch(pool, stream).await? {
                break;
            }
        }
        Ok(())
    }

    async fn prepare_batch(&self, pool: &PgPool, stream: &[u8]) -> Result<bool, Error> {
        let mut tx = pool.begin().await?;
        let Some((mut seq, pending, scan_due)) = sqlx::query_as::<_, (i64, bool, bool)>(
            "SELECT next_seq, pending IS NOT NULL,
                    last_offender_scan IS NULL OR last_offender_scan <= now() - make_interval(secs => $2::int)
             FROM waf_rust_ip_share_reports WHERE stream = $1 FOR UPDATE SKIP LOCKED",
        ).bind(stream).bind(self.push.offender_scan_seconds).fetch_optional(tx.as_mut()).await? else {
            return Ok(false);
        };
        if pending {
            tx.commit().await?;
            return Ok(true);
        }
        let entries = self.collect(tx.as_mut(), stream, scan_due).await?;
        if entries.is_empty() {
            tx.commit().await?;
            return Ok(false);
        }
        if seq == 0 {
            let (status, body) = self
                .response(self.request(Method::GET, "/v1/reports/state"))
                .await?;
            if status != StatusCode::OK {
                return Err("IP report state request rejected".into());
            }
            let state: ReportState = decode_service_struct(&body)?;
            seq = state
                .last_seq
                .unwrap_or(0)
                .checked_add(1)
                .filter(|seq| *seq > 0)
                .ok_or("invalid IP report sequence")?;
        }
        sqlx::query(
            "UPDATE waf_rust_ip_share_reports SET next_seq = $2, pending = $3 WHERE stream = $1",
        )
        .bind(stream)
        .bind(seq)
        .bind(Json(entries))
        .execute(tx.as_mut())
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn send_batch(&self, pool: &PgPool, stream: &[u8]) -> Result<bool, Error> {
        let mut tx = pool.begin().await?;
        let Some((seq, Json(entries))) = sqlx::query_as::<_, (i64, Json<serde_json::Value>)>(
            "SELECT next_seq, pending FROM waf_rust_ip_share_reports
             WHERE stream = $1 AND pending IS NOT NULL FOR UPDATE SKIP LOCKED",
        )
        .bind(stream)
        .fetch_optional(tx.as_mut())
        .await?
        else {
            return Ok(false);
        };
        let body = serde_json::to_vec(&Batch {
            seq,
            entries: &entries,
        })?;
        let (status, body) = self
            .response(
                self.request(Method::POST, "/v1/reports/batches")
                    .header("Content-Type", "application/json")
                    .body(body),
            )
            .await?;
        match status {
            StatusCode::OK => {
                let result: ReportResult = decode_service_struct(&body)?;
                tracing::info!(
                    "ip-share: batch {} {} ({} accepted, {} rejected)",
                    seq,
                    result.status,
                    result.accepted,
                    result.rejected
                );
                let next = seq.checked_add(1).ok_or("IP report sequence exhausted")?;
                sqlx::query("UPDATE waf_rust_ip_share_reports SET next_seq = $2, pending = NULL WHERE stream = $1")
                    .bind(stream).bind(next).execute(tx.as_mut()).await?;
                tx.commit().await?;
                Ok(true)
            }
            StatusCode::CONFLICT => {
                let gap: SequenceGap = decode_service_struct(&body)?;
                if gap.expected_seq <= 0 || gap.expected_seq == seq {
                    return Err("invalid IP report sequence correction".into());
                }
                sqlx::query("UPDATE waf_rust_ip_share_reports SET next_seq = $2 WHERE stream = $1")
                    .bind(stream)
                    .bind(gap.expected_seq)
                    .execute(tx.as_mut())
                    .await?;
                tx.commit().await?;
                Err("IP report sequence corrected for retry".into())
            }
            _ => Err("IP report submission rejected".into()),
        }
    }

    async fn collect(
        &self,
        db: &mut PgConnection,
        stream: &[u8],
        scan_due: bool,
    ) -> Result<Vec<Entry>, sqlx::Error> {
        let bans = sqlx::query_as::<_, (String, String, OffsetDateTime)>(
            "SELECT ban.ip, COALESCE(ban.reason, ''), ban.created_at
             FROM waf_ip_bans AS ban LEFT JOIN waf_rust_ip_share_marks AS mark
               ON mark.stream = $1 AND mark.source = 'ban' AND mark.ip = ban.ip
             WHERE (ban.expires_at IS NULL OR ban.expires_at > now())
               AND (mark.marked_at IS NULL OR ban.created_at > mark.marked_at)
             ORDER BY ban.created_at, ban.ip LIMIT $2",
        )
        .bind(stream)
        .bind(self.push.batch_size)
        .fetch_all(&mut *db)
        .await?;
        let mut marks = Vec::new();
        let mut entries = Vec::new();
        for (raw, reason, at) in bans {
            if let Ok(ip) = raw.parse::<IpAddr>() {
                entries.push(Entry {
                    ip: ip.to_canonical().to_string(),
                    kind: "attack".into(),
                    weight: self.push.ban_weight as isize,
                    reason: ban_reason(&reason),
                    observed_at: at,
                });
            }
            marks.push(("ban", raw, at));
        }
        if self.push.offender_weight > 0
            && scan_due
            && entries.len() < self.push.batch_size as usize
        {
            let budget = self.push.batch_size - entries.len() as i64;
            let offenders = sqlx::query_as::<_, (String, Vec<String>, OffsetDateTime)>(
                "SELECT e.ip, array_agg(DISTINCT e.category), now()
                 FROM waf_events AS e
                 WHERE e.ts > now() - make_interval(hours => $2) AND e.ip <> ''
                   AND e.category NOT IN ('reputation', 'test', 'closing', 'ip_share')
                   AND NOT EXISTS (
                       SELECT 1 FROM waf_rust_ip_share_marks AS m
                       WHERE m.stream = $1 AND m.source = 'history' AND m.ip = e.ip
                         AND m.marked_at > now() - make_interval(hours => $5)
                   )
                 GROUP BY e.ip
                 HAVING count(*) >= $3 AND count(DISTINCT date_trunc('day', e.ts)) >= $4
                 ORDER BY count(*) DESC, e.ip LIMIT $6",
            )
            .bind(stream)
            .bind(self.push.offender_window_hours)
            .bind(self.push.offender_min_events)
            .bind(self.push.offender_min_days)
            .bind(self.push.offender_resend_hours)
            .bind(budget)
            .fetch_all(&mut *db)
            .await?;
            if offenders.len() < budget as usize {
                sqlx::query("UPDATE waf_rust_ip_share_reports SET last_offender_scan = now() WHERE stream = $1")
                    .bind(stream).execute(&mut *db).await?;
            }
            for (raw, categories, at) in offenders {
                if let Ok(ip) = raw.parse::<IpAddr>() {
                    entries.push(Entry {
                        ip: ip.to_canonical().to_string(),
                        kind: "attack".into(),
                        weight: self.push.offender_weight as isize,
                        reason: classify(&categories).into(),
                        observed_at: at,
                    });
                }
                marks.push(("history", raw, at));
            }
        }
        if !marks.is_empty() {
            let (mut sources, mut ips, mut times) = (Vec::new(), Vec::new(), Vec::new());
            for (source, ip, at) in marks {
                sources.push(source);
                ips.push(ip);
                times.push(at);
            }
            sqlx::query(
                "INSERT INTO waf_rust_ip_share_marks (stream, source, ip, marked_at)
                 SELECT $1, m.source, m.ip, m.marked_at
                 FROM unnest($2::text[], $3::text[], $4::timestamptz[]) AS m(source, ip, marked_at)
                 ON CONFLICT (stream, source, ip) DO UPDATE SET marked_at = EXCLUDED.marked_at",
            )
            .bind(stream)
            .bind(sources)
            .bind(ips)
            .bind(times)
            .execute(&mut *db)
            .await?;
        }
        sqlx::query(
            "DELETE FROM waf_rust_ip_share_marks AS m WHERE m.stream = $1 AND (
                (m.source = 'history' AND m.marked_at < now() - make_interval(hours => $2))
                OR (m.source = 'ban' AND NOT EXISTS (SELECT 1 FROM waf_ip_bans AS b
                    WHERE b.ip = m.ip AND (b.expires_at IS NULL OR b.expires_at > now())))
             )",
        )
        .bind(stream)
        .bind(self.push.offender_resend_hours * 2)
        .execute(db)
        .await?;
        Ok(entries)
    }
}

pub(super) fn ban_reason(reason: &str) -> String {
    static UNSAFE: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new("[^a-z0-9:_.-]+").expect("valid report pattern"));
    let reason = format!("waf:{}", reason.to_lowercase());
    let sanitized = UNSAFE.replace_all(&reason, "-");
    let sanitized = sanitized.trim_matches('-');
    sanitized[..sanitized.len().min(64)].into()
}

pub(super) fn classify(categories: &[String]) -> &'static str {
    let mut scraper = false;
    for category in categories {
        match category.as_str() {
            "reconnaissance"
            | "path_shield"
            | "path_traversal"
            | "ssrf"
            | "sql_injection"
            | "sqli"
            | "command_injection"
            | "template_injection"
            | "prototype_pollution"
            | "deserialization"
            | "header_injection"
            | "xss" => return "waf:scanner",
            "rate_limit" | "limit" | "reader_shield" | "bad_user_agent" | "crawler" | "bot" => {
                scraper = true
            }
            _ => {}
        }
    }
    if scraper {
        "waf:scraper"
    } else {
        "waf:dirty-history"
    }
}
