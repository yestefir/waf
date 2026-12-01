use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::now_ms;
use crate::visitors::{KnownPolicy, SLOT_MS};

mod config;
use config::*;
mod controller;
mod monitor;

mod persistence;
pub(crate) mod rpc;

const BUCKET_NS: i64 = 5_000_000_000;
const NS_PER_SECOND: i64 = 1_000_000_000;
const NS_PER_MILLISECOND: i64 = 1_000_000;
const MAX_OFFENDERS: usize = 1_024;
const MAX_MONITORS: usize = 1_024;
const MAX_SITE_BYTES: usize = 253;
const MAX_WINDOW_SECONDS: i64 = 3_600;
const DIRTY_DELTA: u32 = 64;
const WARMUP: u64 = 12;
const LABELS: [&str; 4] = ["normal", "elevated", "attack", "severe"];

pub(super) fn now_ns() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp_nanos() as i64
}

#[derive(Clone, Deserialize)]
#[serde(default)]
pub(super) struct Config {
    pub enabled: bool,
    window_seconds: i64,
    cooldown_seconds: i64,
    eval_interval_ms: i64,
    #[serde(deserialize_with = "blocked_thresholds")]
    blocked_thresholds: [u64; 3],
    #[serde(deserialize_with = "offender_thresholds")]
    offender_thresholds: [usize; 3],
    blocked_ratio: [f64; 3],
    rps_multipliers: [f64; 3],
    min_baseline_rps: f64,
    #[serde(deserialize_with = "difficulties")]
    difficulties: [u32; 3],
    exempt_known: bool,
    exempt_known_static: bool,
    known_min_age_seconds: i64,
    known_min_requests: u32,
    known_min_slots: u16,
    known_active_seconds: i64,
    strike_ttl_seconds: i64,
    max_known_visitors: i64,
}

#[derive(Clone, Copy)]
pub(crate) enum Observation {
    Clean,
    Blocked,
    Challenged,
}

pub(super) struct Controller {
    config: Config,
    monitors: RwLock<BTreeMap<String, Arc<Monitor>>>,
    visitors: [Mutex<HashMap<String, Visitor>>; 64],
    persistence: bool,
}

pub(crate) struct Decision {
    pub required: bool,
    pub floor: u32,
    pub risk_base: u32,
    pub may_exempt: bool,
    pub attack_start: i64,
    pub strike_ttl_ms: i64,
}

#[derive(Default)]
struct Visitor {
    first: i64,
    last: i64,
    strike: i64,
    clean: u32,
    slots: u16,
    last_slot: i64,
    dirty: bool,
    delta: u32,
}

#[derive(Default)]
struct Bucket {
    epoch: AtomicI64,
    total: AtomicU64,
    blocked: AtomicU64,
}

#[derive(Default)]
struct Window {
    total: u64,
    blocked: u64,
    offenders: usize,
    rps: f64,
}

struct Monitor {
    buckets: Vec<Bucket>,
    state: Mutex<MonitorState>,
    next_eval: AtomicI64,
    started: Instant,
}

struct MonitorState {
    offenders: Vec<HashSet<String>>,
    last_high: Instant,
    attack_start: i64,
    gear: usize,
    baseline: f64,
    evals: u64,
    escalations: u64,
    reason: String,
    window: Window,
}

#[derive(Serialize)]
struct Status<'a> {
    site: &'a str,
    level: &'static str,
    level_num: usize,
    difficulty_floor: u32,
    window_requests: u64,
    window_blocked: u64,
    window_offenders: usize,
    rps: f64,
    baseline_rps: f64,
    #[serde(skip_serializing_if = "is_zero")]
    attack_since_unix: i64,
    escalations_total: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    last_reason: String,
}

fn is_zero(value: &i64) -> bool {
    *value == 0
}

#[cfg(test)]
mod tests;
