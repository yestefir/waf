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

fn blocked_thresholds<'de, D>(deserializer: D) -> Result<[u64; 3], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let defaults = [20, 100, 500];
    let Some(values) = Option::<Vec<i64>>::deserialize(deserializer)? else {
        return Ok(defaults);
    };
    if values.len() != defaults.len() {
        return Ok(defaults);
    }
    Ok(std::array::from_fn(|i| {
        if values[i] > 0 {
            values[i] as u64
        } else {
            defaults[i]
        }
    }))
}

fn offender_thresholds<'de, D>(deserializer: D) -> Result<[usize; 3], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let defaults = [5, 20, 100];
    let Some(values) = Option::<Vec<i64>>::deserialize(deserializer)? else {
        return Ok(defaults);
    };
    if values.len() != defaults.len() {
        return Ok(defaults);
    }
    Ok(std::array::from_fn(|i| {
        if values[i] > 0 {
            values[i] as usize
        } else {
            defaults[i]
        }
    }))
}

fn difficulties<'de, D>(deserializer: D) -> Result<[u32; 3], D::Error>
where
    D: serde::Deserializer<'de>,
{
    let defaults = [9, 13, 17];
    let Some(values) = Option::<Vec<i64>>::deserialize(deserializer)? else {
        return Ok(defaults);
    };
    if values.len() != defaults.len() {
        return Ok(defaults);
    }
    Ok(std::array::from_fn(|i| {
        if values[i] <= 0 {
            defaults[i]
        } else {
            values[i].min(20) as u32
        }
    }))
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            window_seconds: 60,
            cooldown_seconds: 180,
            eval_interval_ms: 100,
            blocked_thresholds: [20, 100, 500],
            offender_thresholds: [5, 20, 100],
            blocked_ratio: [0.10, 0.25, 0.50],
            rps_multipliers: [3.0, 6.0, 12.0],
            min_baseline_rps: 20.0,
            difficulties: [9, 13, 17],
            exempt_known: true,
            exempt_known_static: false,
            known_min_age_seconds: 600,
            known_min_requests: 10,
            known_min_slots: 3,
            known_active_seconds: 72 * 3600,
            strike_ttl_seconds: 6 * 3600,
            max_known_visitors: 300_000,
        }
    }
}

impl Config {
    pub(super) fn normalize(&mut self) {
        let defaults = Self::default();
        if self.window_seconds <= 0 || self.window_ns() <= 0 {
            self.window_seconds = defaults.window_seconds;
        }
        if self.window_seconds > MAX_WINDOW_SECONDS {
            self.window_seconds = defaults.window_seconds;
        }
        if self.cooldown_seconds <= 0 || self.cooldown_ns() <= 0 {
            self.cooldown_seconds = defaults.cooldown_seconds;
        }
        if self.eval_interval_ms <= 0 || self.eval_interval_ns() <= 0 {
            self.eval_interval_ms = defaults.eval_interval_ms;
        }
        if self.min_baseline_rps <= 0.0 {
            self.min_baseline_rps = defaults.min_baseline_rps;
        }
        if self.max_known_visitors <= 0 {
            self.max_known_visitors = defaults.max_known_visitors;
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.window_seconds <= 0
            || self.window_seconds > MAX_WINDOW_SECONDS
            || self.cooldown_seconds <= 0
            || self.eval_interval_ms <= 0
            || self.window_ns() <= 0
            || self.cooldown_ns() <= 0
            || self.eval_interval_ns() <= 0
            || self.blocked_thresholds.contains(&0)
            || self.offender_thresholds.contains(&0)
            || self
                .blocked_ratio
                .iter()
                .any(|ratio| !(f64::MIN_POSITIVE..=1.0).contains(ratio))
            || self
                .rps_multipliers
                .iter()
                .any(|factor| !factor.is_finite() || *factor <= 0.0)
            || self.min_baseline_rps <= 0.0
            || self
                .difficulties
                .iter()
                .any(|bits| !(1..=20).contains(bits))
            || !(1..=2_592_000).contains(&self.known_min_age_seconds)
            || !(1..=2_592_000).contains(&self.known_active_seconds)
            || !(1..=2_592_000).contains(&self.strike_ttl_seconds)
            || self.known_min_requests == 0
            || self.known_min_slots == 0
            || self.max_known_visitors <= 0
        {
            return Err("invalid adaptive challenge settings");
        }
        Ok(())
    }

    fn window_ns(&self) -> i64 {
        self.window_seconds.wrapping_mul(NS_PER_SECOND)
    }

    fn cooldown_ns(&self) -> i64 {
        self.cooldown_seconds.wrapping_mul(NS_PER_SECOND)
    }

    fn eval_interval_ns(&self) -> i64 {
        self.eval_interval_ms.wrapping_mul(NS_PER_MILLISECOND)
    }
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

impl Decision {
    pub fn fixed(required: bool, difficulty: u32) -> Self {
        Self {
            required,
            floor: 0,
            risk_base: difficulty,
            may_exempt: false,
            attack_start: 0,
            strike_ttl_ms: 0,
        }
    }
}

impl Controller {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            monitors: RwLock::default(),
            visitors: std::array::from_fn(|_| Mutex::default()),
            persistence: false,
        }
    }

    fn monitor(&self, site: &str) -> Option<Arc<Monitor>> {
        if site.is_empty() || site.len() > MAX_SITE_BYTES {
            return None;
        }
        let mut monitors = self.monitors.write().expect("adaptive sites");
        if let Some(monitor) = monitors.get(site) {
            return Some(monitor.clone());
        }
        if monitors.len() >= MAX_MONITORS {
            return None;
        }
        let monitor = Arc::new(Monitor::new(now_ns(), &self.config));
        monitors.insert(site.to_owned(), monitor.clone());
        Some(monitor)
    }

    fn visitors(&self, ip: &str) -> std::sync::MutexGuard<'_, HashMap<String, Visitor>> {
        let mut hash = 2_166_136_261u32;
        for byte in ip.bytes() {
            hash ^= u32::from(byte);
            hash = hash.wrapping_mul(16_777_619);
        }
        self.visitors[(hash as usize) % self.visitors.len()]
            .lock()
            .expect("adaptive visitors")
    }

    pub fn observe(&self, site: &str, ip: IpAddr, kind: Observation) {
        self.observe_raw(site, &ip.to_string(), kind);
    }

    pub fn observe_raw(&self, site: &str, ip: &str, kind: Observation) {
        let Some(monitor) = self.monitor(site) else {
            return;
        };
        self.observe_on(
            &monitor,
            (!ip.is_empty()).then(|| ip.to_owned()),
            kind,
            true,
        );
    }

    pub fn observe_shared_raw(&self, site: &str, ip: &str, kind: Observation) {
        let Some(monitor) = self.monitor(site) else {
            return;
        };
        self.observe_on(
            &monitor,
            (!ip.is_empty()).then(|| ip.to_owned()),
            kind,
            false,
        );
    }

    fn observe_on(
        &self,
        monitor: &Monitor,
        ip: Option<String>,
        kind: Observation,
        update_monitor: bool,
    ) {
        let monitor_now = now_ns();
        let blocked = matches!(kind, Observation::Blocked);
        if update_monitor {
            monitor.record(monitor_now, blocked, ip.as_deref(), &self.config);
        }
        if matches!(kind, Observation::Challenged) {
            return;
        }
        let Some(ip) = ip else {
            return;
        };
        let now = now_ms().div_euclid(1_000) * 1_000;
        let mut visitors = self.visitors(&ip);
        let visitor = self.entry(&mut visitors, &ip, now);
        let is_new = visitor.clean == 0 && visitor.slots == 0;
        visitor.last = now;
        if blocked {
            visitor.strike = now;
            visitor.dirty |= self.persistence;
        } else {
            visitor.clean = visitor.clean.saturating_add(1).min(1 << 31);
            if self.persistence {
                visitor.delta = visitor.delta.wrapping_add(1);
            }
            let slot = now / SLOT_MS;
            if slot != visitor.last_slot || visitor.slots == 0 {
                visitor.slots = visitor.slots.saturating_add(1).min(1 << 15);
                visitor.last_slot = slot;
                visitor.dirty |= self.persistence;
            }
            if self.persistence && (is_new || visitor.delta >= DIRTY_DELTA) {
                visitor.dirty = true;
            }
        }
    }

    fn entry<'a>(
        &self,
        visitors: &'a mut HashMap<String, Visitor>,
        ip: &str,
        now: i64,
    ) -> &'a mut Visitor {
        if !visitors.contains_key(ip)
            && visitors.len()
                >= (self.config.max_known_visitors as usize).div_ceil(self.visitors.len())
        {
            let stale: Vec<_> = visitors
                .iter()
                .filter(|(_, visitor)| now - visitor.last > 3_600_000 && visitor.clean < 10)
                .take(32)
                .map(|(ip, _)| ip.clone())
                .collect();
            if !stale.is_empty() {
                for victim in stale {
                    visitors.remove(&victim);
                }
            } else {
                let unproven: Vec<_> = visitors
                    .iter()
                    .filter(|(_, visitor)| visitor.clean < 10 || visitor.slots < 2)
                    .take(16)
                    .map(|(ip, _)| ip.clone())
                    .collect();
                if !unproven.is_empty() {
                    for victim in unproven {
                        visitors.remove(&victim);
                    }
                } else if let Some(victim) = visitors.keys().next().cloned() {
                    visitors.remove(&victim);
                }
            }
        }
        visitors.entry(ip.to_owned()).or_insert_with(|| Visitor {
            first: now,
            last_slot: -1,
            ..Visitor::default()
        })
    }

    pub fn decide(&self, site: &str, always: bool, base: u32) -> Decision {
        let now = now_ns();
        let Some(monitor) = self.monitor(site) else {
            return Decision::fixed(always, base);
        };
        monitor.evaluate(now, &self.config);
        self.decision_for(&monitor.state.lock().expect("adaptive site"), always, base)
    }

    pub fn decide_shared(
        &self,
        site: &str,
        always: bool,
        base: u32,
        total: u64,
        blocked: u64,
        offenders: usize,
        rps: f64,
        baseline: f64,
        gear: usize,
        attack_start_seconds: i64,
        escalations: u64,
    ) -> Decision {
        let Some(monitor) = self.monitor(site) else {
            return Decision::fixed(always, base);
        };
        monitor.sync_shared(
            total,
            blocked,
            offenders,
            rps,
            baseline,
            gear,
            attack_start_seconds.saturating_mul(NS_PER_SECOND),
            escalations,
        );
        self.decision_for(&monitor.state.lock().expect("adaptive site"), always, base)
    }

    fn decision_for(&self, monitor: &MonitorState, always: bool, base: u32) -> Decision {
        let gear = monitor.gear;
        let floor = self.config.difficulties[gear.saturating_sub(1)];
        Decision {
            required: always || gear > 0,
            floor: if always || gear > 0 { floor } else { 0 },
            risk_base: if !always && gear > 0 { floor } else { base },
            may_exempt: self.config.exempt_known && (gear > 0 || self.config.exempt_known_static),
            attack_start: monitor.attack_start / 1_000_000,
            strike_ttl_ms: self.config.strike_ttl_seconds * 1_000,
        }
    }

    pub fn known(&self, ip: IpAddr, decision: &Decision) -> bool {
        self.known_key(&ip.to_string(), decision)
    }

    fn known_key(&self, ip: &str, decision: &Decision) -> bool {
        let now = now_ms().div_euclid(1_000) * 1_000;
        let policy = self.known_policy(decision, now);
        self.visitors(ip).get(ip).is_some_and(|visitor| {
            (visitor.strike == 0 || visitor.strike <= now - decision.strike_ttl_ms)
                && visitor.last >= policy.active_after
                && visitor.first <= policy.first_before
                && visitor.clean >= policy.requests
                && visitor.slots >= policy.slots
        })
    }

    pub fn strike(&self, ip: IpAddr) -> i64 {
        let ip = ip.to_string();
        self.visitors(&ip)
            .get(&ip)
            .map_or(0, |visitor| visitor.strike)
    }

    pub fn known_policy(&self, decision: &Decision, now: i64) -> KnownPolicy {
        let now = now.div_euclid(1_000) * 1_000;
        let mut first_before = now - self.config.known_min_age_seconds * 1_000;
        if decision.attack_start != 0 {
            first_before = first_before.min(decision.attack_start.div_euclid(1_000) * 1_000 - 1);
        }
        KnownPolicy {
            first_before,
            active_after: now - self.config.known_active_seconds * 1_000,
            requests: self.config.known_min_requests,
            slots: self.config.known_min_slots,
        }
    }

    pub fn status(&self, store_errors: Option<u64>) -> serde_json::Value {
        let now = now_ns();
        let mut monitors: Vec<_> = self
            .monitors
            .read()
            .expect("adaptive sites")
            .clone()
            .into_iter()
            .collect();
        monitors.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        let sites: Vec<_> = monitors
            .iter()
            .map(|(site, monitor)| {
                monitor.evaluate(now, &self.config);
                let monitor = monitor.state.lock().expect("adaptive site");
                let gear = monitor.gear;
                let baseline = if monitor.evals < WARMUP {
                    self.config.min_baseline_rps.max(monitor.window.rps)
                } else {
                    monitor.baseline
                };
                Status {
                    site,
                    level: LABELS[gear],
                    level_num: gear,
                    difficulty_floor: if gear > 0 {
                        self.config.difficulties[gear - 1]
                    } else {
                        0
                    },
                    window_requests: monitor.window.total,
                    window_blocked: monitor.window.blocked,
                    window_offenders: monitor.window.offenders,
                    rps: monitor.window.rps,
                    baseline_rps: baseline,
                    attack_since_unix: monitor.attack_start / 1_000_000_000,
                    escalations_total: monitor.escalations,
                    last_reason: monitor.reason.clone(),
                }
            })
            .collect();
        let known: usize = self
            .visitors
            .iter()
            .map(|v| v.lock().expect("adaptive visitors").len())
            .sum();
        serde_json::json!({"enabled": true, "store_enabled": store_errors.is_some(), "store_errors_total": store_errors.unwrap_or_default(), "known_visitors_tracked": known, "sites": sites})
    }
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

impl Monitor {
    fn new(now: i64, config: &Config) -> Self {
        let bucket_count = usize::try_from(config.window_ns() / BUCKET_NS + 1).unwrap_or(1);
        let started = Instant::now();
        Self {
            buckets: (0..bucket_count)
                .map(|_| Bucket {
                    epoch: AtomicI64::new(i64::MIN),
                    total: AtomicU64::new(0),
                    blocked: AtomicU64::new(0),
                })
                .collect(),
            state: Mutex::new(MonitorState {
                offenders: (0..bucket_count).map(|_| HashSet::new()).collect(),
                last_high: started,
                attack_start: 0,
                gear: 0,
                baseline: 0.0,
                evals: 0,
                escalations: 0,
                reason: String::new(),
                window: Window::default(),
            }),
            next_eval: AtomicI64::new(now),
            started,
        }
    }

    fn record(&self, now: i64, blocked: bool, offender: Option<&str>, config: &Config) {
        self.record_at(now, Instant::now(), blocked, offender, config);
    }

    fn record_at(
        &self,
        now: i64,
        monotonic: Instant,
        blocked: bool,
        offender: Option<&str>,
        config: &Config,
    ) {
        let epoch = now.div_euclid(BUCKET_NS);
        let index = epoch.rem_euclid(self.buckets.len() as i64) as usize;
        let bucket = &self.buckets[index];
        if bucket.epoch.load(Ordering::SeqCst) != epoch {
            let mut state = self.state.lock().expect("adaptive site");
            if bucket.epoch.load(Ordering::SeqCst) != epoch {
                bucket.total.store(0, Ordering::SeqCst);
                bucket.blocked.store(0, Ordering::SeqCst);
                state.offenders[index].clear();
                bucket.epoch.store(epoch, Ordering::SeqCst);
            }
        }
        bucket.total.fetch_add(1, Ordering::SeqCst);
        if blocked {
            bucket.blocked.fetch_add(1, Ordering::SeqCst);
            if let Some(ip) = offender {
                let mut state = self.state.lock().expect("adaptive site");
                let offenders = &mut state.offenders[index];
                if bucket.epoch.load(Ordering::SeqCst) == epoch
                    && (offenders.contains(ip) || offenders.len() < MAX_OFFENDERS)
                {
                    offenders.insert(ip.to_owned());
                }
            }
        }
        self.evaluate_at(now, monotonic, config);
    }

    fn evaluate(&self, now: i64, config: &Config) {
        self.evaluate_at(now, Instant::now(), config);
    }

    fn claim_shared_evaluation(&self, now: i64, interval: i64) -> bool {
        let due = self.next_eval.load(Ordering::SeqCst);
        due <= now
            && self
                .next_eval
                .compare_exchange(
                    due,
                    now.wrapping_add(interval),
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
    }

    fn retry_shared_evaluation(&self, now: i64) {
        self.next_eval.fetch_min(now, Ordering::SeqCst);
    }

    fn sync_shared(
        &self,
        total: u64,
        blocked: u64,
        offenders: usize,
        rps: f64,
        baseline: f64,
        gear: usize,
        attack_start: i64,
        escalations: u64,
    ) {
        let mut state = self.state.lock().expect("adaptive site");
        state.window = Window {
            total,
            blocked,
            offenders,
            rps,
        };
        state.baseline = baseline;
        state.gear = gear.min(3);
        state.attack_start = attack_start;
        state.escalations = escalations;
        state.reason = if state.gear == 0 {
            String::new()
        } else {
            "shared_adaptive_signal".into()
        };
    }

    fn evaluate_at(&self, now: i64, monotonic: Instant, config: &Config) {
        if now < self.next_eval.load(Ordering::SeqCst) {
            return;
        }
        let mut state = self.state.lock().expect("adaptive site");
        if now < self.next_eval.load(Ordering::SeqCst) {
            return;
        }
        self.next_eval.store(
            now.wrapping_add(config.eval_interval_ns()),
            Ordering::SeqCst,
        );
        state.evaluate(now, monotonic, self.started, &self.buckets, config);
    }
}

impl MonitorState {
    fn evaluate(
        &mut self,
        now: i64,
        monotonic: Instant,
        started: Instant,
        buckets: &[Bucket],
        config: &Config,
    ) {
        let mut window = Window::default();
        let mut offenders = HashSet::new();
        let current_epoch = now.div_euclid(BUCKET_NS);
        let oldest = current_epoch - config.window_ns() / BUCKET_NS + 1;
        for (index, bucket) in buckets.iter().enumerate() {
            let epoch = bucket.epoch.load(Ordering::SeqCst);
            if epoch < oldest || epoch > current_epoch {
                continue;
            }
            window.total += bucket.total.load(Ordering::SeqCst);
            window.blocked += bucket.blocked.load(Ordering::SeqCst);
            offenders.extend(self.offenders[index].iter().cloned());
        }
        window.offenders = offenders.len();
        let elapsed = monotonic
            .saturating_duration_since(started)
            .min(Duration::from_nanos(config.window_ns() as u64))
            .as_secs_f64()
            .max(1.0);
        window.rps = window.total as f64 / elapsed;
        self.evaluate_window(now, monotonic, started, window, config);
    }

    fn evaluate_window(
        &mut self,
        now: i64,
        monotonic: Instant,
        started: Instant,
        window: Window,
        config: &Config,
    ) {
        let ratio = window.blocked as f64 / window.total.max(1) as f64;
        let mut raw = 0;
        let mut reason = String::new();
        for i in 0..3 {
            let candidate = if window.blocked >= config.blocked_thresholds[i]
                && window.offenders >= config.offender_thresholds[i]
            {
                Some(format!(
                    "{} blocked requests from {} IPs in {}",
                    window.blocked,
                    window.offenders,
                    duration_label(config.window_ns())
                ))
            } else if window.blocked >= config.blocked_thresholds[i]
                && ratio >= config.blocked_ratio[i]
            {
                Some(format!(
                    "{:.0}% of requests blocked ({}/{})",
                    ratio * 100.0,
                    window.blocked,
                    window.total
                ))
            } else if self.evals >= WARMUP
                && window.rps
                    >= self.baseline.max(config.min_baseline_rps) * config.rps_multipliers[i]
            {
                let baseline = self.baseline.max(config.min_baseline_rps);
                Some(format!(
                    "traffic {:.0} req/s is {:.1}x the {:.0} req/s baseline",
                    window.rps,
                    window.rps / baseline,
                    baseline
                ))
            } else {
                None
            };
            if i + 1 > raw
                && let Some(candidate) = candidate
            {
                raw = i + 1;
                reason = candidate;
            }
        }
        if raw == 0
            && self.gear == 0
            && monotonic.saturating_duration_since(started)
                >= Duration::from_nanos(config.window_ns() as u64)
        {
            self.baseline = if self.evals == 0 {
                window.rps
            } else {
                self.baseline + 0.001 * (window.rps - self.baseline)
            };
            self.evals += 1;
        }
        self.window = window;
        if raw > self.gear {
            if self.gear == 0 {
                self.attack_start = now;
            }
            self.gear = raw;
            self.last_high = monotonic;
            self.escalations += 1;
            self.reason = reason;
        } else if raw == self.gear && raw > 0 {
            self.last_high = monotonic;
        } else if raw < self.gear
            && monotonic.saturating_duration_since(self.last_high)
                >= Duration::from_nanos(config.cooldown_ns() as u64)
        {
            self.gear -= 1;
            self.last_high = monotonic;
            if self.gear == 0 {
                self.attack_start = 0;
                self.reason.clear();
            }
        }
    }
}

fn duration_label(nanoseconds: i64) -> String {
    let nanoseconds = nanoseconds as u64;
    let seconds = nanoseconds / NS_PER_SECOND as u64;
    let remainder = nanoseconds % NS_PER_SECOND as u64;
    if seconds >= 3_600 {
        let hours = seconds / 3_600;
        let minutes = seconds % 3_600 / 60;
        let seconds = seconds % 60;
        format!("{hours}h{minutes}m{}", seconds_label(seconds, remainder))
    } else if seconds >= 60 {
        let minutes = seconds / 60;
        let seconds = seconds % 60;
        format!("{minutes}m{}", seconds_label(seconds, remainder))
    } else if seconds > 0 {
        seconds_label(seconds, remainder)
    } else if nanoseconds >= NS_PER_MILLISECOND as u64 {
        fractional_label(
            nanoseconds / NS_PER_MILLISECOND as u64,
            nanoseconds % NS_PER_MILLISECOND as u64,
            6,
            "ms",
        )
    } else if nanoseconds >= 1_000 {
        fractional_label(nanoseconds / 1_000, nanoseconds % 1_000, 3, "µs")
    } else {
        format!("{nanoseconds}ns")
    }
}

fn seconds_label(seconds: u64, nanoseconds: u64) -> String {
    if nanoseconds == 0 {
        format!("{seconds}s")
    } else {
        fractional_label(seconds, nanoseconds, 9, "s")
    }
}

fn fractional_label(value: u64, fraction: u64, width: usize, unit: &str) -> String {
    if fraction == 0 {
        return format!("{value}{unit}");
    }
    let mut result = format!("{value}.{fraction:0width$}");
    while result.ends_with('0') {
        result.pop();
    }
    result.push_str(unit);
    result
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
mod tests {
    use super::*;

    #[test]
    fn clean_traffic_can_raise_gear_after_baseline_warmup() {
        let config = Config {
            window_seconds: 5,
            min_baseline_rps: 2.0,
            ..Config::default()
        };
        let monitor = Monitor::new(0, &config);
        let start = monitor.started;
        for now in (0..7_000_000_000).step_by(config.eval_interval_ms as usize * 1_000_000) {
            monitor.evaluate_at(now, start + Duration::from_nanos(now as u64), &config);
        }
        assert!(monitor.state.lock().expect("adaptive site").evals >= WARMUP);
        for _ in 0..120 {
            monitor.record_at(
                7_000_000_000,
                start + Duration::from_secs(7),
                false,
                None,
                &config,
            );
        }
        monitor.evaluate_at(7_100_000_000, start + Duration::from_millis(7_100), &config);
        let state = monitor.state.lock().expect("adaptive site");
        assert_eq!(state.gear, 3);
        assert_eq!(state.window.blocked, 0);
        assert_eq!(
            state.reason,
            "traffic 24 req/s is 12.0x the 2 req/s baseline"
        );
    }
}
