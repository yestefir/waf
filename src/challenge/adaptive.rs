use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    net::IpAddr,
    sync::{Arc, Mutex, RwLock},
};

use serde::{Deserialize, Serialize};

use super::now_ms;
use crate::visitors::{KnownPolicy, SLOT_MS};

mod persistence;
pub(crate) mod rpc;

const BUCKET_MS: i64 = 5_000;
const MAX_OFFENDERS: usize = 1_024;
const DIRTY_DELTA: u32 = 64;
const WARMUP: u64 = 12;
const LABELS: [&str; 4] = ["normal", "elevated", "attack", "severe"];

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
        if self.window_seconds <= 0 {
            self.window_seconds = defaults.window_seconds;
        }
        if self.cooldown_seconds <= 0 {
            self.cooldown_seconds = defaults.cooldown_seconds;
        }
        if self.eval_interval_ms <= 0 {
            self.eval_interval_ms = defaults.eval_interval_ms;
        }
        if self.min_baseline_rps <= 0.0 || !self.min_baseline_rps.is_finite() {
            self.min_baseline_rps = defaults.min_baseline_rps;
        }
        if self.max_known_visitors <= 0 {
            self.max_known_visitors = defaults.max_known_visitors;
        }
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        if self.window_seconds <= 0
            || self.cooldown_seconds <= 0
            || self.eval_interval_ms <= 0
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
            || !self.min_baseline_rps.is_finite()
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
}

#[derive(Clone, Copy)]
pub(crate) enum Observation {
    Clean,
    Blocked,
    Challenged,
}

pub(super) struct Controller {
    config: Config,
    monitors: RwLock<BTreeMap<String, Arc<Mutex<Monitor>>>>,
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

    fn monitor(&self, site: &str) -> Arc<Mutex<Monitor>> {
        let mut monitors = self.monitors.write().expect("adaptive sites");
        monitors
            .entry(site.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(Monitor::new(now_ms()))))
            .clone()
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
        let monitor = self.monitor(site);
        self.observe_on(&monitor, (!ip.is_empty()).then(|| ip.to_owned()), kind);
    }

    fn observe_on(&self, monitor: &Mutex<Monitor>, ip: Option<String>, kind: Observation) {
        let now = now_ms();
        let blocked = matches!(kind, Observation::Blocked);
        let mut monitor = monitor.lock().expect("adaptive site");
        monitor.record(now, blocked, ip.as_deref(), &self.config);
        drop(monitor);
        let now = now.div_euclid(1_000) * 1_000;
        if matches!(kind, Observation::Challenged) {
            return;
        }
        let Some(ip) = ip else {
            return;
        };
        let mut visitors = self.visitors(&ip);
        let visitor = self.entry(&mut visitors, &ip, now);
        let is_new = visitor.clean == 0 && visitor.slots == 0;
        visitor.last = visitor.last.max(now);
        if blocked {
            visitor.strike = visitor.strike.max(now);
            visitor.dirty |= self.persistence;
        } else {
            visitor.clean = visitor.clean.saturating_add(1).min(1 << 31);
            if self.persistence {
                visitor.delta = visitor.delta.saturating_add(1);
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
        let now = now_ms();
        let monitor = self.monitor(site);
        let mut monitor = monitor.lock().expect("adaptive site");
        monitor.evaluate(now, &self.config);
        self.decision_for(&monitor, always, base)
    }

    fn decision_for(&self, monitor: &Monitor, always: bool, base: u32) -> Decision {
        let gear = monitor.gear;
        let floor = self.config.difficulties[gear.saturating_sub(1)];
        Decision {
            required: always || gear > 0,
            floor: if always || gear > 0 { floor } else { 0 },
            risk_base: if !always && gear > 0 { floor } else { base },
            may_exempt: self.config.exempt_known && (gear > 0 || self.config.exempt_known_static),
            attack_start: monitor.attack_start,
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
        let now = now_ms();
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
                let mut monitor = monitor.lock().expect("adaptive site");
                monitor.evaluate(now, &self.config);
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
                    attack_since_unix: monitor.attack_start / 1_000,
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
    epoch: i64,
    total: u64,
    blocked: u64,
    offenders: HashSet<String>,
}

#[derive(Default)]
struct Window {
    total: u64,
    blocked: u64,
    offenders: usize,
    rps: f64,
}

struct Monitor {
    buckets: VecDeque<Bucket>,
    started: i64,
    next_eval: i64,
    last_high: i64,
    attack_start: i64,
    gear: usize,
    baseline: f64,
    evals: u64,
    escalations: u64,
    reason: String,
    window: Window,
}

impl Monitor {
    fn new(now: i64) -> Self {
        Self {
            buckets: VecDeque::new(),
            started: now,
            next_eval: now,
            last_high: now,
            attack_start: 0,
            gear: 0,
            baseline: 0.0,
            evals: 0,
            escalations: 0,
            reason: String::new(),
            window: Window::default(),
        }
    }

    fn record(&mut self, now: i64, blocked: bool, offender: Option<&str>, config: &Config) {
        let epoch = now / BUCKET_MS;
        self.trim(epoch, config);
        if self
            .buckets
            .back()
            .is_none_or(|bucket| bucket.epoch < epoch)
        {
            self.buckets.push_back(Bucket {
                epoch,
                ..Bucket::default()
            });
        }
        let bucket = self.buckets.back_mut().expect("adaptive window bucket");
        bucket.total += 1;
        if blocked {
            bucket.blocked += 1;
            if let Some(ip) = offender
                && bucket.offenders.len() < MAX_OFFENDERS
            {
                bucket.offenders.insert(ip.to_owned());
            }
        }
        self.evaluate(now, config);
    }

    fn trim(&mut self, epoch: i64, config: &Config) {
        let oldest = epoch - config.window_seconds / 5 + 1;
        while self
            .buckets
            .front()
            .is_some_and(|bucket| bucket.epoch < oldest)
        {
            self.buckets.pop_front();
        }
    }

    fn evaluate(&mut self, now: i64, config: &Config) {
        if now < self.next_eval {
            return;
        }
        self.next_eval = now + config.eval_interval_ms;
        self.trim(now / BUCKET_MS, config);
        let mut window = Window::default();
        let mut offenders = HashSet::new();
        for bucket in &self.buckets {
            window.total += bucket.total;
            window.blocked += bucket.blocked;
            offenders.extend(bucket.offenders.iter().cloned());
        }
        window.offenders = offenders.len();
        let elapsed = (now - self.started).clamp(1_000, config.window_seconds * 1_000);
        window.rps = window.total as f64 * 1_000.0 / elapsed as f64;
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
                    duration_label(config.window_seconds)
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
        if raw == 0 && self.gear == 0 && now - self.started >= config.window_seconds * 1_000 {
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
            self.last_high = now;
            self.escalations += 1;
            self.reason = reason;
        } else if raw == self.gear && raw > 0 {
            self.last_high = now;
        } else if raw < self.gear && now - self.last_high >= config.cooldown_seconds * 1_000 {
            self.gear -= 1;
            self.last_high = now;
            if self.gear == 0 {
                self.attack_start = 0;
                self.reason.clear();
            }
        }
    }
}

fn duration_label(seconds: i64) -> String {
    let hours = seconds / 3_600;
    let minutes = seconds % 3_600 / 60;
    let seconds = seconds % 60;
    if hours > 0 {
        format!("{hours}h{minutes}m{seconds}s")
    } else if minutes > 0 {
        format!("{minutes}m{seconds}s")
    } else {
        format!("{seconds}s")
    }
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
        let mut monitor = Monitor::new(0);
        for now in (0..7_000).step_by(config.eval_interval_ms as usize) {
            monitor.evaluate(now, &config);
        }
        assert!(monitor.evals >= WARMUP);
        for _ in 0..120 {
            monitor.record(7_000, false, None, &config);
        }
        monitor.evaluate(7_100, &config);
        assert_eq!(monitor.gear, 3);
        assert_eq!(monitor.window.blocked, 0);
        assert_eq!(monitor.reason, "traffic_above_baseline");
    }
}
