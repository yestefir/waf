use super::*;

impl Monitor {
    pub(super) fn new(now: i64, config: &Config) -> Self {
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

    pub(super) fn record(&self, now: i64, blocked: bool, offender: Option<&str>, config: &Config) {
        self.record_at(now, Instant::now(), blocked, offender, config);
    }

    pub(super) fn record_at(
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

    pub(super) fn evaluate(&self, now: i64, config: &Config) {
        self.evaluate_at(now, Instant::now(), config);
    }

    pub(super) fn claim_shared_evaluation(&self, now: i64, interval: i64) -> bool {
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

    pub(super) fn retry_shared_evaluation(&self, now: i64) {
        self.next_eval.fetch_min(now, Ordering::SeqCst);
    }

    pub(super) fn sync_shared(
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

    pub(super) fn evaluate_at(&self, now: i64, monotonic: Instant, config: &Config) {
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
    pub(super) fn evaluate(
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

    pub(super) fn evaluate_window(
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

pub(super) fn duration_label(nanoseconds: i64) -> String {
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

pub(super) fn seconds_label(seconds: u64, nanoseconds: u64) -> String {
    if nanoseconds == 0 {
        format!("{seconds}s")
    } else {
        fractional_label(seconds, nanoseconds, 9, "s")
    }
}

pub(super) fn fractional_label(value: u64, fraction: u64, width: usize, unit: &str) -> String {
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
