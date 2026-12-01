use super::*;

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

    pub(super) fn monitor(&self, site: &str) -> Option<Arc<Monitor>> {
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

    pub(super) fn visitors(&self, ip: &str) -> std::sync::MutexGuard<'_, HashMap<String, Visitor>> {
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

    pub(super) fn observe_on(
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

    pub(super) fn entry<'a>(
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

    pub(super) fn decision_for(&self, monitor: &MonitorState, always: bool, base: u32) -> Decision {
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

    pub(super) fn known_key(&self, ip: &str, decision: &Decision) -> bool {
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
