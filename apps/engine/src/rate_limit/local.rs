use super::*;

impl BanBook {
    pub(super) fn record(
        &mut self,
        key: String,
        site: &str,
        ip: IpAddr,
        profile: &str,
        violation: Violation,
    ) {
        let now = Instant::now();
        if self
            .swept
            .is_none_or(|at| now.duration_since(at) >= Duration::from_secs(1))
        {
            self.prune(now);
        }
        if self.bans.len() >= 10_000 && !self.bans.contains_key(&key) {
            return;
        }
        if violation.banned
            && self
                .bans
                .get(&key)
                .is_some_and(|(until, ban)| *until > now && ban.level == violation.level)
        {
            return;
        }
        let Some(expires) = now.checked_add(violation.remaining) else {
            return;
        };
        let Some(until) = time::Duration::try_from(violation.remaining)
            .ok()
            .and_then(|remaining| OffsetDateTime::now_utc().checked_add(remaining))
            .and_then(|until| until.format(&Rfc3339).ok())
        else {
            return;
        };
        self.bans.insert(
            key,
            (
                expires,
                ActiveBan {
                    site: site.into(),
                    ip,
                    profile: profile.into(),
                    until,
                    level: violation.level,
                },
            ),
        );
    }

    pub(super) fn prune(&mut self, now: Instant) {
        self.bans.retain(|_, (until, _)| *until > now);
        self.swept = Some(now);
    }

    pub(super) fn active(&mut self, now: Instant) -> Vec<(Instant, ActiveBan)> {
        self.prune(now);
        self.bans.values().cloned().collect()
    }
}

impl Limiter {
    pub(super) fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| {
                Mutex::new(Buckets {
                    entries: HashMap::new(),
                    last_sweep: Instant::now(),
                })
            }),
            hash: RandomState::new(),
        }
    }

    pub(super) fn shard(&self, key: &str) -> &Mutex<Buckets> {
        &self.shards[(self.hash.hash_one(key) % self.shards.len() as u64) as usize]
    }

    pub(super) fn decide_at(&self, key: &str, quota: Quota, now: Instant) -> Option<Violation> {
        let mut buckets = self.shard(key).lock().expect("rate limiter mutex poisoned");
        if now.saturating_duration_since(buckets.last_sweep) >= Duration::from_secs(60) {
            buckets.entries.retain(|_, bucket| {
                let idle = now.saturating_duration_since(bucket.updated);
                idle < Duration::from_secs(600)
                    || bucket.blocked_until.is_some_and(|until| now < until)
                    || bucket.last_strike.is_some_and(|then| {
                        now.saturating_duration_since(then).as_secs() < bucket.quota.window
                    })
                    || bucket.tokens + idle.as_secs_f64() * bucket.quota.rate < bucket.quota.burst
            });
            buckets.last_sweep = now;
        }
        let map = &mut buckets.entries;
        if map.len() >= 200_000 / self.shards.len() && !map.contains_key(key) {
            return Some(Violation {
                retry_after: 1,
                level: 0,
                banned: false,
                remaining: Duration::ZERO,
            });
        }
        let bucket = map.entry(key.to_owned()).or_insert(Bucket {
            tokens: quota.burst,
            updated: now,
            blocked_until: None,
            last_strike: None,
            level: 0,
            quota,
        });
        let now = now.max(bucket.updated);
        if let Some(until) = bucket.blocked_until.filter(|until| now < *until) {
            return Some(Violation {
                retry_after: round_up(until.saturating_duration_since(now)),
                level: bucket.level,
                banned: true,
                remaining: until.saturating_duration_since(now),
            });
        }
        bucket.blocked_until = None;
        let elapsed = now.saturating_duration_since(bucket.updated);
        bucket.tokens = (bucket.tokens + elapsed.as_secs_f64() * quota.rate).min(quota.burst);
        bucket.updated = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            return None;
        }
        if bucket
            .last_strike
            .is_none_or(|then| now.saturating_duration_since(then).as_secs() >= quota.window)
        {
            bucket.level = 0;
        }
        bucket.level = bucket.level.saturating_add(1);
        bucket.last_strike = Some(now);
        let duration = quota
            .ban
            .saturating_mul(1 << (bucket.level - 1).min(20))
            .min(quota.max_ban);
        bucket.blocked_until = now.checked_add(Duration::from_secs(duration));
        Some(Violation {
            retry_after: duration.max(1),
            level: bucket.level,
            banned: false,
            remaining: Duration::from_secs(duration),
        })
    }

    pub(super) fn sync_ban(&self, key: &str, violation: Violation, now: Instant) {
        let mut buckets = self.shard(key).lock().expect("rate limiter mutex poisoned");
        if let Some(bucket) = buckets.entries.get_mut(key)
            && let Some(until) = now.checked_add(violation.remaining)
            && bucket.blocked_until.is_none_or(|current| current < until)
        {
            bucket.blocked_until = Some(until);
            bucket.level = violation.level;
            bucket.last_strike = Some(now);
        }
    }
}

pub(super) fn round_up(duration: Duration) -> u64 {
    duration.as_secs() + u64::from(duration.subsec_nanos() != 0)
}
