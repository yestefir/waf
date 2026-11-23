use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    updated: Instant,
    blocked_until: Option<Instant>,
}

struct Buckets {
    entries: HashMap<String, Bucket>,
    last_sweep: Instant,
}

pub struct Limiter {
    buckets: Mutex<Buckets>,
    rate: f64,
    burst: f64,
    ban: Duration,
}
impl Limiter {
    pub fn new(rate: f64, burst: u32, ban: Duration) -> Self {
        Self {
            buckets: Mutex::new(Buckets {
                entries: HashMap::new(),
                last_sweep: Instant::now(),
            }),
            rate,
            burst: f64::from(burst),
            ban,
        }
    }
    pub fn allow(&self, key: &str) -> bool {
        let mut buckets = self.buckets.lock().expect("rate limiter mutex poisoned");
        let now = Instant::now();
        if now.duration_since(buckets.last_sweep) >= Duration::from_secs(60) {
            buckets.entries.retain(|_, bucket| {
                let idle = now.duration_since(bucket.updated);
                idle < Duration::from_secs(600)
                    || bucket.blocked_until.is_some_and(|until| now < until)
                    || bucket.tokens + idle.as_secs_f64() * self.rate < self.burst
            });
            buckets.last_sweep = now;
        }
        let map = &mut buckets.entries;
        if map.len() >= 200_000 && !map.contains_key(key) {
            return false;
        }
        let bucket = map.entry(key.to_owned()).or_insert(Bucket {
            tokens: self.burst,
            updated: now,
            blocked_until: None,
        });
        if bucket.blocked_until.is_some_and(|until| now < until) {
            return false;
        }
        bucket.blocked_until = None;
        bucket.tokens = (bucket.tokens
            + now.duration_since(bucket.updated).as_secs_f64() * self.rate)
            .min(self.burst);
        bucket.updated = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            bucket.blocked_until = Some(now + self.ban);
            false
        }
    }
}
