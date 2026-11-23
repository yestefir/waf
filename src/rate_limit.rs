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
pub struct Limiter {
    buckets: Mutex<HashMap<String, Bucket>>,
    rate: f64,
    burst: f64,
    ban: Duration,
}
impl Limiter {
    pub fn new(rate: f64, burst: u32, ban: Duration) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            rate: rate.max(0.1),
            burst: f64::from(burst.max(1)),
            ban,
        }
    }
    pub fn allow(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut map = self.buckets.lock().expect("rate limiter mutex poisoned");
        if map.len() >= 100_000 {
            map.retain(|_, bucket| now.duration_since(bucket.updated) < Duration::from_secs(600));
        }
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
