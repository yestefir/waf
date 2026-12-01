use super::*;

impl SharedLimiter {
    pub(super) fn new(redis: &RedisRateLimit) -> Result<Self, Box<dyn std::error::Error>> {
        const MAX_PENDING: usize = 256;
        if redis.namespace.is_empty()
            || redis.namespace.len() > 64
            || !redis
                .namespace
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            || !(1..=5000).contains(&redis.timeout_ms)
        {
            return Err("invalid Redis rate_limit namespace or timeout_ms".into());
        }
        let deadline = Duration::from_millis(redis.timeout_ms);
        let options = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(deadline))
            .set_response_timeout(Some(deadline))
            .set_concurrency_limit(MAX_PENDING)
            .set_number_of_retries(0);
        let connection = ConnectionManager::new_lazy_with_config(redis.client()?, options)?;
        Ok(Self {
            connection,
            script: redis::Script::new(include_str!("../rate_limit.lua")),
            prefix: format!("{}:rate:v1", redis.namespace),
            deadline,
            pending: Semaphore::new(MAX_PENDING),
            failure: redis.on_failure,
            started: Instant::now(),
            retry_at: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        })
    }

    pub(super) fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    pub(super) fn clear_backoff(&self, observed: u64) {
        if observed > 0
            && self
                .retry_at
                .compare_exchange(observed, 0, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::info!("Redis rate limiter restored");
        }
    }

    pub(super) fn mark_failure(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        if self.failure == RedisFailure::Local
            && self
                .retry_at
                .fetch_max(self.now_ms() + 1000, Ordering::Relaxed)
                == 0
        {
            tracing::warn!("Redis rate limiter switched to local policy");
        }
    }

    pub(super) async fn probe(&self) -> bool {
        let mut call = self.script.prepare_invoke();
        call.key(format!("{}:ready", self.prefix)).arg("probe");
        self.run(&call).await.is_some()
    }

    pub(super) async fn decide(&self, key: &str, quota: Quota) -> Option<Option<Violation>> {
        let ttl_ms = ((quota.burst / quota.rate * 1000.0).ceil() as u64)
            .max(60_000)
            .max(quota.max_ban * 1000);
        let mut call = self.script.prepare_invoke();
        call.key(format!("{}:{key}", self.prefix))
            .key(format!("{}:strikes:{key}", self.prefix))
            .arg("decide")
            .arg(quota.rate)
            .arg(quota.burst)
            .arg(quota.ban * 1000)
            .arg(quota.max_ban * 1000)
            .arg(quota.window * 1000)
            .arg(ttl_ms);
        let (retry_after, level, banned, remaining_ms) = self.run(&call).await?;
        Some((retry_after > 0).then_some(Violation {
            retry_after,
            level,
            banned,
            remaining: Duration::from_millis(remaining_ms),
        }))
    }

    pub(super) async fn run(
        &self,
        call: &redis::ScriptInvocation<'_>,
    ) -> Option<(u64, u64, bool, u64)> {
        let _permit = self.pending.try_acquire().ok()?;
        let mut connection = self.connection.clone();
        match timeout(self.deadline, call.invoke_async(&mut connection)).await {
            Ok(Ok(result)) => Some(result),
            Ok(Err(err)) => {
                tracing::debug!(kind = ?err.kind(), "Redis rate limiter failed");
                None
            }
            Err(_) => None,
        }
    }
}
