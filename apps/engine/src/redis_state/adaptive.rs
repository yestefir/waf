use super::*;

impl Store {
    pub async fn adaptive_observe_with_context(
        &self,
        key: &str,
        epoch: i64,
        window_buckets: i64,
        blocked: bool,
        client_ip: Option<&str>,
        context: &CallContext,
    ) -> Result<(u64, u64, u64), Error> {
        let fingerprint = adaptive_fingerprint(client_ip)?;
        self.adaptive_window(
            key,
            epoch,
            window_buckets,
            Some(blocked),
            fingerprint.as_deref(),
            Some(context),
        )
        .await
    }

    pub async fn adaptive_snapshot_with_context(
        &self,
        key: &str,
        epoch: i64,
        window_buckets: i64,
        context: &CallContext,
    ) -> Result<(u64, u64, u64), Error> {
        self.adaptive_window(key, epoch, window_buckets, None, None, Some(context))
            .await
    }

    pub async fn adaptive_evaluate_with_context(
        &self,
        key: &str,
        epoch: i64,
        window_buckets: i64,
        cooldown_seconds: i64,
        blocked_thresholds: [u64; 3],
        offender_thresholds: [usize; 3],
        blocked_ratio: [f64; 3],
        rps_multipliers: [f64; 3],
        min_baseline_rps: f64,
        context: &CallContext,
    ) -> Result<(u64, u64, u64, f64, f64, u64, i64, u64), Error> {
        if !(1..=721).contains(&window_buckets)
            || epoch < 0
            || !(1..=2_592_000).contains(&cooldown_seconds)
            || blocked_thresholds.contains(&0)
            || blocked_thresholds
                .iter()
                .any(|value| *value > i64::MAX as u64)
            || offender_thresholds.contains(&0)
            || offender_thresholds
                .iter()
                .any(|value| *value > i64::MAX as usize)
            || blocked_ratio
                .iter()
                .any(|ratio| !ratio.is_finite() || !(f64::MIN_POSITIVE..=1.0).contains(ratio))
            || rps_multipliers
                .iter()
                .any(|multiplier| !multiplier.is_finite() || *multiplier <= 0.0)
            || !min_baseline_rps.is_finite()
            || min_baseline_rps <= 0.0
        {
            return Err(Error::Invalid("invalid adaptive evaluation parameters"));
        }
        let offender_thresholds = [
            i64::try_from(offender_thresholds[0])
                .map_err(|_| Error::Invalid("invalid adaptive evaluation parameters"))?,
            i64::try_from(offender_thresholds[1])
                .map_err(|_| Error::Invalid("invalid adaptive evaluation parameters"))?,
            i64::try_from(offender_thresholds[2])
                .map_err(|_| Error::Invalid("invalid adaptive evaluation parameters"))?,
        ];
        let ttl_ms = window_buckets
            .checked_mul(5_000)
            .and_then(|ttl| ttl.checked_add(15_000))
            .ok_or(Error::Invalid("invalid adaptive Redis window"))?;
        let mut call = self.state.adaptive_evaluate.prepare_invoke();
        call.key(self.key(&format!("adaptive:v1:{key}"))?)
            .arg(epoch)
            .arg(window_buckets)
            .arg(cooldown_seconds)
            .arg(blocked_thresholds[0] as i64)
            .arg(blocked_thresholds[1] as i64)
            .arg(blocked_thresholds[2] as i64)
            .arg(offender_thresholds[0])
            .arg(offender_thresholds[1])
            .arg(offender_thresholds[2])
            .arg(blocked_ratio[0])
            .arg(blocked_ratio[1])
            .arg(blocked_ratio[2])
            .arg(rps_multipliers[0])
            .arg(rps_multipliers[1])
            .arg(rps_multipliers[2])
            .arg(min_baseline_rps)
            .arg(ttl_ms);
        self.invoke_with_context(&call, Some(context)).await
    }

    pub(super) async fn adaptive_window(
        &self,
        key: &str,
        epoch: i64,
        window_buckets: i64,
        blocked: Option<bool>,
        fingerprint: Option<&str>,
        context: Option<&CallContext>,
    ) -> Result<(u64, u64, u64), Error> {
        if !(1..=721).contains(&window_buckets) || epoch < 0 {
            return Err(Error::Invalid("invalid adaptive Redis window"));
        }
        let ttl_ms = window_buckets
            .checked_mul(5_000)
            .and_then(|ttl| ttl.checked_add(15_000))
            .ok_or(Error::Invalid("invalid adaptive Redis window"))?;
        let mut call = self.state.adaptive_window.prepare_invoke();
        call.key(self.key(&format!("adaptive:v1:{key}"))?)
            .arg(epoch)
            .arg(window_buckets)
            .arg(blocked.map_or(-1, i64::from))
            .arg(ttl_ms);
        call.arg(fingerprint.unwrap_or_default());
        let (total, blocked, offenders): (i64, i64, i64) =
            self.invoke_with_context(&call, context).await?;
        Ok((
            total.max(0) as u64,
            blocked.max(0) as u64,
            offenders.max(0) as u64,
        ))
    }

    pub async fn take_crawler_quota(
        &self,
        key: &str,
        rate: f64,
        burst: u32,
    ) -> Result<bool, Error> {
        let mut call = self.state.rate_limit.prepare_invoke();
        call.key(self.key(&format!("crawler:quota:v1:{key}"))?)
            .key(self.key(&format!("crawler:quota:strikes:v1:{key}"))?)
            .arg("decide")
            .arg(rate)
            .arg(burst)
            .arg(30_000)
            .arg(30_000)
            .arg(30_000)
            .arg(60_000);
        let (retry, _, _, _): (u64, u64, bool, u64) = self.invoke(&call).await?;
        Ok(retry == 0)
    }

    pub async fn take_quota_with_context(
        &self,
        key: &str,
        rate: f64,
        burst: f64,
        ban_seconds: u64,
        operation_id: &str,
        context: &CallContext,
    ) -> Result<(bool, u64), Error> {
        if !rate.is_finite()
            || rate <= 0.0
            || !burst.is_finite()
            || burst < 1.0
            || burst.ceil() >= i64::MAX as f64
            || !(1..=86_400).contains(&ban_seconds)
            || operation_id.len() != 32
            || !operation_id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(Error::Invalid("invalid Redis quota"));
        }
        let window_ms = (burst / rate).ceil().max(1.0) * 2000.0;
        if !window_ms.is_finite() || window_ms > MAX_TTL.as_millis() as f64 {
            return Err(Error::Invalid("Redis quota window exceeds maximum TTL"));
        }
        let ttl_ms = (window_ms as u64).max(ban_seconds * 2000);
        let fingerprint_input = format!("{}:{}:{}:{}:{}", key.len(), key, rate, burst, ban_seconds);
        let fingerprint = digest(&SHA256, fingerprint_input.as_bytes());
        let fingerprint = fingerprint
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let mut call = self.state.quota.prepare_invoke();
        call.key(self.key(&format!("quota:v1:{key}"))?)
            .key(self.key(&format!("quota-results:v1:{key}"))?)
            .arg(rate)
            .arg(burst)
            .arg(ban_seconds * 1000)
            .arg(ttl_ms)
            .arg(operation_id)
            .arg(fingerprint)
            .arg(16);
        self.invoke_with_context(&call, Some(context)).await
    }
}

pub(super) fn adaptive_fingerprint(client_ip: Option<&str>) -> Result<Option<String>, Error> {
    let Some(client_ip) = client_ip.filter(|ip| !ip.is_empty()) else {
        return Ok(None);
    };
    let ip = client_ip
        .parse::<std::net::IpAddr>()
        .map_err(|_| Error::Invalid("invalid adaptive client IP"))?
        .to_canonical()
        .to_string();
    let fingerprint = digest(&SHA256, ip.as_bytes());
    let mut encoded = String::with_capacity(64);
    for byte in fingerprint.as_ref() {
        encoded.push(char::from(b"0123456789abcdef"[(byte >> 4) as usize]));
        encoded.push(char::from(b"0123456789abcdef"[(byte & 0x0f) as usize]));
    }
    Ok(Some(encoded))
}
