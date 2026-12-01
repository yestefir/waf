use super::*;

pub(super) fn blocked_thresholds<'de, D>(deserializer: D) -> Result<[u64; 3], D::Error>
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

pub(super) fn offender_thresholds<'de, D>(deserializer: D) -> Result<[usize; 3], D::Error>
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

pub(super) fn difficulties<'de, D>(deserializer: D) -> Result<[u32; 3], D::Error>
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
    pub(in super::super) fn normalize(&mut self) {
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

    pub(super) fn window_ns(&self) -> i64 {
        self.window_seconds.wrapping_mul(NS_PER_SECOND)
    }

    pub(super) fn cooldown_ns(&self) -> i64 {
        self.cooldown_seconds.wrapping_mul(NS_PER_SECOND)
    }

    pub(super) fn eval_interval_ns(&self) -> i64 {
        self.eval_interval_ms.wrapping_mul(NS_PER_MILLISECOND)
    }
}
