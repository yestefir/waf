use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Deserializer, de};

use super::Result;
use crate::module::valid_id;

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub modules_dir: PathBuf,
    pub enabled: Vec<String>,
    pub disabled: Vec<String>,
    pub process: ProcessConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            modules_dir: "modules".into(),
            enabled: Vec::new(),
            disabled: Vec::new(),
            process: ProcessConfig::default(),
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProcessConfig {
    #[serde(deserialize_with = "duration")]
    pub startup_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub shutdown_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub health_interval: Duration,
    pub restart_limit: usize,
    #[serde(deserialize_with = "duration")]
    pub restart_backoff: Duration,
}

impl Default for ProcessConfig {
    fn default() -> Self {
        Self {
            startup_timeout: Duration::from_secs(15),
            shutdown_timeout: Duration::from_secs(5),
            health_interval: Duration::from_secs(1),
            restart_limit: 3,
            restart_backoff: Duration::from_secs(1),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let path = std::path::absolute(path)?;
        let mut config: Self = serde_yaml::from_slice(&std::fs::read(&path)?)?;
        config.validate()?;
        config.modules_dir = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(config.modules_dir);
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.modules_dir.as_os_str().is_empty()
            || [
                self.process.startup_timeout,
                self.process.shutdown_timeout,
                self.process.health_interval,
                self.process.restart_backoff,
            ]
            .iter()
            .any(|timeout| {
                timeout.is_zero() || tokio::time::Instant::now().checked_add(*timeout).is_none()
            })
        {
            return Err("invalid core process configuration".into());
        }
        let mut seen = BTreeSet::new();
        for id in self.enabled.iter().chain(&self.disabled) {
            if !valid_id(id) || !seen.insert(id) {
                return Err(format!(
                    "invalid, repeated, or both enabled and disabled module {id:?}"
                )
                .into());
            }
        }
        Ok(())
    }
}

fn duration<'de, D: Deserializer<'de>>(source: D) -> std::result::Result<Duration, D::Error> {
    let source = String::deserialize(source)?;
    parse_duration(&source)
        .ok_or_else(|| de::Error::custom("expected a positive Go duration such as 500ms or 1m30s"))
}

pub fn parse_duration(input: &str) -> Option<Duration> {
    let duration = parse_duration_allow_zero_inner(input)?;
    (!duration.is_zero()).then_some(duration)
}

pub fn parse_duration_allow_zero(input: &str) -> Option<Duration> {
    parse_duration_allow_zero_inner(input)
}

fn parse_duration_allow_zero_inner(input: &str) -> Option<Duration> {
    if let Some(rest) = input.strip_prefix('-') {
        if rest.starts_with(['-', '+']) {
            return None;
        }
        let duration = parse_duration_allow_zero_inner(rest)?;
        return duration.is_zero().then_some(Duration::ZERO);
    }
    let mut rest = input.strip_prefix('+').unwrap_or(input);
    if rest == "0" {
        return Some(Duration::ZERO);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total = 0_u64;
    let is_number = |ch: char| ch.is_ascii_digit() || ch == '.';
    while !rest.is_empty() {
        let unit = rest.find(|ch| !is_number(ch))?;
        let (value, suffix) = rest.split_at(unit);
        let next = suffix.find(is_number).unwrap_or(suffix.len());
        let (suffix, remainder) = suffix.split_at(next);
        let scale = match suffix {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return None,
        };
        let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
        if whole.is_empty() && fraction.is_empty() {
            return None;
        }
        let whole = if whole.is_empty() {
            0
        } else {
            whole.parse::<u64>().ok()?
        };
        let fraction = fraction.bytes().rev().try_fold(0, |carry, digit| {
            digit
                .is_ascii_digit()
                .then(|| (u64::from(digit - b'0') * scale + carry) / 10)
        })?;
        total = total
            .checked_add(whole.checked_mul(scale)?)?
            .checked_add(fraction)?;
        rest = remainder;
    }
    (total <= i64::MAX as u64).then(|| Duration::from_nanos(total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_go_durations_without_rounding_subnanosecond_values_up() {
        assert_eq!(
            parse_duration("1m30.25s"),
            Some(Duration::from_millis(90_250))
        );
        assert_eq!(
            parse_duration("+.5s3µs"),
            Some(Duration::from_micros(500_003))
        );
        assert_eq!(parse_duration("0.9ns1ns"), Some(Duration::from_nanos(1)));
        for value in ["0", "0.6ns", "-1s", "1..2ms", "1 s", "999999999999h"] {
            assert!(parse_duration(value).is_none(), "{value}");
        }
    }
}
