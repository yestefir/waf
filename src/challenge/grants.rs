use std::{cmp::max, collections::HashMap, net::IpAddr, sync::Mutex, time::Duration};

use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tonic::Status;

use super::{Challenge, RiskSignal, hex, now_ms};

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Grant {
    issued: i64,
    expires: i64,
    #[serde(default)]
    risk_at: i64,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
struct TrustState {
    #[serde(
        rename = "Until",
        alias = "until",
        default = "zero_time",
        with = "time::serde::rfc3339"
    )]
    until: OffsetDateTime,
    #[serde(
        rename = "RiskAt",
        alias = "risk_at",
        default = "zero_time",
        with = "time::serde::rfc3339"
    )]
    risk_at: OffsetDateTime,
    #[serde(
        rename = "Expires",
        alias = "expires",
        default = "zero_time",
        with = "time::serde::rfc3339"
    )]
    expires: OffsetDateTime,
    #[serde(rename = "Vouched", alias = "vouched", default)]
    vouched: bool,
}

impl TrustState {
    fn empty() -> Self {
        let zero = from_ms(0);
        Self {
            until: zero,
            risk_at: zero,
            expires: zero,
            vouched: false,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct Vouch {
    #[serde(deserialize_with = "super::default_on_null")]
    old_ip: String,
    #[serde(deserialize_with = "super::default_on_null")]
    new_ip: String,
    #[serde(deserialize_with = "super::default_on_null")]
    ttl_seconds: i64,
}

#[derive(Default)]
pub(super) struct Grants(Mutex<HashMap<IpAddr, Grant>>);

impl Grants {
    pub async fn active(
        &self,
        challenge: &Challenge,
        ip: IpAddr,
        signal: &RiskSignal,
    ) -> Result<bool, Status> {
        if signal.banned {
            return Ok(false);
        }
        let grant = if let Some(store) = &challenge.redis {
            if let Some(state) = read_shared_optional(challenge, ip).await? {
                let now = OffsetDateTime::now_utc();
                let risk_at = millis(state.risk_at);
                return Ok(state.vouched
                    && state.until > now
                    && state.expires > now
                    && (risk_at == 0 || risk_at + challenge.risky_ttl * 1_000 <= now_ms())
                    && risk_at >= signal.risk_at);
            }
            let legacy = store
                .get(&legacy_key(challenge, ip))
                .await
                .map_err(|_| store_unavailable(challenge))?;
            let legacy = legacy
                .as_deref()
                .map(decode_grant)
                .transpose()
                .map_err(|_| store_unavailable(challenge))?;
            return Ok(legacy
                .is_some_and(|grant| grant.expires > now_ms() && grant.issued > signal.risk_at));
        } else {
            self.0.lock().expect("challenge grants").get(&ip).copied()
        };
        let now = now_ms();
        Ok(grant.is_some_and(|grant| {
            grant.expires > now
                && grant.risk_at >= signal.risk_at
                && (grant.risk_at == 0 || grant.risk_at + challenge.risky_ttl * 1_000 <= now)
        }))
    }

    pub async fn issue(&self, challenge: &Challenge, request: Vouch) -> Result<bool, Status> {
        let invalid = || {
            Status::invalid_argument(
                "valid new_ip, optional old_ip and ttl_seconds (1..604800) required",
            )
        };
        let ip = request
            .new_ip
            .parse::<IpAddr>()
            .map_err(|_| invalid())?
            .to_canonical();
        let old = if request.old_ip.is_empty() {
            None
        } else {
            Some(
                request
                    .old_ip
                    .parse::<IpAddr>()
                    .map_err(|_| invalid())?
                    .to_canonical(),
            )
        };
        if !(1..=604800).contains(&request.ttl_seconds) {
            return Err(invalid());
        }
        if old == Some(ip) {
            return Ok(false);
        }
        let now = now_ms();
        let cutoff = now - challenge.risky_ttl * 1_000;
        let mut new_risk_at = 0;
        for address in old.into_iter().chain([ip]) {
            let risk = challenge
                .risk(address, None)
                .await
                .map_err(|_| unavailable())?;
            if risk.banned || risk.cutoff() >= cutoff {
                return Ok(false);
            }
            if address == ip {
                new_risk_at = risk.risk_at;
            }
        }
        let grant = Grant {
            issued: now,
            expires: now + request.ttl_seconds * 1_000,
            risk_at: new_risk_at,
        };
        if let Some(store) = &challenge.redis {
            let key = trust_key(challenge, ip);
            for _ in 0..16 {
                let previous = store
                    .get(&key)
                    .await
                    .map_err(|_| store_unavailable(challenge))?;
                let mut state = previous
                    .as_deref()
                    .map(decode_state)
                    .transpose()
                    .map_err(|_| store_unavailable(challenge))?
                    .unwrap_or_else(TrustState::empty);
                let risk_at = millis(state.risk_at);
                if risk_at > now || (risk_at > 0 && risk_at + challenge.risky_ttl * 1_000 > now) {
                    return Ok(false);
                }
                let until = from_ms(now + request.ttl_seconds * 1_000);
                state.until = until;
                state.risk_at = from_ms(max(risk_at, new_risk_at));
                state.expires = max_time(state.expires, until);
                state.vouched = true;
                let value = serde_json::to_string(&state).map_err(|_| unavailable())?;
                let remaining = max(
                    request.ttl_seconds,
                    state.expires.unix_timestamp() - OffsetDateTime::now_utc().unix_timestamp(),
                );
                if remaining > 30 * 24 * 3600 {
                    return Err(unavailable());
                }
                if store
                    .compare_and_swap(
                        &key,
                        previous.as_deref(),
                        &value,
                        Duration::from_secs(remaining.max(1) as u64),
                    )
                    .await
                    .map_err(|_| store_unavailable(challenge))?
                {
                    return Ok(true);
                }
            }
            return Err(store_unavailable(challenge));
        }
        let mut grants = self.0.lock().expect("challenge grants");
        if grants.len() >= 10_000 && !grants.contains_key(&ip) {
            grants.retain(|_, current| current.expires > now);
            if grants.len() >= 10_000 {
                return Err(Status::resource_exhausted(
                    "challenge grant capacity exhausted",
                ));
            }
        }
        if grants.get(&ip).is_none_or(|current| current.issued <= now) {
            grants.insert(ip, grant);
        }
        Ok(true)
    }
}

pub(super) async fn grant_proof(
    challenge: &Challenge,
    ip: IpAddr,
    token_time: i64,
    ttl_seconds: i64,
) -> Result<bool, ()> {
    let now = now_ms();
    if let Some(store) = &challenge.redis {
        let key = trust_key(challenge, ip);
        for _ in 0..16 {
            let previous = store.get(&key).await.map_err(|_| {
                challenge.record_storage_error();
            })?;
            let mut state = previous
                .as_deref()
                .map(decode_state)
                .transpose()
                .map_err(|_| {
                    challenge.record_storage_error();
                })?
                .unwrap_or_else(TrustState::empty);
            let risk_at = millis(state.risk_at);
            if risk_at > token_time {
                return Ok(false);
            }
            let until = from_ms(now + ttl_seconds * 1_000);
            state.until = until;
            state.risk_at = from_ms(risk_at);
            state.expires = max_time(state.expires, until);
            state.vouched = false;
            let value = serde_json::to_string(&state).map_err(|_| ())?;
            let remaining = max(
                ttl_seconds,
                state.expires.unix_timestamp() - OffsetDateTime::now_utc().unix_timestamp(),
            );
            if remaining > 30 * 24 * 3600 {
                return Err(());
            }
            if store
                .compare_and_swap(
                    &key,
                    previous.as_deref(),
                    &value,
                    Duration::from_secs(remaining.max(1) as u64),
                )
                .await
                .map_err(|_| {
                    challenge.record_storage_error();
                })?
            {
                return Ok(true);
            }
        }
        challenge.record_storage_error();
        return Err(());
    }
    let local = challenge.local.lock().expect("challenge state");
    Ok(!local
        .risk
        .get(&ip)
        .is_some_and(|risk_at| *risk_at > token_time))
}

fn trust_key(challenge: &Challenge, ip: IpAddr) -> String {
    let hash = digest(&SHA256, ip.to_string().as_bytes());
    format!("{}:trust:{}", challenge.prefix, hex(hash.as_ref()))
}

fn legacy_key(challenge: &Challenge, ip: IpAddr) -> String {
    format!("{}:vouch:{ip}", challenge.prefix)
}

pub(super) async fn shared_risk_at(challenge: &Challenge, ip: IpAddr) -> Result<i64, ()> {
    if challenge.redis.is_none() {
        return Ok(0);
    }
    let state = read_shared(challenge, ip).await.map_err(|_| ())?;
    Ok(millis(state.risk_at))
}

pub(super) async fn mark_shared_risk(
    challenge: &Challenge,
    ip: IpAddr,
    now: i64,
    ttl: Duration,
) -> Result<(), ()> {
    let Some(store) = &challenge.redis else {
        return Ok(());
    };
    let key = trust_key(challenge, ip);
    for _ in 0..16 {
        let previous = store.get(&key).await.map_err(|_| ())?;
        let mut state = previous
            .as_deref()
            .map(decode_state)
            .transpose()
            .map_err(|_| ())?
            .unwrap_or_else(TrustState::empty);
        let risk_at = max(millis(state.risk_at), now);
        state.until = from_ms(0);
        state.risk_at = from_ms(risk_at);
        state.expires = max_time(state.expires, from_ms(now + ttl.as_millis() as i64));
        state.vouched = false;
        let value = serde_json::to_string(&state).map_err(|_| ())?;
        let remaining = max(
            ttl.as_secs() as i64,
            state.expires.unix_timestamp() - OffsetDateTime::now_utc().unix_timestamp(),
        );
        if remaining > 30 * 24 * 3600 {
            return Err(());
        }
        if store
            .compare_and_swap(
                &key,
                previous.as_deref(),
                &value,
                Duration::from_secs(remaining.max(1) as u64),
            )
            .await
            .map_err(|_| ())?
        {
            return Ok(());
        }
    }
    Err(())
}

async fn read_shared(challenge: &Challenge, ip: IpAddr) -> Result<TrustState, Status> {
    Ok(read_shared_optional(challenge, ip)
        .await?
        .unwrap_or_else(TrustState::empty))
}

async fn read_shared_optional(
    challenge: &Challenge,
    ip: IpAddr,
) -> Result<Option<TrustState>, Status> {
    let Some(store) = &challenge.redis else {
        return Ok(None);
    };
    store
        .get(&trust_key(challenge, ip))
        .await
        .map_err(|_| store_unavailable(challenge))?
        .as_deref()
        .map(decode_state)
        .transpose()
        .map_err(|_| store_unavailable(challenge))
}

fn decode_state(value: &str) -> Result<TrustState, Status> {
    serde_json::from_str(value).map_err(|_| unavailable())
}

fn decode_grant(value: &str) -> Result<Grant, Status> {
    serde_json::from_str(value).map_err(|_| unavailable())
}

fn from_ms(value: i64) -> OffsetDateTime {
    if value == 0 {
        return zero_time();
    }
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(value) * 1_000_000)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

fn zero_time() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(-62_135_596_800).expect("year 1 timestamp")
}

fn millis(value: OffsetDateTime) -> i64 {
    if value.year() <= 1 {
        0
    } else {
        (value.unix_timestamp_nanos() / 1_000_000) as i64
    }
}

fn max_time(left: OffsetDateTime, right: OffsetDateTime) -> OffsetDateTime {
    if left > right { left } else { right }
}

fn unavailable() -> Status {
    Status::unavailable("challenge address grant unavailable")
}

fn store_unavailable(challenge: &Challenge) -> Status {
    challenge.record_storage_error();
    unavailable()
}
