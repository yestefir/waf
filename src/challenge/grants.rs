use std::{collections::HashMap, net::IpAddr, sync::Mutex, time::Duration};

use serde::{Deserialize, Serialize};
use tonic::Status;

use super::{Challenge, RiskSignal, now_ms};

#[derive(Clone, Copy, Serialize, Deserialize)]
struct Grant {
    issued: i64,
    expires: i64,
}

#[derive(Deserialize)]
pub(super) struct Vouch {
    #[serde(default)]
    old_ip: String,
    new_ip: IpAddr,
    ttl_seconds: u64,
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
            let value = store
                .get(&key(challenge, ip))
                .await
                .map_err(|_| unavailable())?;
            value.as_deref().map(decode).transpose()?
        } else {
            self.0.lock().expect("challenge grants").get(&ip).copied()
        };
        let now = now_ms();
        Ok(grant.is_some_and(|grant| grant.expires > now && grant.issued > signal.cutoff()))
    }

    pub async fn issue(&self, challenge: &Challenge, request: Vouch) -> Result<bool, Status> {
        let old = if request.old_ip.is_empty() {
            None
        } else {
            Some(
                request
                    .old_ip
                    .parse::<IpAddr>()
                    .map_err(|_| Status::invalid_argument("invalid previous IP"))?
                    .to_canonical(),
            )
        };
        if !(1..=604800).contains(&request.ttl_seconds) {
            return Err(Status::invalid_argument("invalid vouch lifetime"));
        }
        let ip = request.new_ip.to_canonical();
        if old == Some(ip) {
            return Ok(false);
        }
        let now = now_ms();
        let cutoff = now - challenge.risky_ttl * 1_000;
        for address in old.into_iter().chain([ip]) {
            let risk = challenge
                .risk(address, None)
                .await
                .map_err(|_| unavailable())?;
            if risk.banned || risk.cutoff() >= cutoff {
                return Ok(false);
            }
        }
        let grant = Grant {
            issued: now,
            expires: now + request.ttl_seconds as i64 * 1_000,
        };
        if let Some(store) = &challenge.redis {
            let key = key(challenge, ip);
            let value = serde_json::to_string(&grant).map_err(|_| unavailable())?;
            let ttl = Duration::from_secs(request.ttl_seconds);
            for _ in 0..6 {
                let previous = store.get(&key).await.map_err(|_| unavailable())?;
                if previous
                    .as_deref()
                    .map(decode)
                    .transpose()?
                    .is_some_and(|current| current.issued > now)
                    || store
                        .compare_and_swap(&key, previous.as_deref(), &value, ttl)
                        .await
                        .map_err(|_| unavailable())?
                {
                    return Ok(true);
                }
            }
            return Err(unavailable());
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

fn key(challenge: &Challenge, ip: IpAddr) -> String {
    format!("{}:vouch:{ip}", challenge.prefix)
}

fn decode(value: &str) -> Result<Grant, Status> {
    serde_json::from_str(value).map_err(|_| unavailable())
}

fn unavailable() -> Status {
    Status::unavailable("challenge address grant unavailable")
}
