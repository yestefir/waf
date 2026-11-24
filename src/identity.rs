use std::{fmt::Write, net::IpAddr, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{hkdf, hmac};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::geoip;

pub const HEADER: &str = "x-waf-client";

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub dependency_errors: DependencyErrors,
    pub link_trust_hours: i32,
}

#[derive(Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum DependencyErrors {
    Fail,
    #[default]
    Omit,
}

pub struct Service {
    signer: Signer,
    geoip: Option<geoip::Resolver>,
    strict: bool,
}

impl Service {
    pub fn open(
        config: &Config,
        geoip: Option<geoip::Resolver>,
    ) -> Result<Option<Self>, Box<dyn std::error::Error>> {
        if !config.enabled {
            return Ok(None);
        }
        let explicit = std::env::var("WAF_ASSERTION_SECRET").unwrap_or_default();
        let signer = if explicit.is_empty() {
            let callback = std::env::var("WAF_CALLBACK_TOKEN").unwrap_or_default();
            Signer::from_callback_secret(&callback)?
        } else {
            Signer::new(&explicit)?
        };
        Ok(Some(Self {
            signer,
            geoip,
            strict: config.dependency_errors == DependencyErrors::Fail,
        }))
    }

    pub async fn assertion(&self, ip: IpAddr) -> Result<String, &'static str> {
        self.assertion_with_history(ip, Ok(None)).await
    }

    pub async fn assertion_with_history(
        &self,
        ip: IpAddr,
        history: Result<Option<OffsetDateTime>, &'static str>,
    ) -> Result<String, &'static str> {
        let mut claims = Claims::new(ip);
        let first_seen = match history {
            Ok(first_seen) => first_seen,
            Err(error) if self.strict => return Err(error),
            Err(_) => None,
        };
        if let Some(resolver) = &self.geoip {
            match resolver.lookup(ip).await {
                Ok(info) => {
                    claims.country = info.country.clone().filter(|value| !value.is_empty());
                    claims.city = info.city.clone().filter(|value| !value.is_empty());
                    claims.asn = info.asn.filter(|value| *value != 0);
                    claims.network = Some(info.network);
                    if let Some((lat, lon)) = info.location {
                        claims.lat = lat;
                        claims.lon = lon;
                        claims.has_location = true;
                    }
                }
                Err(error) if self.strict => return Err(error),
                Err(_) => claims.network = Some(geoip::Network::Unknown),
            }
        }
        claims.ts = OffsetDateTime::now_utc().unix_timestamp();
        if let Some(first_seen) = first_seen
            .map(|time| time.unix_timestamp())
            .filter(|time| *time <= claims.ts && *time > 0)
        {
            claims.first_seen = Some(first_seen);
            let days = ((claims.ts - first_seen) / 86400) as u64;
            claims.seen_days = (days != 0).then_some(days);
        }
        self.signer.sign(&claims)
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Claims {
    pub ip: IpAddr,
    #[serde(rename = "cc", skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "zero")]
    pub lat: f64,
    #[serde(default, skip_serializing_if = "zero")]
    pub lon: f64,
    #[serde(default, rename = "loc", skip_serializing_if = "std::ops::Not::not")]
    pub has_location: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(rename = "net", skip_serializing_if = "Option::is_none")]
    pub network: Option<geoip::Network>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seen_days: Option<u64>,
    pub ts: i64,
}

impl Claims {
    pub fn new(ip: IpAddr) -> Self {
        Self {
            ip: ip.to_canonical(),
            country: None,
            city: None,
            lat: 0.0,
            lon: 0.0,
            has_location: false,
            asn: None,
            network: None,
            first_seen: None,
            seen_days: None,
            ts: OffsetDateTime::now_utc().unix_timestamp(),
        }
    }
}

fn zero(value: &f64) -> bool {
    *value == 0.0
}

pub struct Signer(hmac::Key);

impl Signer {
    pub fn new(secret: &str) -> Result<Self, &'static str> {
        if secret.len() < 32 {
            return Err("WAF_ASSERTION_SECRET must contain at least 32 bytes");
        }
        Ok(Self(hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes())))
    }

    pub fn from_callback_secret(secret: &str) -> Result<Self, &'static str> {
        if secret.len() < 32 {
            return Err("identity requires a signing or callback secret of at least 32 bytes");
        }
        let key = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(secret.as_bytes());
        let info = [b"mangatr/waf-client-assertion/v1".as_slice()];
        let expanded = key
            .expand(&info, hkdf::HKDF_SHA256)
            .map_err(|_| "identity key derivation failed")?;
        let mut bytes = [0; 32];
        expanded
            .fill(&mut bytes)
            .map_err(|_| "identity key derivation failed")?;
        let mut hex = String::with_capacity(64);
        for byte in bytes {
            let _ = write!(hex, "{byte:02x}");
        }
        Self::new(&hex)
    }

    pub fn sign(&self, claims: &Claims) -> Result<String, &'static str> {
        if !claims.lat.is_finite() || !claims.lon.is_finite() {
            return Err("invalid identity coordinates");
        }
        let json = serde_json::to_vec(claims).map_err(|_| "invalid identity claims")?;
        let prefix = format!("v1.{}", URL_SAFE_NO_PAD.encode(json));
        let mac = hmac::sign(&self.0, prefix.as_bytes());
        Ok(format!("{prefix}.{}", URL_SAFE_NO_PAD.encode(mac.as_ref())))
    }

    pub fn verify(&self, token: &str, now: i64, skew: Duration) -> Result<Claims, &'static str> {
        let invalid = "malformed identity assertion";
        if token.len() > 128 * 1024 {
            return Err(invalid);
        }
        let (prefix, mac) = token.rsplit_once('.').ok_or(invalid)?;
        let payload = prefix.strip_prefix("v1.").ok_or(invalid)?;
        let mac = URL_SAFE_NO_PAD.decode(mac).map_err(|_| invalid)?;
        hmac::verify(&self.0, prefix.as_bytes(), &mac).map_err(|_| "bad identity signature")?;
        let payload = URL_SAFE_NO_PAD.decode(payload).map_err(|_| invalid)?;
        let claims: Claims = serde_json::from_slice(&payload).map_err(|_| invalid)?;
        if now.abs_diff(claims.ts) > skew.as_secs() {
            return Err("identity assertion outside allowed clock skew");
        }
        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assertion_wire_format_rejects_tampering_and_expired_claims() {
        let signer = Signer::new("reference-signing-secret-0123456789").unwrap();
        let mut claims = Claims::new("::ffff:192.0.2.7".parse().unwrap());
        claims.ts = 1_700_000_000;
        let token = signer.sign(&claims).unwrap();
        assert_eq!(
            token,
            "v1.eyJpcCI6IjE5Mi4wLjIuNyIsInRzIjoxNzAwMDAwMDAwfQ.1Mh2It7ZaIODBW29SEoEHzpaXhYRQUbmGnPnexCz6AI"
        );
        let skew = Duration::from_secs(60);
        assert!(signer.verify(&token, claims.ts + 60, skew).is_ok());
        assert!(signer.verify(&token, claims.ts + 61, skew).is_err());
        let mut tampered = token.into_bytes();
        tampered[4] = b'A';
        assert!(
            signer
                .verify(std::str::from_utf8(&tampered).unwrap(), claims.ts, skew)
                .is_err()
        );
    }
}
