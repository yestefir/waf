use std::{fmt::Write, net::IpAddr, time::Duration};

use base64::{
    Engine,
    alphabet::Alphabet,
    engine::{
        DecodePaddingMode,
        general_purpose::{GeneralPurpose, GeneralPurposeConfig},
    },
};
use ring::{hkdf, hmac};
use serde::{Deserialize, Deserializer, Serialize, de::IgnoredAny};
use time::OffsetDateTime;

use crate::geoip;

pub const HEADER: &str = "x-waf-client";
const URL_SAFE_ALPHABET: Alphabet =
    match Alphabet::new("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") {
        Ok(alphabet) => alphabet,
        Err(_) => panic!("invalid base64 alphabet"),
    };
const GO_RAW_URL: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE_ALPHABET,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone),
);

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

    pub fn requires_dependencies(&self) -> bool {
        self.strict
    }

    pub async fn ready(&self) -> bool {
        if !self.strict {
            return true;
        }
        match &self.geoip {
            Some(resolver) => resolver.health_check().await.is_ok(),
            None => true,
        }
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
                    claims.asn = info.asn.filter(|value| *value != 0).map(u64::from);
                    claims.network = Some(match info.network {
                        geoip::Network::Hosting => "hosting".into(),
                        geoip::Network::Unknown => "unknown".into(),
                    });
                    if let Some((lat, lon)) = info.location {
                        claims.lat = lat;
                        claims.lon = lon;
                        claims.has_location = true;
                    }
                }
                Err(error) if self.strict => return Err(error),
                Err(_) => {}
            }
        }
        let now = OffsetDateTime::now_utc();
        claims.ts = now.unix_timestamp();
        if let Some(first_seen) = first_seen.filter(|time| {
            *time < now && time.unix_timestamp_nanos() != -62_135_596_800i128 * 1_000_000_000
        }) {
            claims.first_seen = Some(first_seen.unix_timestamp());
            let days = ((now.unix_timestamp_nanos() - first_seen.unix_timestamp_nanos())
                / 86_400_000_000_000) as i64;
            claims.seen_days = (days != 0).then_some(days);
        }
        self.signer.sign(&claims)
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Claims {
    pub ip: String,
    #[serde(rename = "cc", skip_serializing_if = "option_empty")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "option_empty")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "zero")]
    pub lat: f64,
    #[serde(skip_serializing_if = "zero")]
    pub lon: f64,
    #[serde(rename = "loc", skip_serializing_if = "std::ops::Not::not")]
    pub has_location: bool,
    #[serde(skip_serializing_if = "option_zero")]
    pub asn: Option<u64>,
    #[serde(rename = "net", skip_serializing_if = "option_empty")]
    pub network: Option<String>,
    #[serde(skip_serializing_if = "option_zero")]
    pub first_seen: Option<i64>,
    #[serde(skip_serializing_if = "option_zero")]
    pub seen_days: Option<i64>,
    pub ts: i64,
}

impl<'de> Deserialize<'de> for Claims {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ClaimsVisitor;

        impl<'de> serde::de::Visitor<'de> for ClaimsVisitor {
            type Value = Claims;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an identity claims object")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Claims::default())
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: serde::de::MapAccess<'de>,
            {
                let mut claims = Claims::default();
                while let Some(key) = map.next_key::<String>()? {
                    let field = [
                        "ip",
                        "cc",
                        "city",
                        "lat",
                        "lon",
                        "loc",
                        "asn",
                        "net",
                        "first_seen",
                        "seen_days",
                        "ts",
                    ]
                    .into_iter()
                    .find(|field| crate::module::go_json_field_eq(&key, field));
                    match field {
                        Some("ip") => assign_string(&mut claims.ip, map.next_value()?),
                        Some("cc") => {
                            if let Some(value) = map.next_value::<Option<String>>()? {
                                claims.country = Some(value);
                            }
                        }
                        Some("city") => {
                            if let Some(value) = map.next_value::<Option<String>>()? {
                                claims.city = Some(value);
                            }
                        }
                        Some("lat") => assign_float(&mut claims.lat, map.next_value()?),
                        Some("lon") => assign_float(&mut claims.lon, map.next_value()?),
                        Some("loc") => assign_bool(&mut claims.has_location, map.next_value()?),
                        Some("asn") => {
                            if let Some(value) = map.next_value::<Option<u64>>()? {
                                claims.asn = Some(value);
                            }
                        }
                        Some("net") => {
                            if let Some(value) = map.next_value::<Option<String>>()? {
                                claims.network = Some(value);
                            }
                        }
                        Some("first_seen") => {
                            if let Some(value) = map.next_value::<Option<i64>>()? {
                                claims.first_seen = Some(value);
                            }
                        }
                        Some("seen_days") => {
                            if let Some(value) = map.next_value::<Option<i64>>()? {
                                claims.seen_days = Some(value);
                            }
                        }
                        Some("ts") => assign_int(&mut claims.ts, map.next_value()?),
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(claims)
            }
        }

        deserializer.deserialize_any(ClaimsVisitor)
    }
}

impl Claims {
    pub fn new(ip: IpAddr) -> Self {
        Self {
            ip: ip.to_canonical().to_string(),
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

fn option_empty(value: &Option<String>) -> bool {
    value.as_deref().is_none_or(str::is_empty)
}

fn option_zero<T: Default + PartialEq>(value: &Option<T>) -> bool {
    value.as_ref().is_none_or(|value| *value == T::default())
}

fn assign_string(target: &mut String, value: Option<String>) {
    if let Some(value) = value {
        *target = value;
    }
}

fn assign_float(target: &mut f64, value: Option<f64>) {
    if let Some(value) = value {
        *target = value;
    }
}

fn assign_bool(target: &mut bool, value: Option<bool>) {
    if let Some(value) = value {
        *target = value;
    }
}

fn assign_int(target: &mut i64, value: Option<i64>) {
    if let Some(value) = value {
        *target = value;
    }
}

pub struct Signer(hmac::Key);

impl Signer {
    pub fn new(secret: &str) -> Result<Self, &'static str> {
        if secret.len() < 32 {
            return Err("identity: assertion secret must be at least 32 characters");
        }
        Ok(Self(hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes())))
    }

    pub fn from_callback_secret(secret: &str) -> Result<Self, &'static str> {
        if secret.len() < 32 {
            return Err("identity needs a signing or callback secret of at least 32 bytes");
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
        for coordinate in [claims.lat, claims.lon] {
            if coordinate.is_nan() {
                return Err("json: unsupported value: NaN");
            }
            if coordinate == f64::INFINITY {
                return Err("json: unsupported value: +Inf");
            }
            if coordinate == f64::NEG_INFINITY {
                return Err("json: unsupported value: -Inf");
            }
        }
        let json = crate::module::go_json_to_vec(claims).map_err(|_| "invalid identity claims")?;
        let prefix = format!("v1.{}", GO_RAW_URL.encode(json));
        let mac = hmac::sign(&self.0, prefix.as_bytes());
        Ok(format!("{prefix}.{}", GO_RAW_URL.encode(mac.as_ref())))
    }

    pub fn verify(&self, token: &str, now: i64, skew: Duration) -> Result<Claims, &'static str> {
        let now = OffsetDateTime::from_unix_timestamp(now)
            .map_err(|_| "identity: assertion outside the allowed clock skew")?;
        self.verify_at(token, now, skew)
    }

    pub fn verify_at(
        &self,
        token: &str,
        now: OffsetDateTime,
        skew: Duration,
    ) -> Result<Claims, &'static str> {
        let invalid = "identity: malformed assertion";
        let (prefix, mac) = token.rsplit_once('.').ok_or(invalid)?;
        let payload = prefix.strip_prefix("v1.").ok_or(invalid)?;
        if payload.contains('.') {
            return Err(invalid);
        }
        let mac = decode_raw_url(mac).map_err(|_| invalid)?;
        hmac::verify(&self.0, prefix.as_bytes(), &mac).map_err(|_| "identity: bad signature")?;
        let payload = decode_raw_url(payload).map_err(|_| invalid)?;
        let claims: Claims = serde_json::from_slice(&payload).map_err(|_| invalid)?;
        if claims.ip.is_empty() {
            return Err(invalid);
        }
        if now
            .unix_timestamp_nanos()
            .abs_diff(i128::from(claims.ts) * 1_000_000_000)
            > skew.as_nanos()
        {
            return Err("identity: assertion outside the allowed clock skew");
        }
        Ok(claims)
    }
}

fn decode_raw_url(value: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let value = value.replace(['\r', '\n'], "");
    GO_RAW_URL.decode(value)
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
