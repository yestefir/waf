use std::{collections::BTreeMap, fmt, sync::Arc, time::Instant};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{IgnoredAny, MapAccess, Visitor},
};
use serde_json::{json, value::RawValue};
use tonic::Status;
use waf::module::{self, Hooks, Manifest};

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct SiteLimits {
    #[serde(deserialize_with = "deserialize_go_i64")]
    max_body_bytes: i64,
    #[serde(deserialize_with = "deserialize_go_i64")]
    max_action_bytes: i64,
    #[serde(deserialize_with = "deserialize_go_i64")]
    max_upload_bytes: i64,
    #[serde(deserialize_with = "deserialize_go_i64")]
    max_chunk_bytes: i64,
    #[serde(deserialize_with = "waf::module::deserialize_go_optional_string_vec")]
    chunk_paths: Option<Vec<String>>,
    #[serde(deserialize_with = "deserialize_go_i64")]
    max_concurrent_requests: i64,
}

impl SiteLimits {
    fn inherit(&mut self, defaults: &Self) {
        for (setting, fallback) in [
            (&mut self.max_body_bytes, defaults.max_body_bytes),
            (&mut self.max_action_bytes, defaults.max_action_bytes),
            (&mut self.max_upload_bytes, defaults.max_upload_bytes),
            (&mut self.max_chunk_bytes, defaults.max_chunk_bytes),
            (
                &mut self.max_concurrent_requests,
                defaults.max_concurrent_requests,
            ),
        ] {
            if *setting <= 0 {
                *setting = fallback;
            }
        }
        if self.chunk_paths.as_ref().is_none_or(Vec::is_empty) {
            self.chunk_paths.clone_from(&defaults.chunk_paths);
        }
    }

    fn validate(&self) -> Result<(), &'static str> {
        if self.max_body_bytes < 1
            || self.max_action_bytes < 1
            || self.max_upload_bytes < 0
            || self.max_chunk_bytes < 0
            || self.max_concurrent_requests < 0
        {
            return Err("invalid body or concurrency limits");
        }
        Ok(())
    }

    fn body_limit(&self, request: &Request) -> (i64, bool) {
        let content_type = request.content_type.to_ascii_lowercase();
        let multipart = content_type.starts_with("multipart/");
        let mut limit = self.max_body_bytes;
        let mut upload = false;
        if request.next_action && self.max_action_bytes > 0 {
            limit = self.max_action_bytes;
        }
        if multipart && self.max_upload_bytes > 0 {
            limit = self.max_upload_bytes;
            upload = true;
        }
        if (multipart || content_type.starts_with("application/octet-stream"))
            && self.max_chunk_bytes > 0
            && self
                .chunk_paths
                .iter()
                .flatten()
                .any(|marker| !marker.is_empty() && request.path.contains(marker))
        {
            limit = self.max_chunk_bytes;
            upload = true;
        }
        (limit, upload)
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct Policy {
    #[serde(flatten)]
    defaults: SiteLimits,
    #[serde(deserialize_with = "deserialize_go_i64")]
    max_url_bytes: i64,
    #[serde(deserialize_with = "deserialize_go_i64")]
    max_header_bytes: i64,
    #[serde(deserialize_with = "deserialize_go_sites")]
    sites: Option<BTreeMap<String, SiteLimits>>,
    #[serde(flatten, skip_serializing)]
    unknown: UnknownSettings,
}

#[derive(Default)]
struct UnknownSettings(Vec<String>);

impl<'de> Deserialize<'de> for UnknownSettings {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UnknownSettingsVisitor;

        impl<'de> Visitor<'de> for UnknownSettingsVisitor {
            type Value = UnknownSettings;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("unknown request-limits settings")
            }

            fn visit_map<A>(self, mut map: A) -> Result<UnknownSettings, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut unknown = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    map.next_value::<IgnoredAny>()?;
                    unknown.push(key);
                }
                Ok(UnknownSettings(unknown))
            }
        }

        deserializer.deserialize_map(UnknownSettingsVisitor)
    }
}

fn deserialize_go_sites<'de, D>(
    deserializer: D,
) -> Result<Option<BTreeMap<String, SiteLimits>>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(
        Option::<BTreeMap<String, Option<SiteLimits>>>::deserialize(deserializer)?.map(|sites| {
            sites
                .into_iter()
                .map(|(name, limits)| (name, limits.unwrap_or_default()))
                .collect()
        }),
    )
}

fn deserialize_go_i64<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    struct GoI64Visitor;

    impl<'de> Visitor<'de> for GoI64Visitor {
        type Value = i64;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an integer-compatible Go YAML value")
        }

        fn visit_i64<E>(self, value: i64) -> Result<i64, E> {
            Ok(value)
        }

        fn visit_u64<E>(self, value: u64) -> Result<i64, E>
        where
            E: serde::de::Error,
        {
            i64::try_from(value).map_err(E::custom)
        }

        fn visit_f64<E>(self, value: f64) -> Result<i64, E>
        where
            E: serde::de::Error,
        {
            if !value.is_finite() || value < i64::MIN as f64 || value >= 9_223_372_036_854_775_808.0
            {
                return Err(E::custom("value out of range for int64"));
            }
            Ok(value as i64)
        }

        fn visit_unit<E>(self) -> Result<i64, E> {
            Ok(0)
        }
    }

    deserializer.deserialize_any(GoI64Visitor)
}

impl Policy {
    fn validate(&mut self) -> Result<(), String> {
        if let Some(key) = self.unknown.0.first() {
            return Err(format!("unknown request-limits setting {key}"));
        }
        if self.max_url_bytes < 1 || !(1..=256 * 1024).contains(&self.max_header_bytes) {
            return Err("positive URL limit and header limit <=256 KiB required".into());
        }
        self.defaults.validate()?;
        if let Some(sites) = &mut self.sites {
            for (name, settings) in sites {
                if name.is_empty() {
                    return Err("empty site name".into());
                }
                settings.inherit(&self.defaults);
                settings
                    .validate()
                    .map_err(|error| format!("site {name}: {error}"))?;
            }
        }
        Ok(())
    }

    fn check(&self, request: Request) -> Decision {
        let settings = self
            .sites
            .as_ref()
            .and_then(|sites| sites.get(&request.site))
            .unwrap_or(&self.defaults);
        let (max_body_bytes, upload) = settings.body_limit(&request);
        let rejection = if request.uri.len() as i64 > self.max_url_bytes {
            Some((414, "url-too-long"))
        } else if request.header_bytes > self.max_header_bytes {
            Some((431, "headers-too-large"))
        } else if request.length < -1 || request.header_bytes < 0 {
            Some((400, "invalid-request-metadata"))
        } else if request.has_body && request.length < 0 {
            Some((413, "content-length-required"))
        } else if request.length > max_body_bytes {
            Some((413, "body-too-large"))
        } else {
            None
        };
        let (status, reason) = rejection.unzip();
        Decision {
            allowed: rejection.is_none(),
            status,
            reason,
            max_body_bytes,
            max_concurrent_requests: settings.max_concurrent_requests,
            upload,
        }
    }
}

#[derive(Default)]
struct Request {
    site: String,
    _method: String,
    uri: String,
    path: String,
    content_type: String,
    next_action: bool,
    length: i64,
    has_body: bool,
    header_bytes: i64,
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequestVisitor;

        impl<'de> Visitor<'de> for RequestVisitor {
            type Value = Request;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a request limits object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Request, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut request = Request::default();
                while let Some(key) = map.next_key::<String>()? {
                    if module::go_json_field_eq(&key, "site") {
                        decode_string(map.next_value()?, &mut request.site)?;
                    } else if module::go_json_field_eq(&key, "method") {
                        decode_string(map.next_value()?, &mut request._method)?;
                    } else if module::go_json_field_eq(&key, "uri") {
                        decode_string(map.next_value()?, &mut request.uri)?;
                    } else if module::go_json_field_eq(&key, "path") {
                        decode_string(map.next_value()?, &mut request.path)?;
                    } else if module::go_json_field_eq(&key, "content_type") {
                        decode_string(map.next_value()?, &mut request.content_type)?;
                    } else if module::go_json_field_eq(&key, "next_action") {
                        decode_bool(map.next_value()?, &mut request.next_action)?;
                    } else if module::go_json_field_eq(&key, "length") {
                        decode_i64(map.next_value()?, &mut request.length)?;
                    } else if module::go_json_field_eq(&key, "has_body") {
                        decode_bool(map.next_value()?, &mut request.has_body)?;
                    } else if module::go_json_field_eq(&key, "header_bytes") {
                        decode_i64(map.next_value()?, &mut request.header_bytes)?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_map(RequestVisitor)
    }
}

fn decode_string<E>(raw: Box<RawValue>, value: &mut String) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

fn decode_bool<E>(raw: Box<RawValue>, value: &mut bool) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

fn decode_i64<E>(raw: Box<RawValue>, value: &mut i64) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

#[derive(Serialize)]
struct Decision {
    allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    max_body_bytes: i64,
    max_concurrent_requests: i64,
    upload: bool,
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let mut manifest = Manifest::new("request-limits", "1.0.0");
    manifest.description = "URL, header, declared body size and concurrency policy".into();
    manifest.capabilities = vec![
        "request-limits.check".into(),
        "request-limits.settings".into(),
    ];
    manifest.requirements = Some(json!({
        "module": "request-limits",
        "name": "Request Limits",
        "description": "URL, header size, declared body size and site concurrency policy enforcement",
        "provides": manifest.capabilities,
        "dependencies": [],
        "consumers": ["proxy"],
    }));
    module::run_and_exit(module::run(manifest, |host| {
        let mut policy: Policy = module::load_config(host.directory())?;
        policy.validate()?;
        let policy = Arc::new(policy);
        let settings = policy.clone();
        host.handle("request-limits.settings", move |_| {
            let settings = settings.clone();
            async move { Ok(settings) }
        })?;
        host.handle_raw_with_context_presence(
            "request-limits.check",
            move |context, input, payload_present| {
                let policy = policy.clone();
                async move {
                    if context.is_cancelled() {
                        return Err(
                            if context
                                .deadline()
                                .is_some_and(|deadline| deadline <= Instant::now())
                            {
                                Status::deadline_exceeded("context deadline exceeded")
                            } else {
                                Status::cancelled("context canceled")
                            },
                        );
                    }
                    if !payload_present {
                        return Err(Status::unknown("unexpected end of JSON input"));
                    }
                    let request = serde_json::from_str::<Option<Request>>(input.get())
                        .map_err(|error| Status::unknown(error.to_string()))?
                        .unwrap_or_default();
                    if request.site.is_empty() {
                        return Err(Status::unknown("site required"));
                    }
                    Ok(policy.check(request))
                }
            },
        )?;
        Ok(Hooks::default())
    }))
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_settings_for_the_go_proxy() {
        let config = include_str!("../../modules/request-limits/config.default.yml")
            .replace("sites: {}", "sites:\n  web:\n    max_body_bytes: 8");
        let mut policy: Policy = serde_yaml::from_str(&config).unwrap();
        policy.validate().unwrap();
        let settings = serde_json::to_value(&policy).unwrap();
        assert_eq!(settings["sites"]["web"]["max_body_bytes"], 8);
        assert_eq!(settings["sites"]["web"]["max_action_bytes"], 1048576);
        assert_eq!(
            settings["sites"]["web"]["chunk_paths"],
            settings["chunk_paths"]
        );

        let mut bad: Policy =
            serde_yaml::from_str(&format!("{config}\nunknown_setting: 1")).unwrap();
        assert!(bad.validate().unwrap_err().contains("unknown_setting"));
        assert!(
            serde_yaml::from_str::<Policy>(&format!("{config}\n    unknown_setting: 1")).is_err()
        );
    }
}
