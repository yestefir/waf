use std::{collections::BTreeMap, sync::Arc};

use serde::{Deserialize, Serialize, de::IgnoredAny};
use serde_json::json;
use tonic::Status;
use waf::module::{self, Hooks, Manifest};

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct SiteLimits {
    max_body_bytes: i64,
    max_action_bytes: i64,
    max_upload_bytes: i64,
    max_chunk_bytes: i64,
    chunk_paths: Option<Vec<String>>,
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
        if self.max_chunk_bytes > 0
            && (multipart || content_type.starts_with("application/octet-stream"))
            && self
                .chunk_paths
                .iter()
                .flatten()
                .any(|marker| !marker.is_empty() && request.path.contains(marker))
        {
            return (self.max_chunk_bytes, true);
        }
        if multipart && self.max_upload_bytes > 0 {
            return (self.max_upload_bytes, true);
        }
        if request.next_action {
            return (self.max_action_bytes, false);
        }
        (self.max_body_bytes, false)
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct Policy {
    #[serde(flatten)]
    defaults: SiteLimits,
    max_url_bytes: i64,
    max_header_bytes: i64,
    sites: Option<BTreeMap<String, SiteLimits>>,
    #[serde(flatten, skip_serializing)]
    unknown: BTreeMap<String, IgnoredAny>,
}

impl Policy {
    fn validate(&mut self) -> Result<(), String> {
        if let Some((key, _)) = self.unknown.first_key_value() {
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

#[derive(Default, Deserialize)]
#[serde(default)]
struct Request {
    #[serde(deserialize_with = "string_or_default")]
    site: String,
    #[serde(deserialize_with = "string_or_default")]
    uri: String,
    #[serde(deserialize_with = "string_or_default")]
    path: String,
    #[serde(deserialize_with = "string_or_default")]
    content_type: String,
    #[serde(deserialize_with = "bool_or_default")]
    next_action: bool,
    #[serde(deserialize_with = "int_or_default")]
    length: i64,
    #[serde(deserialize_with = "bool_or_default")]
    has_body: bool,
    #[serde(deserialize_with = "int_or_default")]
    header_bytes: i64,
}

fn string_or_default<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

fn bool_or_default<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or_default())
}

fn int_or_default<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<i64>::deserialize(deserializer)?.unwrap_or_default())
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
        host.handle("request-limits.check", move |input| {
            let policy = policy.clone();
            async move {
                let request: Request = serde_json::from_value(input)
                    .map_err(|_| Status::invalid_argument("invalid request metadata"))?;
                if request.site.is_empty() {
                    return Err(Status::invalid_argument("site required"));
                }
                Ok(policy.check(request))
            }
        })?;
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
