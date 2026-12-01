use std::{
    collections::{HashMap, VecDeque},
    error::Error,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use arc_swap::ArcSwap;
use axum::body::Body;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, header, uri::Authority};
use percent_encoding::percent_decode_str;
use regex::{Regex, RegexBuilder};
use ring::digest::{Context, SHA256};
use serde::{
    Deserialize, Serialize,
    de::{IgnoredAny, MapAccess, Visitor},
};
use serde_json::json;
use time::{OffsetDateTime, serde::rfc3339};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tonic::Status;
use waf::{
    body_inspect,
    module::{self, Hooks, Manifest},
    nextjs,
    rules::{
        Exclusion, GO_REGEX_NEST_LIMIT, GO_REGEX_SIZE_LIMIT, Rule, RuleSet, Scope, go_regex_error,
        go_regex_pattern, read_files,
    },
};

const HISTORY_LIMIT: usize = 5;
type RuleError = Box<dyn Error + Send + Sync>;

fn has_valid_percent_escapes(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    true
}

fn go_request_uri_has_valid_escapes(uri: &str, phase: Phase) -> bool {
    if matches!(phase, Phase::Request) {
        let (before_fragment, fragment) = uri.split_once('#').unwrap_or((uri, ""));
        let path_and_authority = before_fragment
            .split_once('?')
            .map_or(before_fragment, |(before_query, _)| before_query);
        return has_valid_percent_escapes(path_and_authority)
            && has_valid_percent_escapes(fragment);
    }
    let path_and_authority = uri
        .split_once('?')
        .map_or(uri, |(before_query, _)| before_query);
    has_valid_percent_escapes(path_and_authority)
}

fn go_uri_scheme_end(uri: &str) -> Option<usize> {
    let colon = uri.find(':')?;
    let scheme = &uri[..colon];
    let mut bytes = scheme.bytes();
    if !bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'-'))
    {
        return None;
    }
    Some(colon)
}

fn go_uri_authority(uri: &str, phase: Phase) -> Option<&str> {
    let uri = if matches!(phase, Phase::Request) {
        uri.split_once('#')
            .map_or(uri, |(before_fragment, _)| before_fragment)
    } else {
        uri
    };
    let before_query = uri
        .split_once('?')
        .map_or(uri, |(before_query, _)| before_query);
    if let Some(scheme_end) = go_uri_scheme_end(before_query) {
        let authority_and_path = before_query[scheme_end + 1..].strip_prefix("//")?;
        return Some(authority_and_path.split('/').next().unwrap_or_default());
    }
    if matches!(phase, Phase::Request)
        && before_query.starts_with("//")
        && !before_query.starts_with("///")
    {
        return Some(before_query[2..].split('/').next().unwrap_or_default());
    }
    None
}

fn go_uri_is_valid_without_authority(uri: &str, phase: Phase) -> bool {
    if uri.bytes().any(|byte| byte <= 0x1f || byte == 0x7f) {
        return false;
    }
    if matches!(phase, Phase::Body) {
        return uri == "*" || uri.starts_with('/') || go_uri_scheme_end(uri).is_some();
    }
    if go_uri_scheme_end(uri).is_some() || uri.is_empty() || uri.starts_with('/') {
        return true;
    }
    let first_segment = uri.split(['/', '?', '#']).next().unwrap_or_default();
    !first_segment.contains(':')
}

fn go_decode_uri_path(path: &str) -> String {
    let bytes = percent_decode_str(path).collect::<Vec<_>>();
    let mut decoded = String::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match std::str::from_utf8(&bytes[index..]) {
            Ok(valid) => {
                decoded.push_str(valid);
                break;
            }
            Err(error) => {
                let valid_end = index + error.valid_up_to();
                if valid_end > index {
                    decoded.push_str(
                        std::str::from_utf8(&bytes[index..valid_end]).expect("valid UTF-8 prefix"),
                    );
                }
                decoded.push('\u{fffd}');
                index = valid_end + 1;
            }
        }
    }
    decoded
}

fn go_uri_raw_path(raw_uri: &str, phase: Phase) -> String {
    if raw_uri == "*" {
        return "*".to_owned();
    }
    let raw_uri = if matches!(phase, Phase::Request) {
        raw_uri
            .split_once('#')
            .map_or(raw_uri, |(before_fragment, _)| before_fragment)
    } else {
        raw_uri
    };
    let path_and_authority = raw_uri
        .split_once('?')
        .map_or(raw_uri, |(before_query, _)| before_query);
    if let Some(scheme_end) = go_uri_scheme_end(path_and_authority) {
        let rest = &path_and_authority[scheme_end + 1..];
        if let Some(authority_and_path) = rest.strip_prefix("//") {
            return authority_and_path
                .find('/')
                .map_or_else(String::new, |slash| authority_and_path[slash..].to_owned());
        }
        return if rest.starts_with('/') {
            rest.to_owned()
        } else {
            String::new()
        };
    }
    if matches!(phase, Phase::Request)
        && path_and_authority.starts_with("//")
        && !path_and_authority.starts_with("///")
    {
        let authority_and_path = &path_and_authority[2..];
        return authority_and_path
            .find('/')
            .map_or_else(String::new, |slash| authority_and_path[slash..].to_owned());
    }
    path_and_authority.to_owned()
}

fn go_uri_query(raw_uri: &str, phase: Phase) -> Option<String> {
    if !matches!(phase, Phase::Request) {
        return None;
    }
    let raw_uri = raw_uri
        .split_once('#')
        .map_or(raw_uri, |(before_fragment, _)| before_fragment);
    raw_uri.split_once('?').map(|(_, query)| query.to_owned())
}

fn uri_projection_component(value: &str, query: bool) -> String {
    let mut result = String::with_capacity(value.len());
    for character in value.chars() {
        if !character.is_ascii() {
            result.push(character);
            continue;
        }
        let byte = character as u8;
        let valid = if query {
            matches!(byte, 0x21 | 0x24..=0x3b | 0x3d | 0x3f..=0x7e)
        } else {
            matches!(byte, 0x21 | 0x24..=0x3b | 0x3d | 0x40..=0x5f | 0x61..=0x7a | 0x7c | 0x7e)
                || matches!(byte, b'{' | b'}')
        };
        if valid {
            result.push(character);
        } else {
            result.push_str(&format!("%{byte:02X}"));
        }
    }
    result
}

fn go_uri_projection(raw_path: &str, query: Option<&str>) -> Result<Uri, Status> {
    let path = if raw_path.is_empty() {
        "/".to_owned()
    } else if raw_path == "*" || raw_path.starts_with('/') {
        uri_projection_component(raw_path, false)
    } else {
        format!("/{}", uri_projection_component(raw_path, false))
    };
    let mut projected = path;
    if let Some(query) = query {
        projected.push('?');
        projected.push_str(&uri_projection_component(query, true));
    }
    projected
        .parse()
        .map_err(|_| Status::unknown("invalid request URI"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    rules_dir: Option<PathBuf>,
    #[serde(default)]
    max_inspect_bytes: Option<i64>,
    #[serde(default)]
    categories: Option<HashMap<String, bool>>,
    #[serde(default)]
    exclusions: Option<Vec<Exclusion>>,
    #[serde(default)]
    skip_paths: Option<Vec<String>>,
}

struct Snapshot {
    rules: RuleSet,
    categories: HashMap<String, bool>,
    digest: String,
    loaded_at: OffsetDateTime,
    version: u64,
}

impl Snapshot {
    fn load(
        directory: &Path,
        previous: &HashMap<String, bool>,
        version: u64,
    ) -> Result<Self, RuleError> {
        let files = read_files(directory, false)?;
        let mut rules = RuleSet::default();
        rules.extend(&files, &mut HashMap::new(), false)?;
        let categories = rules
            .categories()
            .chain(["nextjs", "ai_bots", "fake_crawler", "path_shield"])
            .map(|name| (name.to_owned(), previous.get(name).copied().unwrap_or(true)))
            .collect();
        let mut digest = Context::new(&SHA256);
        for (path, contents) in &files {
            digest.update(path.file_name().expect("rule filename").as_encoded_bytes());
            digest.update(contents);
        }
        let digest = digest
            .finish()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Self {
            rules,
            categories,
            digest,
            loaded_at: OffsetDateTime::now_utc(),
            version,
        })
    }
}

#[derive(Default)]
struct Reloads {
    history: VecDeque<Arc<Snapshot>>,
    attempts: u64,
    failures: u64,
}

struct RuleEngine {
    directory: PathBuf,
    max_inspect_bytes: usize,
    inspection_memory: Arc<Semaphore>,
    exclusions: Vec<Exclusion>,
    skip_paths: Vec<Regex>,
    snapshot: ArcSwap<Snapshot>,
    reloads: Mutex<Reloads>,
}

impl RuleEngine {
    fn new(config: Config, module_dir: &Path) -> Result<Self, RuleError> {
        let max_inspect_bytes = config.max_inspect_bytes.unwrap_or_default();
        if !(body_inspect::MIN_STREAM_SAMPLE_BYTES as i64..=256 * 1024).contains(&max_inspect_bytes)
        {
            return Err("max_inspect_bytes must be 32768..262144".into());
        }
        let max_inspection_memory_bytes = (max_inspect_bytes as usize).saturating_mul(256);
        let directory = module_dir.join(config.rules_dir.unwrap_or_default());
        let snapshot = Snapshot::load(&directory, &config.categories.unwrap_or_default(), 1)?;
        let skip_paths = config
            .skip_paths
            .unwrap_or_default()
            .iter()
            .map(|pattern| {
                RegexBuilder::new(&go_regex_pattern(pattern))
                    .octal(true)
                    .nest_limit(GO_REGEX_NEST_LIMIT)
                    .size_limit(GO_REGEX_SIZE_LIMIT)
                    .build()
                    .map_err(|err| {
                        std::io::Error::other(format!(
                            "skip_paths {pattern:?}: {}",
                            go_regex_error(pattern, err)
                        ))
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            directory,
            max_inspect_bytes: max_inspect_bytes as usize,
            inspection_memory: Arc::new(Semaphore::new(max_inspection_memory_bytes / 1024)),
            exclusions: config.exclusions.unwrap_or_default(),
            skip_paths,
            snapshot: ArcSwap::from_pointee(snapshot),
            reloads: Mutex::default(),
        })
    }

    fn reload(&self) -> Result<RuleStatus, Status> {
        let mut reloads = self.reloads.lock().expect("rule reload");
        reloads.attempts += 1;
        let old = self.snapshot.load_full();
        let next = match Snapshot::load(&self.directory, &old.categories, old.version + 1) {
            Ok(next) => next,
            Err(error) => {
                reloads.failures += 1;
                return Err(Status::unknown(error.to_string()));
            }
        };
        if reloads.history.len() == HISTORY_LIMIT {
            reloads.history.pop_front();
        }
        reloads.history.push_back(old);
        self.snapshot.store(Arc::new(next));
        Ok(self.status_with(&reloads))
    }

    fn status_with(&self, reloads: &Reloads) -> RuleStatus {
        let current = self.snapshot.load();
        let (request_rules, response_rules) = current.rules.counts();
        RuleStatus {
            directory: self.directory.clone(),
            version: current.version,
            loaded_at: current.loaded_at,
            request_rules,
            response_rules,
            digest: current.digest.clone(),
            source_digest: current.digest.clone(),
            source_changed: false,
            categories: current.categories.clone(),
            reload_attempts: reloads.attempts,
            reload_successes: reloads.attempts - reloads.failures,
            reload_failures: reloads.failures,
            rollback_available: !reloads.history.is_empty(),
            history_depth: reloads.history.len(),
            history_persistent: false,
            persistent_version: 0,
        }
    }

    async fn inspect(&self, phase: Phase, input: &str) -> Result<Decision, Status> {
        let request: Inspection = serde_json::from_str(input)
            .map_err(|_| Status::unknown("invalid rule inspection request"))?;
        let body = request
            .body
            .as_deref()
            .unwrap_or_default()
            .replace('\r', "")
            .replace('\n', "");
        if body.len() > self.max_inspect_bytes.div_ceil(3) * 4 {
            return Err(Status::unknown("inspection sample exceeds limit"));
        }
        let body = STANDARD
            .decode(body)
            .map_err(|_| Status::unknown("invalid base64 sample"))?;
        if body.len() > self.max_inspect_bytes {
            return Err(Status::unknown("inspection sample exceeds limit"));
        }
        if request.client_ip.parse::<IpAddr>().is_err() {
            return Err(Status::unknown("valid client_ip required"));
        }
        let current = self.snapshot.load_full();
        if request
            .rules_version
            .is_some_and(|version| version != current.version)
        {
            return Err(Status::failed_precondition(
                "rule snapshot changed during inspection",
            ));
        }
        if matches!(phase, Phase::ResponseHeaders) {
            let headers = request.headers()?;
            let scope = Scope::decoded(
                &current.categories,
                &self.exclusions,
                &request.method,
                &request.uri,
            );
            let status = u16::try_from(request.status)
                .ok()
                .filter(|status| (100..=599).contains(status))
                .ok_or_else(|| Status::invalid_argument("invalid response status"))?;
            return Ok(Decision::from_rule(
                current.rules.response_headers(status, &headers, &scope),
            ));
        }
        if matches!(phase, Phase::Response) {
            let headers = request.headers()?;
            if headers.get_all(header::CONTENT_TYPE).iter().count() > 1 {
                return Err(Status::invalid_argument("ambiguous response content type"));
            }
            let media = headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("text/plain")
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let scope = Scope::decoded(
                &current.categories,
                &self.exclusions,
                &request.method,
                &request.uri,
            );
            let status = request.status;
            return Ok(Decision::from_rule(
                current.rules.response_body_media_window(
                    status,
                    &body,
                    &media,
                    &scope,
                    request.window_continuation,
                ),
            ));
        }
        let request_method = if matches!(phase, Phase::Request) {
            let method = if request.method.is_empty() {
                "GET"
            } else {
                request.method.as_str()
            };
            Some(
                method
                    .parse::<Method>()
                    .map_err(|_| Status::unknown("invalid request method"))?,
            )
        } else {
            None
        };
        if !go_request_uri_has_valid_escapes(&request.uri, phase) {
            return Err(Status::unknown("invalid request URI"));
        }
        let uri_is_invalid = request.uri.parse::<Uri>().is_err();
        let authority = go_uri_authority(&request.uri, phase);
        let authority_is_invalid =
            authority.is_some_and(|value| !value.is_empty() && value.parse::<Authority>().is_err());
        if !go_request_uri_has_valid_escapes(&request.uri, phase)
            || authority_is_invalid
            || uri_is_invalid
                && authority.is_none()
                && !go_uri_is_valid_without_authority(&request.uri, phase)
        {
            return Err(Status::unknown("invalid request URI"));
        }
        if matches!(phase, Phase::Body)
            && request.uri != "*"
            && !request.uri.starts_with('/')
            && go_uri_scheme_end(&request.uri).is_none()
        {
            return Err(Status::unknown("invalid request URI"));
        }
        let raw_path = go_uri_raw_path(&request.uri, phase);
        let query = go_uri_query(&request.uri, phase);
        let path = go_decode_uri_path(&raw_path);
        let uri = go_uri_projection(&raw_path, query.as_deref())?;
        if matches!(phase, Phase::Body) {
            let method = request.method.as_str();
            let scope = Scope::decoded(&current.categories, &self.exclusions, method, &path);
            return Ok(Decision::from_rule(
                (!body.is_empty() && !self.skip_paths.iter().any(|regex| regex.is_match(&path)))
                    .then(|| {
                        if request.window_continuation {
                            current.rules.request_body_window(&body, "", &scope)
                        } else {
                            current.rules.request_body(&body, "", &scope)
                        }
                    })
                    .flatten(),
            ));
        }
        let method = request_method.expect("request method validated");
        let scope = Scope::decoded(
            &current.categories,
            &self.exclusions,
            method.as_str(),
            &path,
        );
        let mut headers = request.headers()?;
        if !body.is_empty()
            && headers
                .get(header::CONTENT_TYPE)
                .is_none_or(HeaderValue::is_empty)
        {
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        }
        if let Some(rule) = headers
            .get(header::USER_AGENT)
            .map(|value| String::from_utf8_lossy(value.as_bytes()))
            .filter(|value| !value.is_empty())
            .and_then(|value| current.rules.user_agent(&value, &scope))
        {
            return Ok(Decision::from_rule(Some(rule)));
        }
        let normalized = nextjs::path(&uri);
        let next_scope = Scope::decoded(
            &current.categories,
            &self.exclusions,
            method.as_str(),
            &normalized,
        );
        if normalized == "/_next/image"
            && next_scope.permits_check(nextjs::CATEGORY, "nextjs-image-private-target")
            && nextjs::image_target_dns_denied(
                uri.query().unwrap_or_default(),
                &request.nextjs_image_hosts,
                std::time::Duration::from_millis(500),
            )
            .await
        {
            return Ok(Decision::deny(
                nextjs::CATEGORY,
                "nextjs-image-private-target",
            ));
        }
        if let Some(rule) = nextjs::inspect(
            &uri,
            &normalized,
            &method,
            &headers,
            body.len() as u64,
            self.max_inspect_bytes as u64,
            &next_scope,
        ) {
            return Ok(Decision::deny(nextjs::CATEGORY, rule));
        }
        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
            .unwrap_or("text/plain");
        let media = content_type.to_ascii_lowercase();
        if media.contains("xml")
            && (waf::rules::xml_contains_unsupported_entities(&body)
                || waf::rules::xml_contains_xinclude(&body))
        {
            return Ok(Decision::deny("protocol", "xml-entity-not-supported"));
        }
        if !body.is_empty() && media.contains("multipart/form-data") {
            let Some(boundary) = body_inspect::multipart_boundary(content_type) else {
                return Ok(Decision::from_rule(current.rules.request_sample_parts(
                    &raw_path,
                    query.as_deref(),
                    &headers,
                    &body,
                    &media,
                    &scope,
                )));
            };
            let mut text = Vec::new();
            let length = body.len() as u64;
            let scan = body_inspect::inspect_stream(
                Body::from(body.clone()),
                length,
                Some(&boundary),
                None,
                |part| {
                    if !text.is_empty() {
                        text.push(b' ');
                    }
                    text.extend_from_slice(part);
                    Ok::<_, std::convert::Infallible>(())
                },
            )
            .await;
            match scan {
                Err(body_inspect::Failure::UnsafeXml) => {
                    return Ok(Decision::deny("protocol", "xml-entity-not-supported"));
                }
                Err(_) if text.is_empty() => text = body,
                _ => {}
            }
            return Ok(Decision::from_rule(current.rules.request_sample_parts(
                &raw_path,
                query.as_deref(),
                &headers,
                &text,
                "",
                &scope,
            )));
        }
        let body = if [
            "application/x-www-form-urlencoded",
            "application/json",
            "application/xml",
            "text/",
        ]
        .into_iter()
        .any(|kind| media.contains(kind))
        {
            &body
        } else {
            &[][..]
        };
        Ok(Decision::from_rule(current.rules.request_sample_parts(
            &raw_path,
            query.as_deref(),
            &headers,
            body,
            &media,
            &scope,
        )))
    }

    fn reserve_inspection(&self, input_bytes: usize) -> Result<OwnedSemaphorePermit, Status> {
        let units = input_bytes.saturating_mul(8).div_ceil(1024).max(1);
        let units = u32::try_from(units)
            .map_err(|_| Status::resource_exhausted("rule-engine inspection memory unavailable"))?;
        self.inspection_memory
            .clone()
            .try_acquire_many_owned(units)
            .map_err(|_| Status::resource_exhausted("rule-engine inspection memory unavailable"))
    }
}

#[derive(Default)]
struct Inspection {
    client_ip: String,
    method: String,
    uri: String,
    header: Option<HashMap<String, Option<Vec<Option<String>>>>>,
    body: Option<String>,
    window_continuation: bool,
    status: i64,
    rules_version: Option<u64>,
    nextjs_image_hosts: Vec<String>,
}

impl<'de> Deserialize<'de> for Inspection {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct InspectionVisitor;

        impl<'de> Visitor<'de> for InspectionVisitor {
            type Value = Inspection;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an inspection request object or null")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Inspection::default())
            }

            fn visit_map<M>(self, mut fields: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut request = Inspection::default();
                while let Some(key) = fields.next_key::<String>()? {
                    let field = [
                        "client_ip",
                        "method",
                        "uri",
                        "header",
                        "body",
                        "window_continuation",
                        "status",
                        "rules_version",
                        "nextjs_image_hosts",
                    ]
                    .into_iter()
                    .find(|field| waf::module::go_json_field_eq(&key, field));
                    match field {
                        Some("client_ip") => {
                            if let Some(value) = fields.next_value::<Option<String>>()? {
                                request.client_ip = value;
                            }
                        }
                        Some("method") => {
                            if let Some(value) = fields.next_value::<Option<String>>()? {
                                request.method = value;
                            }
                        }
                        Some("uri") => {
                            if let Some(value) = fields.next_value::<Option<String>>()? {
                                request.uri = value;
                            }
                        }
                        Some("header") => {
                            let value = fields
                                .next_value::<Option<HashMap<String, Option<Vec<Option<String>>>>>>(
                                )?;
                            if let Some(value) = value {
                                request
                                    .header
                                    .get_or_insert_with(HashMap::new)
                                    .extend(value);
                            } else {
                                request.header = None;
                            }
                        }
                        Some("body") => {
                            request.body = fields.next_value::<Option<String>>()?;
                        }
                        Some("window_continuation") => {
                            request.window_continuation =
                                fields.next_value::<Option<bool>>()?.unwrap_or(false);
                        }
                        Some("status") => {
                            if let Some(value) = fields.next_value::<Option<i64>>()? {
                                request.status = value;
                            }
                        }
                        Some("rules_version") => {
                            request.rules_version = fields.next_value::<Option<u64>>()?;
                        }
                        Some("nextjs_image_hosts") => {
                            request.nextjs_image_hosts = fields
                                .next_value::<Option<Vec<String>>>()?
                                .unwrap_or_default();
                        }
                        _ => {
                            let _: IgnoredAny = fields.next_value()?;
                        }
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(InspectionVisitor)
    }
}

impl Inspection {
    fn headers(&self) -> Result<HeaderMap, Status> {
        let mut result = HeaderMap::new();
        for (name, values) in self.header.iter().flatten() {
            let Some(canonical) = go_canonical_header_name(name) else {
                continue;
            };
            if canonical != *name {
                continue;
            }
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| Status::unknown("invalid header name"))?;
            for value in values.iter().flat_map(|values| values.iter()) {
                let value = value.as_deref().unwrap_or_default();
                result.append(
                    name.clone(),
                    HeaderValue::from_str(value)
                        .map_err(|_| Status::unknown("invalid header value"))?,
                );
            }
        }
        Ok(result)
    }
}

fn go_canonical_header_name(name: &str) -> Option<String> {
    HeaderName::from_bytes(name.as_bytes()).ok()?;
    let mut uppercase = true;
    Some(
        name.bytes()
            .map(|byte| {
                let result = if uppercase {
                    byte.to_ascii_uppercase()
                } else {
                    byte.to_ascii_lowercase()
                };
                uppercase = byte == b'-';
                result
            })
            .map(char::from)
            .collect(),
    )
}

#[derive(Clone, Copy)]
enum Phase {
    Request,
    Body,
    Response,
    ResponseHeaders,
}

#[derive(Serialize)]
struct Decision {
    allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

impl Decision {
    fn deny(category: &str, rule: &str) -> Self {
        Self {
            allowed: false,
            status: Some(403),
            reason: Some(format!("{category}:{rule}")),
        }
    }

    fn from_rule(rule: Option<&Rule>) -> Self {
        match rule {
            Some(rule) => Self::deny(&rule.category, &rule.name),
            None => Self {
                allowed: true,
                status: None,
                reason: None,
            },
        }
    }
}

#[derive(Serialize)]
struct RuleStatus {
    directory: PathBuf,
    version: u64,
    #[serde(with = "rfc3339")]
    loaded_at: OffsetDateTime,
    request_rules: usize,
    response_rules: usize,
    digest: String,
    source_digest: String,
    source_changed: bool,
    categories: HashMap<String, bool>,
    reload_attempts: u64,
    reload_successes: u64,
    reload_failures: u64,
    rollback_available: bool,
    history_depth: usize,
    history_persistent: bool,
    persistent_version: u64,
}

const INSPECTIONS: [(&str, Phase); 4] = [
    ("rules.inspect", Phase::Request),
    ("rules.inspect-body", Phase::Body),
    ("rules.inspect-response", Phase::Response),
    ("rules.inspect-response-headers", Phase::ResponseHeaders),
];

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let mut manifest = Manifest::new("rule-engine", "1.2.0");
    manifest.capabilities = INSPECTIONS
        .iter()
        .map(|(method, _)| *method)
        .chain([
            "rules.settings",
            "rules.status",
            "rules.categories",
            "rules.runtime",
            "rules.reload",
        ])
        .map(str::to_owned)
        .collect();
    manifest.requirements = Some(json!({
        "module": "rule-engine",
        "name": "Security Rule Engine",
        "description": "L7 inspection engine evaluating request and response rules",
        "provides": ["rules.inspect", "rules.inspect-body", "rules.inspect-response", "rules.inspect-response-headers", "rules.settings", "rules.status", "rules.categories", "rules.runtime", "rules.reload"],
        "dependencies": [],
        "emits": ["request.blocked", "security.event"],
        "consumers": ["proxy"],
    }));
    module::run_and_exit(module::run(manifest, |host| {
        let config = module::load_config(host.directory())?;
        let engine = Arc::new(
            RuleEngine::new(config, host.directory())
                .map_err(|error| -> Box<dyn Error> { error })?,
        );
        for (method, phase) in INSPECTIONS {
            let engine = engine.clone();
            host.handle_raw_with_presence(method, move |input, payload_present| {
                let engine = engine.clone();
                let permit = if payload_present {
                    engine.reserve_inspection(input.get().len())
                } else {
                    Err(Status::unknown("unexpected end of JSON input"))
                };
                let input = permit.as_ref().ok().map(|_| input.get().to_owned());
                async move {
                    let _permit = permit?;
                    let input = input.expect("inspection permit acquired");
                    engine.inspect(phase, &input).await
                }
            })?;
        }
        let settings = engine.clone();
        host.handle("rules.settings", move |_| {
            let engine = settings.clone();
            async move {
                let snapshot = engine.snapshot.load();
                Ok(json!({
                    "max_inspect_bytes": engine.max_inspect_bytes,
                    "max_request_body_match_bytes": snapshot.rules.max_request_body_match_bytes(),
                    "max_response_body_match_bytes": snapshot.rules.max_response_body_match_bytes(),
                    "has_response_header_rules": snapshot.rules.has_response_header_targets(),
                    "rules_version": snapshot.version,
                }))
            }
        })?;
        let status = engine.clone();
        host.handle("rules.status", move |_| {
            let status = status.clone();
            blocking(move || Ok(status.status_with(&status.reloads.lock().expect("rule reload"))))
        })?;
        let categories = engine.clone();
        host.handle("rules.categories", move |_| {
            let categories = categories.snapshot.load().categories.clone();
            async move { Ok(categories) }
        })?;
        let runtime = engine.clone();
        host.handle("rules.runtime", move |_| {
            let runtime = runtime.snapshot.load().categories.clone();
            async move { Ok(json!({"mode": "block", "applied_version": 0, "categories": runtime})) }
        })?;
        host.handle("rules.reload", move |_| {
            let engine = engine.clone();
            blocking(move || engine.reload())
        })?;
        Ok(Hooks::default())
    }))
    .await
}

async fn blocking<T: Send + 'static>(
    task: impl FnOnce() -> Result<T, Status> + Send + 'static,
) -> Result<T, Status> {
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|_| Status::internal("rule engine task failed"))?
}
