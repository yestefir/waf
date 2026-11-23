use std::{collections::HashSet, error::Error, fmt, fs, path::Path};

use http::{HeaderMap, Uri};
use percent_encoding::percent_decode;
use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, de};

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Request,
    Response,
    UserAgents,
}

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Target {
    Path,
    Query,
    Headers,
    Body,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    version: u32,
    kind: Kind,
    patterns: Vec<Pattern>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pattern {
    name: String,
    category: String,
    pattern: String,
    #[serde(default)]
    targets: Vec<Target>,
    severity: Option<String>,
    #[serde(rename = "description")]
    _description: Option<String>,
    #[serde(default)]
    min_status: u16,
}

pub struct Rule {
    pub name: String,
    pub category: String,
    pub severity: String,
    regex: Regex,
    targets: Vec<Target>,
    min_status: u16,
}

impl Rule {
    fn matches(&self, input: &str) -> bool {
        self.regex
            .find(input.as_bytes())
            .is_some_and(|matched| !matched.is_empty())
    }

    fn targets(&self, target: Target) -> bool {
        self.targets.is_empty() || self.targets.contains(&target)
    }
}

#[derive(Default)]
pub struct RuleSet {
    requests: Vec<Rule>,
    responses: Vec<Rule>,
    user_agents: Vec<Rule>,
}

impl RuleSet {
    pub fn load(dir: &Path) -> Result<Self, Box<dyn Error>> {
        let load = || -> Result<Self, Box<dyn Error>> {
            let mut paths = fs::read_dir(dir)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<Result<Vec<_>, _>>()?;
            paths.retain(|path| {
                path.is_file()
                    && path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| {
                            ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml")
                        })
            });
            paths.sort_unstable();
            if paths.is_empty() {
                return Err("no YAML rule files found".into());
            }
            let mut rules = Self::default();
            let mut seen = HashSet::new();
            for path in paths {
                let doc: RuleFile = serde_yaml::from_str(&fs::read_to_string(&path)?)
                    .map_err(|err| format!("{}: {err}", path.display()))?;
                if doc.version != 1 || doc.patterns.is_empty() {
                    return Err(format!(
                        "{}: expected version 1 and nonempty patterns",
                        path.display()
                    )
                    .into());
                }
                let target = match doc.kind {
                    Kind::Request => &mut rules.requests,
                    Kind::Response => &mut rules.responses,
                    Kind::UserAgents => &mut rules.user_agents,
                };
                for pattern in doc.patterns {
                    let severity = pattern
                        .severity
                        .as_deref()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    let severity = if severity.is_empty() {
                        "medium".into()
                    } else {
                        severity
                    };
                    if pattern.name.trim().is_empty()
                        || pattern.category.trim().is_empty()
                        || pattern.pattern.is_empty()
                        || pattern.pattern.len() > 16 * 1024
                        || !matches!(severity.as_str(), "low" | "medium" | "high" | "critical")
                        || pattern.min_status != 0 && !(100..=599).contains(&pattern.min_status)
                        || !seen.insert(pattern.name.clone())
                    {
                        return Err(format!(
                            "{}: invalid or duplicate rule {:?}",
                            path.display(),
                            pattern.name
                        )
                        .into());
                    }
                    let regex = RegexBuilder::new(&pattern.pattern)
                        .unicode(false)
                        .build()
                        .map_err(|err| {
                            format!("{}: rule {:?}: {err}", path.display(), pattern.name)
                        })?;
                    target.push(Rule {
                        name: pattern.name,
                        category: pattern.category,
                        severity,
                        regex,
                        targets: pattern.targets,
                        min_status: pattern.min_status,
                    });
                }
            }
            Ok(rules)
        };
        load().map_err(|err| format!("rules_dir {}: {err}", dir.display()).into())
    }

    pub fn request_head(&self, uri: &Uri, headers: &HeaderMap) -> Option<&Rule> {
        if self.requests.is_empty() {
            return None;
        }
        let mut inputs = vec![(Target::Path, decode(uri.path()))];
        if let Some(query) = uri.query() {
            inputs.push((Target::Query, decode(query)));
        }
        let mut names = headers.keys().collect::<Vec<_>>();
        names.sort_unstable_by_key(|name| name.as_str());
        for name in names {
            for value in headers.get_all(name) {
                let value = String::from_utf8_lossy(value.as_bytes());
                inputs.push((Target::Headers, decode(&format!("{name}: {value}"))));
            }
        }
        self.requests.iter().find(|rule| {
            inputs
                .iter()
                .any(|(target, value)| rule.targets(*target) && rule.matches(value))
        })
    }

    pub fn user_agent(&self, value: &str) -> Option<&Rule> {
        self.user_agents.iter().find(|rule| rule.matches(value))
    }

    pub fn has_request_body_rules(&self) -> bool {
        self.requests.iter().any(|rule| rule.targets(Target::Body))
            || self.responses.iter().any(|rule| rule.min_status == 0)
    }

    pub fn request_body(&self, body: &[u8], media: &str) -> Option<&Rule> {
        let raw = String::from_utf8_lossy(body);
        let parsed = media
            .contains("json")
            .then(|| serde_json::from_slice::<JsonText>(body).ok())
            .flatten();
        let text = parsed
            .as_ref()
            .map_or(raw.as_ref(), |parsed| parsed.0.as_str());
        let decoded = decode(text);
        self.requests
            .iter()
            .find(|rule| rule.targets(Target::Body) && rule.matches(&decoded))
            .or_else(|| {
                self.responses
                    .iter()
                    .find(|rule| rule.min_status == 0 && rule.matches(text))
            })
    }

    pub fn has_response_rules(&self, status: u16) -> bool {
        self.responses.iter().any(|rule| status >= rule.min_status)
    }

    pub fn response_body(&self, status: u16, body: &[u8]) -> Option<&Rule> {
        let text = String::from_utf8_lossy(body);
        self.responses
            .iter()
            .find(|rule| status >= rule.min_status && rule.matches(&text))
    }
}

fn decode(input: &str) -> String {
    let once = percent_decode(input.replace('+', " ").as_bytes())
        .decode_utf8_lossy()
        .into_owned();
    percent_decode(once.replace('+', " ").as_bytes())
        .decode_utf8_lossy()
        .into_owned()
}

// Visit all object entries, including duplicate keys, in input order.
#[derive(Default)]
struct JsonText(String);

impl<'de> Deserialize<'de> for JsonText {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonText::default())
    }
}

impl JsonText {
    fn append(&mut self, text: &str) {
        if !self.0.is_empty() {
            self.0.push('\u{1f}');
        }
        self.0.push_str(text);
    }
}

impl<'de> de::Visitor<'de> for JsonText {
    type Value = Self;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self, E> {
        Ok(Self(value.to_owned()))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self, E> {
        Ok(Self(value.to_string()))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self, E> {
        Ok(Self(value.to_string()))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self, E> {
        Ok(Self(value.to_string()))
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self, E> {
        Ok(self)
    }

    fn visit_seq<A: de::SeqAccess<'de>>(mut self, mut seq: A) -> Result<Self, A::Error> {
        while let Some(value) = seq.next_element::<Self>()? {
            self.append(&value.0);
        }
        Ok(self)
    }

    fn visit_map<A: de::MapAccess<'de>>(mut self, mut map: A) -> Result<Self, A::Error> {
        while let Some((mut key, value)) = map.next_entry::<String, Self>()? {
            key.push(':');
            self.append(&key);
            self.0.push_str(&value.0);
        }
        Ok(self)
    }
}
