use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fmt, fs, io,
    path::{Path, PathBuf},
    sync::LazyLock,
};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use http::{HeaderMap, Method, Uri};
use percent_encoding::{percent_decode, percent_decode_str};
use regex::{Regex, RegexBuilder};
use regex_syntax::ParserBuilder;
use serde::{Deserialize, Serialize, Serializer, de};

mod go_regex;
use go_regex::*;
pub use go_regex::{go_regex_error, go_regex_pattern};
mod go_validate;
use go_validate::*;
mod go_repeat;
use go_repeat::*;
mod go_normalize;
use go_normalize::*;
mod scope;
use scope::*;
mod loading;
pub use loading::read_files;
use loading::*;
mod json;
mod request;
mod response;
pub use json::{inspectable_text, json_candidate};
mod xml;
use xml::*;
pub use xml::{xml_contains_unsupported_entities, xml_contains_xinclude};
mod decode;
pub use decode::decode;
use decode::*;
mod ssrf;
use ssrf::*;

pub type Files = Vec<(PathBuf, Vec<u8>)>;
pub const GO_REGEX_NEST_LIMIT: u32 = 1000;
pub const GO_REGEX_SIZE_LIMIT: usize = 128 << 20;
pub const MAX_RULE_PATTERN_BYTES: usize = 16 * 1024;
pub const MAX_BASE64_RULE_OVERLAP_BYTES: usize = MAX_RULE_PATTERN_BYTES.div_ceil(3) * 4 + 3;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Request,
    Response,
    UserAgents,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Target {
    Path,
    Query,
    Headers,
    Body,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exclusion {
    #[serde(deserialize_with = "deserialize_regex")]
    path: Regex,
    #[serde(default)]
    categories: HashSet<String>,
    #[serde(default)]
    rules: HashSet<String>,
    #[serde(default, deserialize_with = "deserialize_methods")]
    methods: HashSet<String>,
    #[serde(default)]
    targets: Vec<Target>,
}

pub struct Scope<'a> {
    categories: &'a HashMap<String, bool>,
    matched: Vec<&'a Exclusion>,
    method: &'a str,
}

#[derive(Deserialize)]
struct RuleFile {
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    version: i64,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    kind: String,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    patterns: Vec<Pattern>,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    disable: Vec<String>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Pattern {
    #[serde(alias = "name", deserialize_with = "deserialize_default_on_null")]
    name: String,
    #[serde(alias = "category", deserialize_with = "deserialize_default_on_null")]
    category: String,
    #[serde(alias = "pattern", deserialize_with = "deserialize_default_on_null")]
    pattern: String,
    #[serde(alias = "targets")]
    targets: Option<Vec<String>>,
    #[serde(alias = "severity", serialize_with = "serialize_empty_string")]
    severity: Option<String>,
    #[serde(alias = "description", serialize_with = "serialize_empty_string")]
    description: Option<String>,
    #[serde(
        alias = "min_status",
        default,
        deserialize_with = "deserialize_default_on_null"
    )]
    min_status: i64,
}

#[derive(Deserialize, Serialize)]
pub struct RulePatterns {
    pub requests: Option<Vec<Pattern>>,
    pub responses: Option<Vec<Pattern>>,
    pub user_agents: Option<Vec<Pattern>>,
}

#[derive(Clone)]
pub struct Rule {
    pub name: String,
    pub category: String,
    pub severity: String,
    source_pattern: String,
    regex: Regex,
    maximum_match_bytes: Option<usize>,
    targets: Vec<Target>,
    targets_present: bool,
    min_status: u16,
    description: Option<String>,
}

impl Rule {
    fn matches(&self, input: &str) -> bool {
        self.regex.is_match(input)
    }

    fn matches_nonempty(&self, input: &str) -> bool {
        self.regex
            .find(input)
            .is_some_and(|matched| !matched.as_str().is_empty())
    }

    fn targets(&self, target: Target) -> bool {
        self.targets.is_empty() || self.targets.contains(&target)
    }

    fn response_targets(&self, target: Target) -> bool {
        if !self.targets_present || self.targets.is_empty() {
            target == Target::Body
        } else {
            self.targets.contains(&target)
        }
    }
}

#[derive(Clone, Default)]
pub struct RuleSet {
    requests: Vec<Rule>,
    responses: Vec<Rule>,
    user_agents: Vec<Rule>,
    request_patterns_present: bool,
    response_patterns_present: bool,
    user_agent_patterns_present: bool,
}

impl RuleSet {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JsonEncoding {
    Utf16Be,
    Utf16Le,
    Utf32Be,
    Utf32Le,
}

enum JsonEvent {
    Key(String),
    Value(String),
    Reset,
}

struct JsonObject(Vec<JsonEvent>);

struct JsonArray(Vec<JsonEvent>);

struct JsonObjectVisitor;

struct JsonArrayVisitor;

#[cfg(test)]
mod tests;
