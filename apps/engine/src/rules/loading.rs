use super::*;

pub fn read_files(dir: &Path, optional: bool) -> io::Result<Files> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if optional && err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(io::Error::new(
                err.kind(),
                format!("read rule directory {:?}: {err}", dir.display().to_string()),
            ));
        }
    };
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            continue;
        }
        let path = entry.path();
        if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
        {
            paths.push(path);
        }
    }
    paths.sort_unstable();
    if paths.is_empty() && !optional {
        return Err(io::Error::other(format!(
            "rule directory {:?} contains no YAML files",
            dir.display().to_string()
        )));
    }
    let mut files = Vec::new();
    for path in paths {
        let context = |err: io::Error| {
            io::Error::new(
                err.kind(),
                format!("read rule file {:?}: {err}", path.display().to_string()),
            )
        };
        let data = fs::read(&path).map_err(context)?;
        files.push((path, data));
    }
    Ok(files)
}

pub(super) fn deserialize_default_on_null<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: de::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

pub(super) fn serialize_empty_string<S>(
    value: &Option<String>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(value.as_deref().unwrap_or_default())
}

impl RuleSet {
    pub fn counts(&self) -> (usize, usize) {
        (self.requests.len(), self.responses.len())
    }

    pub fn enabled_inspection_rule_count(&self, categories: &HashMap<String, bool>) -> usize {
        let (requests, responses) = self.enabled_inspection_counts(categories);
        requests + responses
    }

    pub fn enabled_inspection_counts(&self, categories: &HashMap<String, bool>) -> (usize, usize) {
        let enabled = |rule: &&Rule| categories.get(&rule.category).copied().unwrap_or(true);
        (
            self.requests.iter().filter(enabled).count(),
            self.responses.iter().filter(enabled).count(),
        )
    }

    pub fn extend(
        &mut self,
        files: &[(PathBuf, Vec<u8>)],
        seen: &mut HashMap<String, String>,
        overlay: bool,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let mut disabled = HashMap::new();
        for (path, data) in files {
            let source_path = path.display().to_string();
            let doc: RuleFile = serde_yaml::from_slice(data)
                .map_err(|err| format!("parse rule file {source_path:?}: {err}"))?;
            if doc.version != 1 {
                return Err(format!(
                    "rule file {:?}: unsupported version {}",
                    path.display(),
                    doc.version
                )
                .into());
            }
            let kind = match doc.kind.as_str() {
                "request" => Kind::Request,
                "response" => Kind::Response,
                "user_agents" => Kind::UserAgents,
                _ => {
                    return Err(format!(
                        "rule file {:?}: kind must be \"request\", \"response\" or \"user_agents\"",
                        path.display()
                    )
                    .into());
                }
            };
            if !overlay && !doc.disable.is_empty() {
                return Err(format!(
                    "rule file {:?}: disable is only allowed in site rule files",
                    path.display()
                )
                .into());
            }
            if doc.patterns.is_empty() && doc.disable.is_empty() {
                return Err(
                    format!("rule file {:?}: patterns cannot be empty", path.display()).into(),
                );
            }
            for name in doc.disable {
                disabled.insert(name, source_path.clone());
            }
            self.add_patterns(kind, doc.patterns, seen, Some(&source_path))?;
        }
        if let Some((name, path)) = disabled.iter().find(|(name, _)| !seen.contains_key(*name)) {
            return Err(
                format!("rule file {path:?}: disable references unknown rule {name:?}").into(),
            );
        }
        for list in [
            &mut self.requests,
            &mut self.responses,
            &mut self.user_agents,
        ] {
            list.retain(|rule| !disabled.contains_key(&rule.name));
        }
        Ok(())
    }

    pub(super) fn add_patterns(
        &mut self,
        kind: Kind,
        patterns: impl IntoIterator<Item = Pattern>,
        seen: &mut HashMap<String, String>,
        source_path: Option<&str>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        for (index, pattern) in patterns.into_iter().enumerate() {
            let error = |message: String| match source_path {
                Some(path) => format!("rule file {path:?} pattern {index}: {message}"),
                None => format!("stored rules pattern {index}: {message}"),
            };
            if pattern.name.trim().is_empty() {
                return Err(error("name is required".into()).into());
            }
            if pattern.category.trim().is_empty() {
                return Err(error("category is required".into()).into());
            }
            if pattern.pattern.is_empty() {
                return Err(error("pattern is required".into()).into());
            }
            if pattern.pattern.len() > MAX_RULE_PATTERN_BYTES {
                return Err(error("pattern exceeds 16384 bytes".into()).into());
            }
            let severity = pattern
                .severity
                .as_deref()
                .unwrap_or("")
                .trim()
                .chars()
                .map(|character| character.to_lowercase().next().unwrap_or(character))
                .collect::<String>();
            let severity = if severity.is_empty() {
                "medium".into()
            } else {
                severity
            };
            if !matches!(severity.as_str(), "low" | "medium" | "high" | "critical") {
                return Err(error(format!("unsupported severity {severity:?}")).into());
            }
            let source_pattern = pattern.pattern.clone();
            let translated_pattern = go_regex_pattern(&source_pattern);
            let mut parser = ParserBuilder::new();
            let parsed_hir = parser
                .octal(true)
                .nest_limit(GO_REGEX_NEST_LIMIT)
                .build()
                .parse(&translated_pattern)
                .ok();
            let maximum_match_bytes = parsed_hir
                .as_ref()
                .and_then(|hir| hir.properties().maximum_len());
            if parsed_hir
                .as_ref()
                .and_then(|hir| hir.properties().minimum_len())
                == Some(0)
            {
                return Err(error("pattern must match at least one byte".into()).into());
            }
            let regex = RegexBuilder::new(&translated_pattern)
                .octal(true)
                .nest_limit(GO_REGEX_NEST_LIMIT)
                .size_limit(GO_REGEX_SIZE_LIMIT)
                .build()
                .map_err(|err| {
                    error(format!(
                        "invalid regex: {}",
                        go_regex_error(&source_pattern, err)
                    ))
                })?;
            if pattern.min_status != 0 && !(100..=599).contains(&pattern.min_status) {
                return Err(error("min_status must be an HTTP status code".into()).into());
            }
            let targets_present = pattern.targets.is_some();
            let targets = pattern
                .targets
                .unwrap_or_default()
                .into_iter()
                .map(|value| {
                    Target::parse(&value)
                        .ok_or_else(|| error(format!("unsupported target {value:?}")))
                })
                .collect::<Result<Vec<_>, _>>()?;
            if kind == Kind::Response
                && targets_present
                && (targets.is_empty()
                    || targets
                        .iter()
                        .any(|target| !matches!(target, Target::Body | Target::Headers)))
            {
                return Err(
                    error("response targets must include body and/or headers".into()).into(),
                );
            }
            if let Some(previous) = seen.get(&pattern.name) {
                if let Some(path) = source_path {
                    return Err(format!(
                        "duplicate rule name {:?} in {:?} and {:?}",
                        pattern.name, previous, path
                    )
                    .into());
                }
                return Err(error(format!("duplicate rule name {:?}", pattern.name)).into());
            }
            seen.insert(
                pattern.name.clone(),
                source_path.unwrap_or("stored rules").to_owned(),
            );
            let rule = Rule {
                name: pattern.name,
                category: pattern.category,
                severity,
                source_pattern,
                regex,
                maximum_match_bytes,
                targets,
                targets_present,
                min_status: pattern.min_status as u16,
                description: pattern.description,
            };
            match kind {
                Kind::Request => {
                    self.request_patterns_present = true;
                    self.requests.push(rule);
                }
                Kind::Response => {
                    self.response_patterns_present = true;
                    self.responses.push(rule);
                }
                Kind::UserAgents => {
                    self.user_agent_patterns_present = true;
                    self.user_agents.push(rule);
                }
            }
        }
        Ok(())
    }

    pub fn from_patterns(patterns: RulePatterns) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let requests_present = patterns.requests.is_some();
        let responses_present = patterns.responses.is_some();
        let user_agents_present = patterns.user_agents.is_some();
        let mut set = Self {
            request_patterns_present: requests_present,
            response_patterns_present: responses_present,
            user_agent_patterns_present: user_agents_present,
            ..Self::default()
        };
        let mut seen = HashMap::new();
        for (kind, entries) in [
            (Kind::Request, patterns.requests),
            (Kind::Response, patterns.responses),
            (Kind::UserAgents, patterns.user_agents),
        ] {
            set.add_patterns(kind, entries.into_iter().flatten(), &mut seen, None)?;
        }
        Ok(set)
    }

    pub fn patterns(&self) -> RulePatterns {
        let patterns = |rules: &[Rule]| {
            rules
                .iter()
                .map(|rule| Pattern {
                    name: rule.name.clone(),
                    category: rule.category.clone(),
                    pattern: rule.source_pattern.clone(),
                    targets: rule.targets_present.then(|| {
                        rule.targets
                            .iter()
                            .map(|target| target.as_str().to_owned())
                            .collect()
                    }),
                    severity: Some(rule.severity.clone()),
                    description: Some(rule.description.clone().unwrap_or_default()),
                    min_status: i64::from(rule.min_status),
                })
                .collect::<Vec<_>>()
        };
        RulePatterns {
            requests: self
                .request_patterns_present
                .then(|| patterns(&self.requests)),
            responses: self
                .response_patterns_present
                .then(|| patterns(&self.responses)),
            user_agents: self
                .user_agent_patterns_present
                .then(|| patterns(&self.user_agents)),
        }
    }

    pub fn categories(&self) -> impl Iterator<Item = &str> {
        self.requests
            .iter()
            .chain(&self.responses)
            .chain(&self.user_agents)
            .map(|rule| rule.category.as_str())
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.requests
            .iter()
            .chain(&self.responses)
            .chain(&self.user_agents)
            .map(|rule| rule.name.as_str())
    }
}
