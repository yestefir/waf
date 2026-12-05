use super::*;

impl RuleSet {
    pub fn request_head(&self, uri: &Uri, headers: &HeaderMap, scope: &Scope<'_>) -> Option<&Rule> {
        self.request_sample(uri, headers, &[], "", scope)
    }

    pub fn request_sample(
        &self,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
        media: &str,
        scope: &Scope<'_>,
    ) -> Option<&Rule> {
        self.request_sample_parts(uri.path(), uri.query(), headers, body, media, scope)
    }

    pub fn request_sample_parts(
        &self,
        raw_path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        body: &[u8],
        media: &str,
        scope: &Scope<'_>,
    ) -> Option<&Rule> {
        let body = (!body.is_empty()).then(|| inspectable_text(body, media));
        if self.requests.is_empty() {
            return body
                .as_deref()
                .and_then(|body| self.stored_leak(body, scope));
        }
        let decoded_path = percent_decode_str(raw_path).decode_utf8_lossy();
        let mut inputs = vec![
            (Target::Path, decode(raw_path)),
            (Target::Path, decode(&decoded_path)),
        ];
        if let Some(query) = query {
            push_decoded_request_input(&mut inputs, Target::Query, query);
        }
        let mut raw_url_inputs = Vec::new();
        let mut names = headers.keys().collect::<Vec<_>>();
        names.sort_unstable_by_key(|name| name.as_str());
        for name in names {
            let canonical = canonical_header_name(name.as_str());
            for value in headers.get_all(name) {
                let value = String::from_utf8_lossy(value.as_bytes());
                if value.is_empty() {
                    continue;
                }
                raw_url_inputs.extend(
                    ssrf_url_targets(&value)
                        .into_iter()
                        .map(|target_value| (Target::Headers, target_value)),
                );
                push_decoded_request_input(
                    &mut inputs,
                    Target::Headers,
                    &format!("{canonical}: {value}"),
                );
            }
        }
        if let Some(body) = &body {
            push_decoded_request_input(&mut inputs, Target::Body, body);
        }
        let base64_inputs = inputs
            .iter()
            .flat_map(|(target, value)| {
                base64_targets(value, false)
                    .into_iter()
                    .map(|(decoded, binary)| (*target, decoded, binary))
            })
            .collect::<Vec<_>>();
        let base64_url_inputs = base64_inputs
            .iter()
            .filter_map(|(target, value, binary)| {
                let decoded = decode_request_url_layers(value);
                (decoded != *value).then_some((*target, decoded, *binary))
            })
            .collect::<Vec<_>>();
        let mut inputs = inputs
            .into_iter()
            .map(|(target, value)| (target, value, false))
            .collect::<Vec<_>>();
        inputs.extend(base64_inputs);
        inputs.extend(base64_url_inputs);
        let scan_xss = self.requests.iter().any(|rule| {
            rule.category == "xss"
                && inputs.iter().any(|(target, _, _)| {
                    rule.targets(*target) && scope.permits(rule, Some(*target))
                })
        });
        let sqli_targets = inputs
            .iter()
            .filter_map(|(target, value, _)| {
                let enabled = self.requests.iter().any(|rule| {
                    rule.category == "sql_injection"
                        && rule.targets(*target)
                        && scope.permits(rule, Some(*target))
                });
                (enabled && crate::libinjection::is_sqli(value.as_bytes()).unwrap_or(false))
                    .then_some(*target)
            })
            .collect::<Vec<_>>();
        let xss_inputs = if scan_xss {
            inputs
                .iter()
                .flat_map(|(target, value, _)| {
                    xss_entity_targets(value)
                        .into_iter()
                        .map(|value| (*target, value))
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let mut url_inputs = Vec::new();
        url_inputs.extend(raw_url_inputs);
        for (target, value, _) in &inputs {
            url_inputs.extend(
                ssrf_url_targets(value)
                    .into_iter()
                    .map(|target_value| (*target, target_value)),
            );
        }
        url_inputs.extend(
            ssrf_url_targets(raw_path)
                .into_iter()
                .map(|value| (Target::Path, value)),
        );
        if let Some(query) = query {
            url_inputs.extend(
                ssrf_url_targets(query)
                    .into_iter()
                    .map(|value| (Target::Query, value)),
            );
        }
        if let Some(body) = &body {
            url_inputs.extend(
                ssrf_url_targets(body)
                    .into_iter()
                    .map(|value| (Target::Body, value)),
            );
        }
        self.requests
            .iter()
            .find(|rule| {
                let matches_input = inputs.iter().any(|(target, value, binary)| {
                    rule.targets(*target)
                        && scope.permits(rule, Some(*target))
                        && matches_request_input(
                            rule,
                            value,
                            *binary && matches!(target, Target::Headers | Target::Body),
                        )
                });
                matches_input
                    || (rule.category == "sql_injection"
                        && sqli_targets.iter().any(|target| {
                            rule.targets(*target) && scope.permits(rule, Some(*target))
                        }))
                    || (rule.category == "xss"
                        && xss_inputs.iter().any(|(target, value)| {
                            rule.targets(*target)
                                && scope.permits(rule, Some(*target))
                                && rule.matches_nonempty(value)
                        }))
                    || (rule.category == "ssrf"
                        && url_inputs.iter().any(|(target, value)| {
                            rule.targets(*target)
                                && scope.permits(rule, Some(*target))
                                && rule.matches_nonempty(value)
                        }))
            })
            .or_else(|| {
                body.as_deref()
                    .and_then(|body| self.stored_leak(body, scope))
            })
    }

    pub fn user_agent(&self, value: &str, scope: &Scope<'_>) -> Option<&Rule> {
        self.user_agents
            .iter()
            .find(|rule| scope.permits(rule, Some(Target::Headers)) && rule.matches(value))
    }

    pub fn has_request_body_rules(&self, scope: &Scope<'_>) -> bool {
        self.requests
            .iter()
            .any(|rule| rule.targets(Target::Body) && scope.permits(rule, Some(Target::Body)))
            || self.responses.iter().any(|rule| {
                rule.min_status == 0
                    && rule.response_targets(Target::Body)
                    && scope.permits(rule, Some(Target::Body))
            })
    }

    pub fn request_body_requires_full_buffer(&self, scope: &Scope<'_>) -> bool {
        self.requests.iter().any(|rule| {
            rule.targets(Target::Body)
                && scope.permits(rule, Some(Target::Body))
                && rule
                    .maximum_match_bytes
                    .is_none_or(|width| width > MAX_RULE_PATTERN_BYTES)
        }) || self.responses.iter().any(|rule| {
            rule.min_status == 0
                && rule.response_targets(Target::Body)
                && scope.permits(rule, Some(Target::Body))
                && rule
                    .maximum_match_bytes
                    .is_none_or(|width| width > MAX_RULE_PATTERN_BYTES)
        })
    }

    pub fn max_request_body_match_bytes(&self) -> Option<usize> {
        let mut maximum = Some(0);
        for rule in self
            .requests
            .iter()
            .filter(|rule| rule.targets(Target::Body))
            .chain(
                self.responses
                    .iter()
                    .filter(|rule| rule.min_status == 0 && rule.response_targets(Target::Body)),
            )
        {
            maximum = maximum
                .zip(rule.maximum_match_bytes)
                .map(|(left, right)| left.max(right));
            if maximum.is_none() {
                break;
            }
        }
        maximum
    }

    pub fn request_body(&self, body: &[u8], media: &str, scope: &Scope<'_>) -> Option<&Rule> {
        self.request_body_inner(body, media, scope, false)
    }

    pub fn request_body_window(
        &self,
        body: &[u8],
        media: &str,
        scope: &Scope<'_>,
    ) -> Option<&Rule> {
        self.request_body_inner(body, media, scope, true)
    }

    pub(super) fn request_body_inner(
        &self,
        body: &[u8],
        media: &str,
        scope: &Scope<'_>,
        align_partial_prefix: bool,
    ) -> Option<&Rule> {
        let text = inspectable_text(body, media);
        let decoded = decode(&text);
        let body_rules = self
            .requests
            .iter()
            .enumerate()
            .filter(|(_, rule)| {
                rule.targets(Target::Body) && scope.permits(rule, Some(Target::Body))
            })
            .collect::<Vec<_>>();
        if body_rules.is_empty() {
            return self.stored_leak(&text, scope);
        }
        let scan_xss = body_rules.iter().any(|(_, rule)| rule.category == "xss");
        let scan_ssrf = body_rules.iter().any(|(_, rule)| rule.category == "ssrf");
        let scan_sqli = body_rules
            .iter()
            .any(|(_, rule)| rule.category == "sql_injection");
        let xss_inputs = if scan_xss {
            xss_entity_targets(&decoded)
        } else {
            Vec::new()
        };
        let mut url_inputs = if scan_ssrf {
            let mut inputs = ssrf_url_targets(&text);
            inputs.extend(ssrf_url_targets(&decoded));
            inputs
        } else {
            Vec::new()
        };
        if scan_ssrf {
            url_inputs.extend(ssrf_url_targets(&decoded));
        }
        let sqli_match = scan_sqli
            && (crate::libinjection::is_sqli(text.as_bytes()).unwrap_or(false)
                || crate::libinjection::is_sqli(decoded.as_bytes()).unwrap_or(false));
        let mut matched = body_rules.iter().find_map(|(index, rule)| {
            (rule.matches_nonempty(&decoded)
                || (rule.category == "sql_injection" && sqli_match)
                || (rule.category == "xss"
                    && xss_inputs.iter().any(|input| rule.matches_nonempty(input)))
                || (rule.category == "ssrf"
                    && url_inputs.iter().any(|url| rule.matches_nonempty(url))))
            .then_some(*index)
        });
        if matched == Some(0) {
            return matched.map(|index| &self.requests[index]);
        }
        for input in [&*text, decoded.as_str()] {
            visit_base64_targets(input, align_partial_prefix, |candidate, binary| {
                let xss_inputs = if scan_xss {
                    xss_entity_targets(candidate)
                } else {
                    Vec::new()
                };
                let url_inputs = if scan_ssrf {
                    ssrf_url_targets(candidate)
                } else {
                    Vec::new()
                };
                let sqli_match = scan_sqli
                    && crate::libinjection::is_sqli(candidate.as_bytes()).unwrap_or(false);
                for (index, rule) in &body_rules {
                    if matched.is_some_and(|matched| *index >= matched) {
                        continue;
                    }
                    if matches_request_input(rule, candidate, binary)
                        || (rule.category == "sql_injection" && sqli_match)
                        || (rule.category == "xss"
                            && xss_inputs.iter().any(|input| rule.matches_nonempty(input)))
                        || (rule.category == "ssrf"
                            && url_inputs.iter().any(|url| rule.matches_nonempty(url)))
                    {
                        matched = Some(*index);
                        if matched == Some(0) {
                            return false;
                        }
                    }
                }
                true
            });
            if matched == Some(0) {
                break;
            }
        }
        matched
            .map(|index| &self.requests[index])
            .or_else(|| self.stored_leak(&text, scope))
    }
}

fn matches_request_input(rule: &Rule, input: &str, binary_base64: bool) -> bool {
    // A zero inside decoded binary data can belong to a signature, not a path.
    // Keep checking explicit percent-encoded markers and leave other rules intact.
    if binary_base64 && rule.name == "traversal-null-byte" {
        input.split('\0').any(|part| rule.matches_nonempty(part))
    } else {
        rule.matches_nonempty(input)
    }
}
