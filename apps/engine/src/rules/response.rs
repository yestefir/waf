use super::*;

impl RuleSet {
    pub fn max_response_body_match_bytes(&self) -> Option<usize> {
        self.responses
            .iter()
            .filter(|rule| rule.response_targets(Target::Body))
            .fold(Some(0), |maximum, rule| {
                maximum
                    .zip(rule.maximum_match_bytes)
                    .map(|(left, right)| left.max(right))
            })
    }

    pub fn max_response_body_match_bytes_for(
        &self,
        status: u16,
        scope: &Scope<'_>,
    ) -> Option<usize> {
        self.responses
            .iter()
            .filter(|rule| {
                status >= rule.min_status
                    && rule.response_targets(Target::Body)
                    && scope.permits(rule, Some(Target::Body))
            })
            .fold(Some(0), |maximum, rule| {
                maximum
                    .zip(rule.maximum_match_bytes)
                    .map(|(left, right)| left.max(right))
            })
    }

    pub(super) fn stored_leak(&self, text: &str, scope: &Scope<'_>) -> Option<&Rule> {
        self.responses.iter().find(|rule| {
            rule.min_status == 0
                && rule.response_targets(Target::Body)
                && scope.permits(rule, Some(Target::Body))
                && rule.matches(text)
        })
    }

    pub fn has_response_rules(&self, status: u16, scope: &Scope<'_>) -> bool {
        self.has_response_body_rules(status, scope) || self.has_response_header_rules(status, scope)
    }

    pub fn has_response_body_rules(&self, status: u16, scope: &Scope<'_>) -> bool {
        self.responses.iter().any(|rule| {
            status >= rule.min_status
                && rule.response_targets(Target::Body)
                && scope.permits(rule, Some(Target::Body))
        })
    }

    pub fn has_response_header_rules(&self, status: u16, scope: &Scope<'_>) -> bool {
        self.responses.iter().any(|rule| {
            status >= rule.min_status
                && rule.response_targets(Target::Headers)
                && scope.permits(rule, Some(Target::Headers))
        })
    }

    pub fn has_response_header_targets(&self) -> bool {
        self.responses
            .iter()
            .any(|rule| rule.response_targets(Target::Headers))
    }

    pub fn response_headers(
        &self,
        status: u16,
        headers: &HeaderMap,
        scope: &Scope<'_>,
    ) -> Option<&Rule> {
        let mut names = headers.keys().collect::<Vec<_>>();
        names.sort_unstable_by_key(|name| name.as_str());
        self.responses.iter().find(|rule| {
            status >= rule.min_status
                && rule.response_targets(Target::Headers)
                && scope.permits(rule, Some(Target::Headers))
                && names.iter().any(|name| {
                    let prefix = canonical_header_name(name.as_str());
                    headers.get_all(*name).iter().any(|value| {
                        let value = String::from_utf8_lossy(value.as_bytes());
                        rule.matches_nonempty(&format!("{prefix}: {value}"))
                    })
                })
        })
    }

    pub fn response_body(&self, status: i64, body: &[u8], scope: &Scope<'_>) -> Option<&Rule> {
        self.response_body_media(status, body, "text/plain", scope)
    }

    pub fn response_body_media(
        &self,
        status: i64,
        body: &[u8],
        media: &str,
        scope: &Scope<'_>,
    ) -> Option<&Rule> {
        self.response_body_media_inner(status, body, media, scope, false)
    }

    pub fn response_body_media_window(
        &self,
        status: i64,
        body: &[u8],
        media: &str,
        scope: &Scope<'_>,
        continuation: bool,
    ) -> Option<&Rule> {
        self.response_body_media_inner(status, body, media, scope, continuation)
    }

    pub(super) fn response_body_media_inner(
        &self,
        status: i64,
        body: &[u8],
        media: &str,
        scope: &Scope<'_>,
        continuation: bool,
    ) -> Option<&Rule> {
        let text = inspectable_text(body, media);
        if let Some(rule) = self.response_body_text_rule(status, &text, scope) {
            return Some(rule);
        }
        let mut matched = None;
        visit_base64_targets(&text, continuation, |decoded, _| {
            matched = self.response_body_text_rule(status, decoded, scope);
            matched.is_none()
        });
        matched
    }

    pub(super) fn response_body_text_rule<'a>(
        &'a self,
        status: i64,
        text: &str,
        scope: &Scope<'_>,
    ) -> Option<&'a Rule> {
        self.responses.iter().find(|rule| {
            (status <= 0 || status >= i64::from(rule.min_status))
                && rule.response_targets(Target::Body)
                && scope.permits(rule, Some(Target::Body))
                && rule.matches_nonempty(text)
        })
    }
}
