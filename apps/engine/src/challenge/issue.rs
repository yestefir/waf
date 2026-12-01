use super::*;

impl Challenge {
    pub fn stats(&self) -> serde_json::Value {
        let rejected = self.rejected.lock().expect("challenge stats");
        let verified = self.verified.load(Relaxed);
        serde_json::json!({
            "enabled": true, "pages_issued_total": self.pages.load(Relaxed),
            "verification_attempts_total": self.attempts.load(Relaxed), "verified_total": verified,
            "storage_errors_total": self.storage_errors.load(Relaxed),
            "rejected_total": &*rejected, "replay_entries": self.local.lock().expect("challenge state").used.len(),
            "replay_capacity": self.max_entries, "solve_duration_count": verified,
            "solve_duration_sum_seconds": self.solve_sum_ns.load(Relaxed) as f64 / 1_000_000_000.0,
            "solve_duration_buckets": BUCKETS.iter().zip(&self.solve_buckets).map(|(upper, count)|
                serde_json::json!({"le": *upper as f64 / 1000.0, "count": count.load(Relaxed)})).collect::<Vec<_>>(),
        })
    }

    pub(super) fn record_rejection(&self, reason: &str) {
        *self
            .rejected
            .lock()
            .expect("challenge stats")
            .entry(reason.into())
            .or_default() += 1;
    }

    /// Host pages come first, then the site's, then the global ones.
    fn template_for(&self, scope: &Scope) -> &setup::Page {
        let host = crate::config::normalize_host(scope.host());
        self.host_templates
            .get(&host)
            .or_else(|| self.host_templates.get(&format!("@{}", scope.site)))
            .or_else(|| self.site_templates.get(&scope.site))
            .unwrap_or(&self.template)
    }

    pub fn page(&self, scope: &Scope, ray: &str, assessment: &Assessment) -> Response<Body> {
        let Ok(target) = random_hex() else {
            self.record_rejection("entropy");
            return reject(
                StatusCode::SERVICE_UNAVAILABLE,
                "entropy",
                "challenge unavailable",
            );
        };
        let mode = assessment.mode.label();
        let difficulty = assessment.difficulty;
        let level = assessment.level.label();
        let token = self.sign(&format!(
            "challenge2|{}|{}|{}|{mode}|{target}|{}",
            now_ms(),
            scope.raw_ip,
            difficulty,
            scope.fingerprint
        ));
        let hosts = self
            .site_hosts
            .get(&scope.site)
            .map_or(&[][..], Vec::as_slice);
        let rendered = self.template_for(scope).render(&setup::Facts {
            token: &token,
            difficulty,
            mode,
            target: &target,
            ray,
            risk: level,
            site: &scope.site,
            host: scope.host(),
            hosts,
        });
        let html = match rendered {
            Ok(html) if html.len() <= MAX_PAGE_BYTES => html,
            _ => {
                self.record_rejection("page");
                return reject(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "page",
                    "challenge unavailable",
                );
            }
        };
        self.pages.fetch_add(1, Relaxed);
        (
            StatusCode::SERVICE_UNAVAILABLE,
            [
                ("content-type", "text/html; charset=utf-8"),
                ("cache-control", "no-store"),
                ("x-content-type-options", "nosniff"),
                ("referrer-policy", "same-origin"),
                ("x-waf-challenge", "1"),
                ("x-waf-challenge-level", level),
                ("x-waf-ray", ray),
            ],
            html,
        )
            .into_response()
    }

    pub fn can_pass(&self, scope: &Scope, headers: &HeaderMap, assessment: &Assessment) -> bool {
        if assessment.level == risk::Level::Malicious {
            return false;
        }
        let risk = assessment.signal.cutoff();
        let now = now_ms();
        if assessment.signal.vouched_at > risk
            && assessment.signal.observed_at <= now - self.risky_ttl * 1_000
        {
            return true;
        }
        let cookies = headers.get_all(header::COOKIE);
        let cookie_count = cookies
            .iter()
            .map(|value| {
                value
                    .as_bytes()
                    .iter()
                    .filter(|byte| **byte == b';')
                    .count()
                    + 1
            })
            .sum::<usize>();
        if max_cookie_count().is_some_and(|limit| cookie_count > limit) {
            return false;
        }
        cookies
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|header| header.split(';'))
            .filter_map(|pair| pair.trim().split_once('='))
            .filter_map(|(key, value)| {
                let value = value
                    .strip_prefix('"')
                    .and_then(|value| value.strip_suffix('"'))
                    .unwrap_or(value);
                (key.trim() == COOKIE && value.len() <= 2048).then_some(value)
            })
            .any(|token| {
                let Some(payload) = self.decode(token) else {
                    return false;
                };
                let fields: Vec<_> = payload.split('|').collect();
                let ["clearance2", expires, issued, ip, binding, difficulty, mode] =
                    fields.as_slice()
                else {
                    return false;
                };
                let expiry = expires.parse::<i64>().ok();
                let issued = issued.parse::<i64>().ok();
                matches_ip(ip, scope.ip)
                    && *binding == scope.fingerprint
                    && expiry.zip(issued).is_some_and(|(expiry, issued)| {
                        expiry > now / 1000
                            && expiry > issued / 1000
                            && issued > risk
                            && issued <= now + SKEW_MS
                    })
                    && difficulty
                        .parse::<u32>()
                        .is_ok_and(|diff| (assessment.difficulty..=20).contains(&diff))
                    && ProofMode::parse(mode).is_some_and(|mode| mode.satisfies(assessment.mode))
            })
    }
}
