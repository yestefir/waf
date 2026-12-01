use super::*;

impl Snapshot {
    pub(super) fn load(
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

impl RuleEngine {
    pub(super) fn new(config: Config, module_dir: &Path) -> Result<Self, RuleError> {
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

    pub(super) fn reload(&self) -> Result<RuleStatus, Status> {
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

    pub(super) fn status_with(&self, reloads: &Reloads) -> RuleStatus {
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

    pub(super) async fn inspect(&self, phase: Phase, input: &str) -> Result<Decision, Status> {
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

    pub(super) fn reserve_inspection(
        &self,
        input_bytes: usize,
    ) -> Result<OwnedSemaphorePermit, Status> {
        let units = input_bytes.saturating_mul(8).div_ceil(1024).max(1);
        let units = u32::try_from(units)
            .map_err(|_| Status::resource_exhausted("rule-engine inspection memory unavailable"))?;
        self.inspection_memory
            .clone()
            .try_acquire_many_owned(units)
            .map_err(|_| Status::resource_exhausted("rule-engine inspection memory unavailable"))
    }
}
