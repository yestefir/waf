use super::*;

impl<'a> Inspection<'a> {
    pub fn new(site: &'a str, ip: IpAddr, request: &Request<Body>, target: &Uri) -> Self {
        Self {
            site,
            client_ip: ip,
            method: request.method().as_str().into(),
            uri: target
                .path_and_query()
                .map_or("/", |uri| uri.as_str())
                .into(),
            header: encode_headers(request.headers(), |_| true),
            nextjs_image_hosts: Vec::new(),
            rule_packs: Vec::new(),
            nextjs_max_action_bytes: None,
            rules_version: None,
        }
    }

    pub fn set_rules_version(&mut self, version: Option<u64>) {
        self.rules_version = version;
    }

    pub fn set_rule_packs(
        &mut self,
        packs: &[waf::rule_packs::Pack],
        hosts: &[String],
        max_action_bytes: u64,
    ) {
        self.rule_packs = packs.to_vec();
        if packs.contains(&waf::rule_packs::Pack::Nextjs) {
            self.nextjs_image_hosts = hosts.to_vec();
            self.nextjs_max_action_bytes = Some(max_action_bytes);
        }
    }

    pub fn response(
        site: &'a str,
        ip: IpAddr,
        method: &str,
        uri: &Uri,
        version: Option<u64>,
    ) -> Inspection<'a> {
        Inspection {
            site,
            client_ip: ip,
            method: method.to_owned(),
            uri: uri
                .path_and_query()
                .map_or("/", |uri| uri.as_str())
                .to_owned(),
            header: Headers::default(),
            nextjs_image_hosts: Vec::new(),
            rule_packs: Vec::new(),
            nextjs_max_action_bytes: None,
            rules_version: version,
        }
    }
}

impl Clients {
    pub async fn inspect(
        &self,
        inspect: &Inspection<'_>,
        sample: &[u8],
        content_type: Option<&str>,
    ) -> Result<Decision, Status> {
        let mut inspect = inspect.clone();
        if let Some(value) = content_type {
            inspect
                .header
                .insert("Content-Type".into(), vec![value.into()]);
        }
        #[derive(Serialize)]
        struct Sample<'a> {
            #[serde(flatten)]
            inspect: Inspection<'a>,
            body: String,
        }
        timed_call(
            "rule-engine",
            &self.rules,
            "rules.inspect",
            Sample {
                inspect,
                body: STANDARD.encode(sample),
            },
            self.timeout,
        )
        .await
    }

    pub async fn inspect_websocket(
        &self,
        site: &str,
        client_ip: IpAddr,
        method: &str,
        uri: &Uri,
        sample: &[u8],
        response: bool,
    ) -> Result<Decision, Status> {
        if sample.len() > self.sample_bytes {
            return Err(Status::out_of_range(
                "WebSocket message exceeds the rule inspection limit",
            ));
        }
        let inspect = Inspection {
            site,
            client_ip,
            method: method.into(),
            uri: uri.to_string(),
            header: Headers::default(),
            nextjs_image_hosts: Vec::new(),
            rule_packs: Vec::new(),
            nextjs_max_action_bytes: None,
            rules_version: None,
        };
        let mut input =
            serde_json::to_value(&inspect).map_err(|_| Status::internal("invalid rule payload"))?;
        input
            .as_object_mut()
            .expect("inspection object")
            .remove("header");
        input["body"] = Value::String(STANDARD.encode(sample));
        let rpc = if response {
            input["status"] = json!(StatusCode::OK.as_u16());
            input["uri"] = json!(percent_decode_str(uri.path()).decode_utf8_lossy());
            "rules.inspect-response"
        } else {
            "rules.inspect-body"
        };
        timed_call("rule-engine", &self.rules, rpc, &input, self.timeout).await
    }

    pub async fn windows(
        &self,
        inspect: &Inspection<'_>,
        phase: SamplePhase<'_>,
        mut bytes: &[u8],
    ) -> Result<Decision, Status> {
        let (window_size, overlap) = match phase {
            SamplePhase::Body => (
                self.sample_bytes,
                crate::body_inspect::MAX_REQUEST_BODY_OVERLAP.min(self.sample_bytes / 2),
            ),
            SamplePhase::Response(_, _, _) => {
                let window = self.sample_bytes.max(4097);
                (
                    window,
                    crate::rules::MAX_BASE64_RULE_OVERLAP_BYTES.min(window.saturating_sub(1)),
                )
            }
        };
        let mut input =
            serde_json::to_value(inspect).map_err(|_| Status::internal("invalid rule payload"))?;
        let method = match phase {
            SamplePhase::Body => {
                input
                    .as_object_mut()
                    .expect("inspection object")
                    .remove("header");
                "rules.inspect-body"
            }
            SamplePhase::Response(status, uri, media) => {
                input
                    .as_object_mut()
                    .expect("inspection object")
                    .remove("header");
                input["header"] = json!({"Content-Type": [media]});
                input["status"] = json!(status.as_u16());
                input["uri"] = json!(percent_decode_str(uri.path()).decode_utf8_lossy());
                "rules.inspect-response"
            }
        };
        let mut continuation = false;
        loop {
            let end = window_size.min(bytes.len());
            input["body"] = Value::String(STANDARD.encode(&bytes[..end]));
            input["window_continuation"] = json!(continuation);
            let decision: Decision =
                timed_call("rule-engine", &self.rules, method, &input, self.timeout).await?;
            if !decision.allowed || end == bytes.len() {
                return Ok(decision);
            }
            bytes = &bytes[end - overlap..];
            continuation = true;
        }
    }

    pub async fn rule_scan_settings(
        &self,
    ) -> Result<(Option<usize>, Option<usize>, Option<u64>, bool), Status> {
        let settings: RuleSettings = timed_call(
            "rule-engine",
            &self.rules,
            "rules.settings",
            (),
            self.timeout,
        )
        .await?;
        Ok((
            settings.max_request_body_match_bytes,
            settings.max_response_body_match_bytes,
            settings.rules_version,
            settings.has_response_header_rules,
        ))
    }

    pub async fn inspect_response_headers(
        &self,
        site: &str,
        client_ip: IpAddr,
        method: &str,
        uri: &Uri,
        status: StatusCode,
        headers: &HeaderMap,
        rules_version: Option<u64>,
    ) -> Result<Decision, Status> {
        let inspection = Inspection::response(site, client_ip, method, uri, rules_version);
        let mut input = serde_json::to_value(inspection)
            .map_err(|_| Status::internal("invalid rule payload"))?;
        input["header"] = serde_json::to_value(encode_headers(headers, |_| true))
            .map_err(|_| Status::internal("invalid response headers"))?;
        input["status"] = json!(status.as_u16());
        input["uri"] = json!(percent_decode_str(uri.path()).decode_utf8_lossy());
        input["body"] = json!("");
        timed_call(
            "rule-engine",
            &self.rules,
            "rules.inspect-response-headers",
            &input,
            self.timeout,
        )
        .await
    }
}
