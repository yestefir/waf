//! Protocol checks, routing and limits that apply before any policy runs.

use super::*;

/// The slot a request holds while it runs: of the site, or granted by a module.
pub(super) type SitePermit = (Option<OwnedSemaphorePermit>, Option<Admission>);

/// What later stages know about an admitted request.
pub(super) struct Admitted<'a> {
    pub upstream: &'a str,
    /// The path and query that rules see and that is forwarded.
    pub target_uri: Uri,
    pub public_crawler_read: bool,
    pub forwarded_proto: HeaderValue,
    pub media: String,
    pub content_length: Option<u64>,
    pub rule_packs: &'a [rule_packs::Pack],
    pub body_limit: u64,
    pub multipart_body_route: bool,
    pub xml_body_route: bool,
    pub upload: bool,
    pub upload_deadline: Option<tokio::time::Instant>,
    pub read_deadline: Option<tokio::time::Instant>,
}

impl Admitted<'_> {
    /// The media type the body is inspected as.
    pub fn inspection_media(&self) -> &str {
        if self.xml_body_route {
            "application/xml"
        } else {
            self.media.as_str()
        }
    }
}

/// The module's limits for this request.
type Policy = Option<modular_proxy::RequestPolicy>;

impl<'a> Exchange<'a> {
    pub(super) async fn admit(
        &self,
        request: &mut Request<Body>,
        read_deadline: Option<tokio::time::Instant>,
    ) -> Stage<(
        Admitted<'a>,
        Option<Handshake>,
        OwnedSemaphorePermit,
        SitePermit,
    )> {
        self.check_request_head(request).await?;
        let (upstream, target_uri) = self.route(request).await?;
        let public_crawler_read = self.first_maintenance_gate(request, &target_uri).await?;
        let (handshake, forwarded_proto, media, content_length) = self.check_framing(request)?;
        let site = &self.site.site;
        let rule_packs = self
            .site
            .packs
            .select(
                site.rule_packs.as_deref(),
                &self.state.upstreams.client,
                &site.upstream,
                site.hosts.first().map(String::as_str),
            )
            .await
            .map_err(|_| {
                let mut response = error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "upstream rule package detection unavailable",
                );
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
                response
            })?;
        let nextjs_active = rule_packs.contains(&rule_packs::Pack::Nextjs);
        let policy = self
            .module_limits(request, content_length, nextjs_active)
            .await?;
        let multipart_body_route = self.state.paths.is_multipart_body(target_uri.path());
        let (body_limit, upload, upload_deadline, read_deadline) = self
            .body_limits(
                request,
                &target_uri,
                &media,
                &policy,
                multipart_body_route,
                nextjs_active,
                content_length,
                read_deadline,
            )
            .await?;
        let permit = self.site_slot(&policy).await?;
        let state = self.state;
        let audit = &self.audit;
        let _request_head_memory = match state
            .inspection_memory
            .reserve(request_head_inspection_bytes(&request, &target_uri))
        {
            Ok(permit) => permit,
            Err(()) => return Err(inspection_memory_unavailable(&audit).await),
        };
        let admitted = Admitted {
            upstream,
            xml_body_route: state.paths.is_xml_body(target_uri.path()),
            target_uri,
            public_crawler_read,
            forwarded_proto,
            media,
            content_length,
            rule_packs,
            body_limit,
            multipart_body_route,
            upload,
            upload_deadline,
            read_deadline,
        };
        Ok((admitted, handshake, _request_head_memory, permit))
    }

    /// Method, target override and the size of the request line and headers.
    async fn check_request_head(&self, request: &mut Request<Body>) -> Stage<()> {
        let &Exchange {
            state,
            site,
            mode,
            modules,
            ..
        } = self;
        let audit = &self.audit;
        if (request.method() == Method::CONNECT
            || matches!(request.method().as_str(), "TRACE" | "TRACK")
            || !method_allowed(&site.site, request.method()))
            && let Some(response) = Detection::UnsupportedMethod
                .apply(&audit, mode, false)
                .await
        {
            return Err(response);
        }
        if has_request_target_override(request.headers())
            && let Some(response) = Detection::RequestTargetOverride
                .apply(&audit, mode, false)
                .await
        {
            return Err(response);
        }
        if modules.is_none() && request.uri().to_string().len() > state.limits.max_url_length {
            return Err(blocked(
                &audit,
                "limit",
                "url-too-long",
                error(
                    StatusCode::URI_TOO_LONG,
                    "request URL exceeds configured limit",
                ),
            )
            .await);
        }
        let header_size: usize = request
            .headers()
            .iter()
            .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
            .sum();
        if modules.is_none() && header_size > state.limits.max_header_bytes {
            return Err(blocked(
                &audit,
                "limit",
                "headers-too-large",
                error(
                    StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                    "request headers exceed configured limit",
                ),
            )
            .await);
        }
        Ok(())
    }

    /// Chooses the upstream and refuses paths the site does not serve.
    async fn route(&self, request: &mut Request<Body>) -> Stage<(&'a str, Uri)> {
        let &Exchange {
            state,
            site,
            modules,
            ..
        } = self;
        let audit = &self.audit;
        let (upstream, target_uri) = match websocket::route(&site.site, request.uri()) {
            Ok(route) => route,
            Err(message) => return Err(error(StatusCode::BAD_REQUEST, message)),
        };
        let challenge_verify = request.uri().path() == challenge::VERIFY_PATH
            && (state.challenge.is_some()
                || modules.is_some_and(|clients| clients.challenge_enabled()));
        if crate::path_policy::canonical_path(request.uri().path()).is_none()
            || crate::path_policy::canonical_path(target_uri.path()).is_none()
        {
            return Err(error(StatusCode::BAD_REQUEST, "non-canonical request path"));
        }
        if !challenge_verify && !site.site.allowed_paths.permits(target_uri.path()) {
            if modules.is_some() {
                crate::proxy_metrics::block("request-limits");
            }
            return Err(blocked(
                &audit,
                "site_path",
                "site-path-not-allowed",
                (
                    StatusCode::NOT_FOUND,
                    [(header::CONTENT_TYPE, "application/json")],
                    r#"{"error":"not found"}"#,
                )
                    .into_response(),
            )
            .await);
        }
        if let Some(clients) = modules {
            clients.record_request().await;
        }
        Ok((upstream, target_uri))
    }

    /// Maintenance for crawlers verified here; returns whether this is a public
    /// read a crawler may be allowed to make.
    async fn first_maintenance_gate(
        &self,
        request: &mut Request<Body>,
        target_uri: &Uri,
    ) -> Stage<bool> {
        let &Exchange {
            state,
            site,
            modules,
            client_ip,
            ..
        } = self;
        let remote_crawler = modules.filter(|clients| clients.crawler_enabled());
        let public_crawler_read = (state.crawler.is_some() || remote_crawler.is_some())
            && state
                .paths
                .seo_readable(target_uri.path(), request.method())
            && (request.uri().path() == target_uri.path()
                || state
                    .paths
                    .seo_readable(request.uri().path(), request.method()));
        let request_headers = request.headers();
        if remote_crawler.is_none()
            && let Some(response) = state
                .local_maintenance(
                    &site.site.name,
                    request.method(),
                    request_headers,
                    target_uri.path(),
                    async {
                        public_crawler_read
                            && state.verified_seo_bot(request_headers, client_ip).await
                    },
                )
                .await
        {
            return Err(response);
        }
        Ok(public_crawler_read)
    }

    /// WebSocket handshake, forwarding metadata and message framing.
    fn check_framing(
        &self,
        mut request: &mut Request<Body>,
    ) -> Stage<(Option<Handshake>, HeaderValue, String, Option<u64>)> {
        let &Exchange {
            state,
            trusted_peer,
            ..
        } = self;
        let handshake = match Handshake::read(&mut request) {
            Ok(handshake) => handshake,
            Err(message) => return Err(error(StatusCode::BAD_REQUEST, message)),
        };
        let forwarded_proto =
            match forwarded_proto(request.headers(), trusted_peer, state.ingress_tls) {
                Ok(protocol) => protocol,
                Err(()) => {
                    return Err(error(
                        StatusCode::BAD_REQUEST,
                        "invalid forwarded protocol metadata",
                    ));
                }
            };
        let media = media_type(request.headers());
        if !request_host_supported(request.headers(), request.version())
            || !request_authority_supported(request.uri(), request.headers(), request.version())
        {
            return Err(error(StatusCode::BAD_REQUEST, "invalid request authority"));
        }
        if !request_framing_supported(request.headers(), request.version()) {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "unsupported request message framing",
            ));
        }
        let content_length = match request_content_length(request.headers()) {
            Ok(length) => length,
            Err(()) => {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "invalid request message framing",
                ));
            }
        };
        Ok((handshake, forwarded_proto, media, content_length))
    }

    async fn module_limits(
        &self,
        request: &mut Request<Body>,
        content_length: Option<u64>,
        nextjs_active: bool,
    ) -> Stage<Policy> {
        let &Exchange { site, modules, .. } = self;
        let audit = &self.audit;
        let policy = if let Some(clients) = modules {
            let input = match Clients::limit_input(
                &site.site.name,
                &request,
                content_length,
                nextjs_active,
            ) {
                Ok(input) => input,
                Err(_) => return Err(error(StatusCode::BAD_REQUEST, "invalid content length")),
            };
            let policy = match clients.limits(input).await {
                Ok(policy) => policy,
                Err(error) => return Err(module_unavailable("request-limits", error)),
            };
            if !policy.decision.allowed {
                return Err(module_rejection(
                    &audit,
                    "request-limits",
                    &policy.decision,
                    false,
                    modules,
                )
                .await);
            }
            if policy.max_body_bytes == 0 {
                return Err(module_unavailable(
                    "request-limits",
                    tonic::Status::failed_precondition("invalid body limit"),
                ));
            }
            Some(policy)
        } else {
            None
        };
        Ok(policy)
    }

    /// The body size limit, and the deadlines that apply to uploads.
    #[allow(clippy::too_many_arguments)]
    async fn body_limits(
        &self,
        request: &mut Request<Body>,
        target_uri: &Uri,
        media: &str,
        policy: &Policy,
        multipart_body_route: bool,
        nextjs_active: bool,
        content_length: Option<u64>,
        mut read_deadline: Option<tokio::time::Instant>,
    ) -> Stage<(
        u64,
        bool,
        Option<tokio::time::Instant>,
        Option<tokio::time::Instant>,
    )> {
        let &Exchange { state, site, .. } = self;
        let audit = &self.audit;
        let (body_limit, upload_body) = match &policy {
            Some(policy) => (policy.max_body_bytes, policy.upload),
            None => body_limit(
                &site.site,
                &state.limits,
                request.headers(),
                target_uri.path(),
                &media,
                multipart_body_route,
                nextjs_active,
            ),
        };
        let upload = upload_body || is_upload_operation(request.method(), target_uri.path());
        let upload_deadline = if upload {
            state
                .upstreams
                .header_timeout(true)
                .map(|limit| tokio::time::Instant::now() + limit)
        } else {
            None
        };
        if upload {
            read_deadline = match (state.read_seconds, upload_deadline) {
                (None, deadline) => deadline,
                (Some(_), Some(deadline)) => {
                    Some(read_deadline.map_or(deadline, |current| current.min(deadline)))
                }
                (Some(_), None) => read_deadline,
            };
        }
        if content_length.is_some_and(|length| length > body_limit) {
            return Err(blocked(&audit, "limit", "body-too-large", body_too_large()).await);
        }
        Ok((body_limit, upload, upload_deadline, read_deadline))
    }

    async fn site_slot(&self, policy: &Policy) -> Stage<SitePermit> {
        let &Exchange { site, modules, .. } = self;
        let audit = &self.audit;
        let admission = match &policy {
            Some(policy) => {
                Admission::acquire(&site.modular_active, policy.max_concurrent_requests)
                    .map(|permit| (None, Some(permit)))
            }
            None => site
                .permits
                .clone()
                .try_acquire_owned()
                .ok()
                .map(|permit| (Some(permit), None)),
        };
        let Some(permit) = admission else {
            let mut response = error(
                StatusCode::SERVICE_UNAVAILABLE,
                "site concurrency limit reached",
            );
            if modules.is_some() {
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
            }
            return Err(blocked(&audit, "limit", "concurrency-limit", response).await);
        };
        Ok(permit)
    }
}
