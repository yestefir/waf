//! The response body on its way to the client, with its permits and deadlines.

use super::*;

impl<'a> Exchange<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn deliver<S>(
        &self,
        admitted: &Admitted<'a>,
        module_rule_settings: Option<ModuleRules>,
        plan: ResponsePlan,
        status: StatusCode,
        request_user_agent: String,
        prefix: Bytes,
        remainder: Bytes,
        upstream_stream: S,
        response_body_timeout: Duration,
        permits: Permits,
        rules: &RuleSet,
        method: &Method,
    ) -> Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>
    where
        S: Stream<Item = reqwest::Result<Bytes>> + Send + 'static,
    {
        let &Exchange {
            state,
            site,
            mode,
            client_ip,
            ..
        } = self;
        let target_uri = admitted.target_uri.clone();
        let upload_deadline = admitted.upload_deadline;
        let ResponsePlan {
            inspect_stream_response,
            response_media,
            stream_kind,
            response_carry_bytes,
            response_inspection_limit,
            ..
        } = plan;
        let response_stream: Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>> =
            if inspect_stream_response {
                let scanner = ResponseRecordScanner {
                    input: Box::pin(stream::empty::<Result<Bytes, std::io::Error>>()),
                    kind: stream_kind.expect("stream response kind"),
                    media: response_media,
                    first_record: true,
                    chunk: Bytes::new(),
                    pending: BytesMut::new(),
                    carry: BytesMut::new(),
                    max_record_bytes: response_inspection_limit,
                    carry_bytes: response_carry_bytes,
                    finished: false,
                    matched: false,
                    rules: rules.clone(),
                    categories: state.categories.clone(),
                    exclusions: state.exclusions.clone(),
                    method: method.clone(),
                    uri: target_uri.clone(),
                    status,
                    site: site.site.name.clone(),
                    client_ip,
                    user_agent: request_user_agent,
                    mode,
                    events: state.events.clone(),
                    challenge: state.challenge.clone(),
                    database: state.events.database.clone(),
                    modules: state.modules.clone(),
                    rules_version: module_rule_settings.and_then(|(_, _, version, _)| version),
                };
                let upstream_stream =
                    timeout_response_chunks(upstream_stream, response_body_timeout);
                let scanned = inspect_response_records(upstream_stream, scanner);
                Box::pin(scanned.map(move |chunk| {
                    let _permits = &permits;
                    chunk
                }))
            } else {
                let forwarded = stream::iter(
                    [prefix, remainder]
                        .into_iter()
                        .filter(|bytes| !bytes.is_empty())
                        .map(Ok),
                )
                .chain(upstream_stream)
                .map(move |chunk| {
                    let _permits = &permits;
                    chunk
                });
                Box::pin(forwarded.map(|item| item.map_err(std::io::Error::other)))
            };
        let response_stream = if let Some(deadline) = upload_deadline {
            let input = Box::pin(response_stream.map(|item| item.map_err(std::io::Error::other)));
            Box::pin(stream::unfold(
                (input, deadline, false),
                |(mut input, deadline, stopped)| async move {
                    if stopped {
                        return None;
                    }
                    let (item, stopped) = tokio::select! {
                        biased;
                        () = tokio::time::sleep_until(deadline) => (
                            Some(Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "upload timed out",
                            ))),
                            true,
                        ),
                        item = input.next() => (item, false),
                    };
                    item.map(|item| (item, (input, deadline, stopped)))
                },
            )) as Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>
        } else if inspect_stream_response {
            response_stream
        } else {
            Box::pin(stream::unfold(
                (response_stream, false),
                move |(mut input, stopped)| async move {
                    if stopped {
                        return None;
                    }
                    match timeout(response_body_timeout, input.next()).await {
                        Ok(Some(item)) => Some((item, (input, false))),
                        Ok(None) => None,
                        Err(_) => Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "upstream response body timed out",
                            )),
                            (input, true),
                        )),
                    }
                },
            )) as Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>
        };
        response_stream
    }
}
