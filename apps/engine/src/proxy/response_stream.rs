use super::*;

pub(super) fn response_inspectable(headers: &HeaderMap) -> bool {
    !response_has_content_encoding(headers) && response_content_type_inspectable(headers)
}

pub(super) fn response_content_type_inspectable(headers: &HeaderMap) -> bool {
    let media = media_type(headers);
    if matches!(
        media.as_str(),
        "application/x-ndjson" | "application/ndjson" | "application/json-seq"
    ) {
        return false;
    }
    if ["text/event-stream", "x-mixed-replace"]
        .into_iter()
        .any(|needle| header_contains_ascii(headers, &header::CONTENT_TYPE, needle))
    {
        return false;
    }
    media != "multipart/x-mixed-replace"
}

pub(super) fn response_streaming_content_type(headers: &HeaderMap) -> bool {
    matches!(
        media_type(headers).as_str(),
        "text/event-stream"
            | "application/x-ndjson"
            | "application/ndjson"
            | "application/json-seq"
            | "multipart/x-mixed-replace"
    )
}

pub(super) fn response_has_content_encoding(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_ENCODING).iter();
    let Some(first) = values.next() else {
        return false;
    };
    !first.as_bytes().is_empty() || values.next().is_some()
}

pub(super) fn response_record_kind(headers: &HeaderMap) -> Option<ResponseRecordKind> {
    match media_type(headers).as_str() {
        "text/event-stream" => Some(ResponseRecordKind::Sse),
        "application/x-ndjson" | "application/ndjson" => Some(ResponseRecordKind::Ndjson),
        "application/json-seq" => Some(ResponseRecordKind::JsonSeq),
        _ => None,
    }
}

impl ResponseRecordScanner {
    pub(super) async fn event(&mut self, category: &str, rule: &str, severity: &str, action: &str) {
        self.events.record_response_stream_rule(
            &self.site,
            self.client_ip,
            self.method.as_str(),
            self.uri.path(),
            category,
            rule,
            severity,
            action,
            &self.user_agent,
        );
        if action == "blocked"
            && let Some(challenge) = &self.challenge
        {
            challenge.observe(
                &self.site,
                self.client_ip,
                challenge::Observation::Blocked,
                self.database.as_deref(),
            );
            challenge.persist_blocked_risk(self.client_ip).await;
        }
        self.matched = true;
    }

    pub(super) async fn inspect_record(&mut self, record: &Bytes) -> Result<(), std::io::Error> {
        let mut sample = BytesMut::with_capacity(self.carry.len() + record.len());
        sample.extend_from_slice(&self.carry);
        sample.extend_from_slice(record);
        let sample = sample.freeze();
        let event_data = matches!(self.kind, ResponseRecordKind::Sse)
            .then(|| sse_event_data(record, self.first_record))
            .flatten();
        let local_match = {
            let scope = Scope::new(
                &self.categories,
                &self.exclusions,
                &self.method,
                self.uri.path(),
            );
            self.rules
                .response_body_media(i64::from(self.status.as_u16()), record, &self.media, &scope)
                .or_else(|| {
                    (!self.carry.is_empty())
                        .then(|| {
                            self.rules.response_body_media(
                                i64::from(self.status.as_u16()),
                                &sample,
                                &self.media,
                                &scope,
                            )
                        })
                        .flatten()
                })
                .or_else(|| {
                    event_data.as_deref().and_then(|data| {
                        self.rules.response_body_media(
                            i64::from(self.status.as_u16()),
                            data,
                            &self.media,
                            &scope,
                        )
                    })
                })
                .map(|rule| {
                    (
                        rule.name.clone(),
                        rule.category.clone(),
                        rule.severity.clone(),
                    )
                })
        };
        if let Some((name, category, severity)) = local_match {
            let action = if self.mode == Mode::Block {
                "blocked"
            } else {
                "monitored"
            };
            self.event(&category, &name, &severity, action).await;
            if self.mode == Mode::Block {
                return Err(std::io::Error::other("response stream rule matched"));
            }
        }
        if let Some(clients) = self.modules.clone() {
            let inspection = Inspection::response(
                &self.site,
                self.client_ip,
                self.method.as_str(),
                &self.uri,
                self.rules_version,
            );
            let result = clients
                .windows(
                    &inspection,
                    SamplePhase::Response(self.status, &self.uri, &self.media),
                    record,
                )
                .await;
            let result =
                if matches!(&result, Ok(decision) if decision.allowed) && !self.carry.is_empty() {
                    clients
                        .windows(
                            &inspection,
                            SamplePhase::Response(self.status, &self.uri, &self.media),
                            &sample,
                        )
                        .await
                } else {
                    result
                };
            let result = if matches!(&result, Ok(decision) if decision.allowed)
                && let Some(data) = event_data.as_deref()
            {
                clients
                    .windows(
                        &inspection,
                        SamplePhase::Response(self.status, &self.uri, &self.media),
                        data,
                    )
                    .await
            } else {
                result
            };
            match result {
                Ok(decision) if decision.allowed => {}
                Ok(decision) => {
                    let reason = decision
                        .reason
                        .as_deref()
                        .unwrap_or("response-rule-matched");
                    let (category, rule) =
                        reason.split_once(':').unwrap_or(("rule-engine", reason));
                    let action = if self.mode == Mode::Block {
                        "blocked"
                    } else {
                        "monitored"
                    };
                    self.event(category, rule, "high", action).await;
                    if self.mode == Mode::Block {
                        return Err(std::io::Error::other("response stream rule matched"));
                    }
                }
                Err(status) => {
                    let action = if self.mode == Mode::Block {
                        "blocked"
                    } else {
                        "monitored"
                    };
                    self.event(
                        "rule-engine",
                        "stream-inspection-unavailable",
                        "high",
                        action,
                    )
                    .await;
                    if self.mode == Mode::Block {
                        return Err(std::io::Error::other(status));
                    }
                }
            }
        }
        let keep = self.carry_bytes.min(sample.len());
        self.carry.clear();
        self.carry
            .extend_from_slice(&sample[sample.len().saturating_sub(keep)..]);
        self.first_record = false;
        Ok(())
    }
}

pub(super) fn sse_event_data(record: &[u8], first_record: bool) -> Option<Vec<u8>> {
    let mut bytes = if first_record {
        record.strip_prefix(b"\xef\xbb\xbf").unwrap_or(record)
    } else {
        record
    };
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let line_end = bytes
            .iter()
            .position(|byte| matches!(byte, b'\r' | b'\n'))
            .unwrap_or(bytes.len());
        let line = &bytes[..line_end];
        bytes = &bytes[line_end..];
        if bytes.starts_with(b"\r\n") {
            bytes = &bytes[2..];
        } else if !bytes.is_empty() {
            bytes = &bytes[1..];
        }
        let Some(value) = line.strip_prefix(b"data") else {
            continue;
        };
        let value = if let Some(value) = value.strip_prefix(b":") {
            value.strip_prefix(b" ").unwrap_or(value)
        } else if value.is_empty() {
            b""
        } else {
            continue;
        };
        fields.push(value);
    }
    if fields.is_empty() {
        return None;
    }
    let length = fields.iter().map(|field| field.len()).sum::<usize>() + fields.len() - 1;
    let mut data = Vec::with_capacity(length);
    for (index, field) in fields.into_iter().enumerate() {
        if index != 0 {
            data.push(b'\n');
        }
        data.extend_from_slice(field);
    }
    Some(data)
}

pub(super) fn response_record_end(kind: ResponseRecordKind, bytes: &[u8]) -> Option<usize> {
    match kind {
        ResponseRecordKind::Ndjson | ResponseRecordKind::JsonSeq => {
            memchr::memchr(b'\n', bytes).map(|index| index + 1)
        }
        ResponseRecordKind::Sse => {
            let mut start = 0;
            while start < bytes.len() {
                let offset = bytes[start..]
                    .iter()
                    .position(|byte| matches!(byte, b'\r' | b'\n'))?;
                let end = start + offset;
                let delimiter_end = if bytes[end] == b'\r' && bytes.get(end + 1) == Some(&b'\n') {
                    end + 2
                } else {
                    end + 1
                };
                if start == end {
                    return Some(delimiter_end);
                }
                start = delimiter_end;
            }
            None
        }
    }
}

pub(super) fn timeout_response_chunks<S>(
    input: S,
    timeout: Duration,
) -> Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>
where
    S: Stream<Item = reqwest::Result<Bytes>> + Send + 'static,
{
    Box::pin(stream::unfold(
        (Box::pin(input), timeout, false),
        |(mut input, timeout, stopped)| async move {
            if stopped {
                return None;
            }
            match tokio::time::timeout(timeout, input.next()).await {
                Ok(Some(Ok(chunk))) => Some((Ok(chunk), (input, timeout, false))),
                Ok(Some(Err(error))) => {
                    Some((Err(std::io::Error::other(error)), (input, timeout, true)))
                }
                Ok(None) => None,
                Err(_) => Some((
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream response body timed out",
                    )),
                    (input, timeout, true),
                )),
            }
        },
    ))
}

pub(super) fn inspect_response_records(
    input: Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>>,
    mut scanner: ResponseRecordScanner,
) -> Pin<Box<dyn Stream<Item = Result<Bytes, std::io::Error>> + Send>> {
    scanner.input = input;
    Box::pin(stream::unfold(scanner, |mut scanner| async move {
        if scanner.finished {
            return None;
        }
        loop {
            if let Some(end) = response_record_end(scanner.kind, &scanner.pending) {
                if end > scanner.max_record_bytes {
                    scanner
                        .event("limit", "response-record-too-large", "high", "blocked")
                        .await;
                    scanner.finished = true;
                    return Some((
                        Err(std::io::Error::other(
                            "response stream record exceeds inspection limit",
                        )),
                        scanner,
                    ));
                }
                let record = scanner.pending.split_to(end).freeze();
                if let Err(error) = scanner.inspect_record(&record).await {
                    scanner.finished = true;
                    return Some((Err(error), scanner));
                }
                return Some((Ok(record), scanner));
            }
            if scanner.pending.len() > scanner.max_record_bytes {
                scanner
                    .event("limit", "response-record-too-large", "high", "blocked")
                    .await;
                scanner.finished = true;
                return Some((
                    Err(std::io::Error::other(
                        "response stream record exceeds inspection limit",
                    )),
                    scanner,
                ));
            }
            if !scanner.chunk.is_empty() {
                let room = scanner
                    .max_record_bytes
                    .saturating_add(1)
                    .saturating_sub(scanner.pending.len());
                let count = scanner.chunk.len().min(room);
                scanner.pending.extend_from_slice(&scanner.chunk[..count]);
                scanner.chunk = scanner.chunk.slice(count..);
                continue;
            }
            match scanner.input.next().await {
                Some(Ok(chunk)) => scanner.chunk = chunk,
                Some(Err(error)) => {
                    scanner.finished = true;
                    return Some((Err(std::io::Error::other(error)), scanner));
                }
                None if !scanner.pending.is_empty() => {
                    let record = scanner.pending.split().freeze();
                    scanner.finished = true;
                    if let Err(error) = scanner.inspect_record(&record).await {
                        return Some((Err(error), scanner));
                    }
                    return Some((Ok(record), scanner));
                }
                None => {
                    scanner.finished = true;
                    if !scanner.matched
                        && let Some(challenge) = &scanner.challenge
                    {
                        challenge.observe(
                            &scanner.site,
                            scanner.client_ip,
                            challenge::Observation::Clean,
                            scanner.database.as_deref(),
                        );
                    }
                    return None;
                }
            }
        }
    }))
}
