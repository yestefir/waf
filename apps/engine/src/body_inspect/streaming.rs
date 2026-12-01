use super::*;

pub fn channel() -> (mpsc::Sender<Bytes>, Body) {
    let (tx, rx) = mpsc::channel(2);
    let body = Body::from_stream(stream::unfold(rx, |mut rx| async {
        rx.recv()
            .await
            .map(|bytes| (Ok::<_, std::io::Error>(bytes), rx))
    }));
    (tx, body)
}

pub async fn inspect_stream<E>(
    body: Body,
    length: u64,
    boundary: Option<&str>,
    forward: Option<(mpsc::Sender<Bytes>, CancellationToken)>,
    mut inspect: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), Failure<E>> {
    inspect_stream_async(body, length, boundary, forward, |bytes| {
        ready(inspect(&bytes))
    })
    .await
}

pub async fn inspect_stream_async<E, F: Future<Output = Result<(), E>>>(
    body: Body,
    length: u64,
    boundary: Option<&str>,
    forward: Option<(mpsc::Sender<Bytes>, CancellationToken)>,
    inspect: impl FnMut(Bytes) -> F,
) -> Result<(), Failure<E>> {
    inspect_stream_async_with_length(body, Some(length), boundary, forward, inspect).await
}

pub async fn inspect_stream_async_with_length<E, F: Future<Output = Result<(), E>>>(
    body: Body,
    length: Option<u64>,
    boundary: Option<&str>,
    forward: Option<(mpsc::Sender<Bytes>, CancellationToken)>,
    inspect: impl FnMut(Bytes) -> F,
) -> Result<(), Failure<E>> {
    inspect_stream_async_with_length_and_sample_limit(
        body, length, boundary, forward, WINDOW, inspect,
    )
    .await
}

pub async fn inspect_buffered_multipart<
    E,
    F: Future<Output = Result<(), E>>,
    G: Future<Output = Result<(), E>>,
>(
    body: Bytes,
    boundary: &str,
    mut inspect: impl FnMut(Bytes) -> F,
    mut inspect_archive: impl FnMut(Bytes) -> G,
) -> Result<(), Failure<E>> {
    let max_nested_bytes = body
        .len()
        .saturating_mul(MAX_NESTED_MULTIPART_DEPTH)
        .min(MAX_NESTED_MULTIPART_BYTES);
    let mut pending = vec![(body, boundary.to_owned(), 0usize)];
    let mut parts_remaining = MAX_MULTIPART_PARTS;
    let mut nested_bytes = 0usize;
    while let Some((body, boundary, depth)) = pending.pop() {
        let mut parser = Multipart::with_full_window(
            &boundary,
            body.len().saturating_add(1).max(1),
            parts_remaining,
        );
        let mut windows = Vec::new();
        parser
            .push(&body, true, &mut |sample| {
                windows.push(Bytes::copy_from_slice(sample));
                Ok::<_, ()>(())
            })
            .map_err(|failure| match failure {
                Failure::UnsafeXml => Failure::UnsafeXml,
                Failure::Invalid | Failure::Blocked(()) => Failure::Invalid,
            })?;
        for window in windows {
            inspect(window).await.map_err(Failure::Blocked)?;
        }
        for archive in parser.archive_candidates.drain(..) {
            inspect_archive(archive).await.map_err(Failure::Blocked)?;
        }
        parts_remaining = parts_remaining.saturating_sub(parser.part_count);
        for (nested, boundary) in parser.nested_candidates.drain(..) {
            nested_bytes = nested_bytes.saturating_add(nested.len());
            if depth >= MAX_NESTED_MULTIPART_DEPTH || nested_bytes > max_nested_bytes {
                return Err(Failure::Invalid);
            }
            pending.push((nested, boundary, depth + 1));
        }
    }
    Ok(())
}

pub async fn inspect_stream_async_with_length_and_sample_limit<
    E,
    F: Future<Output = Result<(), E>>,
>(
    body: Body,
    length: Option<u64>,
    boundary: Option<&str>,
    mut forward: Option<(mpsc::Sender<Bytes>, CancellationToken)>,
    sample_limit: usize,
    mut inspect: impl FnMut(Bytes) -> F,
) -> Result<(), Failure<E>> {
    let mut reader = body.into_data_stream();
    let mut scanner = boundary.map_or_else(
        || Scanner::Text(Window::streaming(sample_limit)),
        |boundary| Scanner::Multipart(Box::new(Multipart::new(boundary))),
    );
    let mut received = 0;
    while let Some(item) = reader.next().await {
        let mut chunk = item.map_err(|_| Failure::Invalid)?;
        while !chunk.is_empty() {
            let slice = chunk.split_to(chunk.len().min(STEP));
            received += slice.len() as u64;
            if length.is_some_and(|length| received > length) {
                return Err(Failure::Invalid);
            }
            let mut windows = Vec::new();
            let scanned = scanner.push(
                &slice,
                length.is_some_and(|length| received == length),
                &mut |sample| {
                    windows.push(Bytes::copy_from_slice(sample));
                    Ok::<_, E>(())
                },
            );
            for window in windows {
                inspect(window).await.map_err(Failure::Blocked)?;
            }
            scanned?;
            if let Some((tx, stop)) = &forward {
                let sent = tokio::select! {
                    biased;
                    () = stop.cancelled() => false,
                    result = tx.send(slice) => result.is_ok(),
                };
                if !sent {
                    forward = None;
                }
            }
        }
    }
    if let Some(length) = length {
        if received != length {
            return Err(Failure::Invalid);
        }
    } else {
        let mut windows = Vec::new();
        scanner.push(&[], true, &mut |sample| {
            windows.push(Bytes::copy_from_slice(sample));
            Ok::<_, E>(())
        })?;
        for window in windows {
            inspect(window).await.map_err(Failure::Blocked)?;
        }
    }
    Ok(())
}

pub fn multipart_boundary(content_type: &str) -> Option<String> {
    let (_, parameters) = parse_mime_value(content_type)?;
    let boundary = disposition_parameter(&parameters, "boundary")?;
    (!boundary.is_empty()).then_some(boundary)
}

pub fn sniff_multipart_boundary(body: &[u8]) -> Option<String> {
    const PREFIX_BYTES: usize = 4096;
    const MAX_BOUNDARY_BYTES: usize = 70;

    let prefix = &body[..body.len().min(PREFIX_BYTES)];
    let line_end = prefix
        .iter()
        .position(|byte| matches!(byte, b'\r' | b'\n'))?;
    let line = prefix[..line_end].strip_prefix(b"--")?;
    let boundary = line.trim_ascii_end();
    if boundary.is_empty()
        || boundary.len() > MAX_BOUNDARY_BYTES
        || boundary.last() == Some(&b' ')
        || !boundary.iter().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b' ' | b'\''
                        | b'('
                        | b')'
                        | b'+'
                        | b'_'
                        | b','
                        | b'-'
                        | b'.'
                        | b'/'
                        | b':'
                        | b'='
                        | b'?'
                )
        })
    {
        return None;
    }
    String::from_utf8(boundary.to_vec()).ok()
}

impl Scanner {
    pub(super) fn push<E>(
        &mut self,
        bytes: &[u8],
        eof: bool,
        inspect: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), Failure<E>> {
        match self {
            Self::Text(window) => {
                window.push(bytes, inspect)?;
                if eof {
                    window.finish(inspect)?;
                }
                Ok(())
            }
            Self::Multipart(parser) => parser.push(bytes, eof, inspect),
        }
    }
}

impl Default for Window {
    fn default() -> Self {
        Self {
            data: Vec::new(),
            new_data: false,
            limit: WINDOW,
            overlap: OVERLAP,
        }
    }
}

impl Window {
    pub(super) fn complete(limit: usize) -> Self {
        Self {
            data: Vec::new(),
            new_data: false,
            limit: limit.max(1),
            overlap: 0,
        }
    }

    pub(super) fn streaming(sample_limit: usize) -> Self {
        let overlap = (sample_limit / 2).min(OVERLAP);
        let chunk = (sample_limit / 2 + 1).min(STEP);
        Self {
            data: Vec::new(),
            new_data: false,
            limit: chunk.saturating_add(overlap).max(1),
            overlap,
        }
    }

    pub(super) fn push<E>(
        &mut self,
        mut bytes: &[u8],
        inspect: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), Failure<E>> {
        while !bytes.is_empty() {
            let take = bytes.len().min(self.limit - self.data.len());
            self.data.extend_from_slice(&bytes[..take]);
            self.new_data = true;
            bytes = &bytes[take..];
            if self.data.len() == self.limit {
                inspect(&self.data).map_err(Failure::Blocked)?;
                self.data.drain(..self.limit - self.overlap);
                self.new_data = false;
            }
        }
        Ok(())
    }

    pub(super) fn finish<E>(
        &mut self,
        inspect: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), Failure<E>> {
        if self.new_data {
            inspect(&self.data).map_err(Failure::Blocked)?;
        }
        self.data.clear();
        self.new_data = false;
        Ok(())
    }
}
