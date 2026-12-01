use std::future::{Future, ready};
use std::io::{Cursor, Read};

use axum::body::{Body, Bytes};
use bytes::{Buf, BytesMut};
use futures_util::{StreamExt, stream};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::rules::MAX_RULE_PATTERN_BYTES;

pub const MIN_STREAM_SAMPLE_BYTES: usize = 32 * 1024;
const STEP: usize = MIN_STREAM_SAMPLE_BYTES;
const HEADER_LIMIT: usize = 64 * 1024;
const MAX_PART_HEADERS: usize = 10_000;
const WINDOW: usize = 256 * 1024;
pub const REQUEST_BODY_DECODE_EXPANSION: usize = 5;
pub const MAX_REQUEST_BODY_OVERLAP: usize = MAX_RULE_PATTERN_BYTES * REQUEST_BODY_DECODE_EXPANSION;
const OVERLAP: usize = MAX_REQUEST_BODY_OVERLAP;
pub const MAX_ARCHIVE_INPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 128;
const MAX_ARCHIVE_ENTRY_BYTES: usize = 1024 * 1024;
pub const MAX_ARCHIVE_EXPANDED_BYTES: usize = 4 * 1024 * 1024;
const MAX_ARCHIVE_RATIO: u64 = 100;
const MAX_NESTED_MULTIPART_DEPTH: usize = 2;
const MAX_MULTIPART_PARTS: usize = 128;
const MAX_NESTED_MULTIPART_BYTES: usize = 8 * 1024 * 1024;
pub const MULTIPART_MEMORY_FACTOR: usize = MAX_NESTED_MULTIPART_DEPTH + 2;

fn zip_candidate(data: &[u8]) -> bool {
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return true;
    }
    let start = data.len().saturating_sub(22 + usize::from(u16::MAX));
    let tail = &data[start..];
    memchr::memmem::Finder::new(b"PK\x05\x06")
        .find_iter(tail)
        .any(|at| {
            tail.len().saturating_sub(at) >= 22
                && usize::from(u16::from_le_bytes([tail[at + 20], tail[at + 21]]))
                    == tail.len() - at - 22
        })
}

pub fn is_zip_candidate(data: &[u8]) -> bool {
    zip_candidate(data)
}

#[derive(Debug)]
pub enum ArchiveError {
    Invalid,
    Unsupported,
    Limit,
}

pub struct ArchiveMember {
    pub name: String,
    pub content: Bytes,
    pub unsafe_entry: bool,
}

fn archive_path_escapes_root(name: &str) -> bool {
    let normalized = name.replace('\\', "/");
    let bytes = normalized.as_bytes();
    normalized.starts_with('/')
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || normalized.split('/').any(|part| {
            let mut component = part;
            loop {
                if component == ".." {
                    return true;
                }
                if !matches!(component.as_bytes().last(), Some(b' ' | b'.')) {
                    return false;
                }
                component = &component[..component.len() - 1];
            }
        })
}

pub fn zip_members(data: &[u8]) -> Result<Vec<ArchiveMember>, ArchiveError> {
    if data.len() > MAX_ARCHIVE_INPUT_BYTES {
        return Err(ArchiveError::Limit);
    }
    let mut pending = vec![(Bytes::copy_from_slice(data), 0usize)];
    let mut members = Vec::new();
    let mut expanded = 0usize;
    let mut entries = 0usize;
    while let Some((archive, depth)) = pending.pop() {
        if archive.len() > MAX_ARCHIVE_INPUT_BYTES {
            return Err(ArchiveError::Limit);
        }
        let mut zip = zip::ZipArchive::new(Cursor::new(archive.as_ref()))
            .map_err(|_| ArchiveError::Invalid)?;
        if zip.len() > MAX_ARCHIVE_ENTRIES.saturating_sub(entries) {
            return Err(ArchiveError::Limit);
        }
        if zip
            .has_overlapping_entries()
            .map_err(|_| ArchiveError::Invalid)?
        {
            return Err(ArchiveError::Limit);
        }
        entries += zip.len();
        for index in 0..zip.len() {
            let mut file = zip.by_index(index).map_err(|_| ArchiveError::Invalid)?;
            let name = file.name().map_err(|_| ArchiveError::Invalid)?.into_owned();
            let name_bytes = name.len();
            if file.is_dir() {
                if name_bytes > MAX_ARCHIVE_ENTRY_BYTES
                    || name_bytes > MAX_ARCHIVE_EXPANDED_BYTES.saturating_sub(expanded)
                {
                    return Err(ArchiveError::Limit);
                }
                expanded += name_bytes;
                members.push(ArchiveMember {
                    unsafe_entry: archive_path_escapes_root(&name),
                    name,
                    content: Bytes::new(),
                });
                continue;
            }
            if file.encrypted() {
                return Err(ArchiveError::Unsupported);
            }
            if !matches!(
                file.compression(),
                zip::CompressionMethod::Stored | zip::CompressionMethod::Deflated
            ) {
                return Err(ArchiveError::Unsupported);
            }
            let expected = usize::try_from(file.size()).map_err(|_| ArchiveError::Limit)?;
            let compressed = file.compressed_size();
            if name_bytes > MAX_ARCHIVE_ENTRY_BYTES
                || expected > MAX_ARCHIVE_ENTRY_BYTES.saturating_sub(name_bytes)
                || name_bytes.saturating_add(expected)
                    > MAX_ARCHIVE_EXPANDED_BYTES.saturating_sub(expanded)
                || (compressed == 0 && expected > 0)
                || (compressed > 0 && file.size() > compressed.saturating_mul(MAX_ARCHIVE_RATIO))
            {
                return Err(ArchiveError::Limit);
            }
            let mut content = Vec::with_capacity(expected.min(MAX_ARCHIVE_ENTRY_BYTES));
            let mut buffer = [0u8; 8192];
            loop {
                let count = file.read(&mut buffer).map_err(|_| ArchiveError::Invalid)?;
                if count == 0 {
                    break;
                }
                if count > MAX_ARCHIVE_ENTRY_BYTES.saturating_sub(name_bytes + content.len())
                    || count
                        > MAX_ARCHIVE_EXPANDED_BYTES
                            .saturating_sub(expanded + name_bytes + content.len())
                {
                    return Err(ArchiveError::Limit);
                }
                content.extend_from_slice(&buffer[..count]);
            }
            if content.len() != expected {
                return Err(ArchiveError::Invalid);
            }
            expanded += name_bytes + content.len();
            let member = Bytes::from(content);
            let nested = zip_candidate(&member);
            if nested {
                if depth >= 1 {
                    return Err(ArchiveError::Limit);
                }
                pending.push((member.clone(), depth + 1));
            }
            members.push(ArchiveMember {
                unsafe_entry: archive_path_escapes_root(&name) || file.is_symlink(),
                name,
                content: member,
            });
        }
    }
    Ok(members)
}

#[derive(Debug)]
pub enum Failure<E> {
    Invalid,
    UnsafeXml,
    Blocked(E),
}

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

enum Scanner {
    Text(Window),
    Multipart(Box<Multipart>),
}

impl Scanner {
    fn push<E>(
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

struct Window {
    data: Vec<u8>,
    new_data: bool,
    limit: usize,
    overlap: usize,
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
    fn complete(limit: usize) -> Self {
        Self {
            data: Vec::new(),
            new_data: false,
            limit: limit.max(1),
            overlap: 0,
        }
    }

    fn streaming(sample_limit: usize) -> Self {
        let overlap = (sample_limit / 2).min(OVERLAP);
        let chunk = (sample_limit / 2 + 1).min(STEP);
        Self {
            data: Vec::new(),
            new_data: false,
            limit: chunk.saturating_add(overlap).max(1),
            overlap,
        }
    }

    fn push<E>(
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

    fn finish<E>(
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

struct Multipart {
    buffer: BytesMut,
    boundary: Vec<u8>,
    lf_boundary: Vec<u8>,
    newline: Vec<u8>,
    first: Vec<u8>,
    first_pending: bool,
    state: PartState,
    text: Option<TextPart>,
    full_window_limit: Option<usize>,
    file_data: Option<BytesMut>,
    nested_boundary: Option<String>,
    part_quoted: bool,
    max_parts: usize,
    part_count: usize,
    archive_candidates: Vec<Bytes>,
    nested_candidates: Vec<(Bytes, String)>,
}

#[derive(Default)]
struct TextPart {
    window: Window,
    quoted: Option<BytesMut>,
    structured: Option<(BytesMut, &'static str)>,
}

impl TextPart {
    fn push<E>(
        &mut self,
        data: &[u8],
        inspect: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), Failure<E>> {
        if let Some((structured, _)) = &mut self.structured {
            if structured.len().saturating_add(data.len()) > MAX_ARCHIVE_INPUT_BYTES {
                return Err(Failure::Invalid);
            }
            structured.extend_from_slice(data);
            return Ok(());
        }
        let Some(pending) = &mut self.quoted else {
            return self.window.push(data, inspect);
        };
        pending.extend_from_slice(data);
        while let Some(at) = memchr::memchr(b'=', pending) {
            self.window.push(&pending.split_to(at), inspect)?;
            if pending.starts_with(b"=\n") {
                pending.advance(2);
                continue;
            }
            if pending.len() < 3 {
                return Ok(());
            }
            if !pending.starts_with(b"=\r\n") {
                let Some(hi) = char::from(pending[1]).to_digit(16) else {
                    self.window.finish(inspect)?;
                    return Err(Failure::Invalid);
                };
                let Some(lo) = char::from(pending[2]).to_digit(16) else {
                    self.window.finish(inspect)?;
                    return Err(Failure::Invalid);
                };
                self.window.push(&[(hi * 16 + lo) as u8], inspect)?;
            }
            pending.advance(3);
        }
        self.window.push(pending, inspect)?;
        pending.clear();
        Ok(())
    }

    fn finish<E>(
        &mut self,
        inspect: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), Failure<E>> {
        if let Some((structured, media)) = self.structured.take() {
            if media == "application/xml"
                && (crate::rules::xml_contains_unsupported_entities(&structured)
                    || crate::rules::xml_contains_xinclude(&structured))
            {
                return Err(Failure::UnsafeXml);
            }
            let text = crate::rules::inspectable_text(&structured, media);
            inspect(text.as_bytes()).map_err(Failure::Blocked)?;
            return Ok(());
        }
        let malformed = self
            .quoted
            .as_ref()
            .is_some_and(|pending| !pending.is_empty());
        self.window.finish(inspect)?;
        if malformed {
            Err(Failure::Invalid)
        } else {
            Ok(())
        }
    }
}

enum PartState {
    Preamble,
    Boundary,
    Headers,
    Data,
    End,
}

impl Multipart {
    fn new(boundary: &str) -> Self {
        Self {
            buffer: BytesMut::new(),
            boundary: format!("\r\n--{boundary}").into_bytes(),
            lf_boundary: format!("\n--{boundary}").into_bytes(),
            newline: b"\r\n".to_vec(),
            first: format!("--{boundary}").into_bytes(),
            first_pending: true,
            state: PartState::Preamble,
            text: None,
            full_window_limit: None,
            file_data: None,
            nested_boundary: None,
            part_quoted: false,
            max_parts: MAX_MULTIPART_PARTS,
            part_count: 0,
            archive_candidates: Vec::new(),
            nested_candidates: Vec::new(),
        }
    }

    fn with_full_window(boundary: &str, limit: usize, max_parts: usize) -> Self {
        let mut parser = Self::new(boundary);
        parser.full_window_limit = Some(limit);
        parser.max_parts = max_parts;
        parser
    }

    fn capture_part_bytes(part_data: &mut Option<BytesMut>, bytes: &[u8]) {
        if let Some(part) = part_data {
            part.extend_from_slice(bytes);
        }
    }

    fn push<E>(
        &mut self,
        chunk: &[u8],
        eof: bool,
        inspect: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), Failure<E>> {
        if matches!(self.state, PartState::End) {
            return Ok(());
        }
        self.buffer.extend_from_slice(chunk);
        loop {
            match self.state {
                PartState::Preamble => {
                    if self.buffer.len() < self.first.len() && self.first.starts_with(&self.buffer)
                    {
                        break;
                    }
                    if self.buffer.starts_with(&self.first) {
                        self.buffer.advance(self.first.len());
                    } else if let Some((index, length)) =
                        find_preamble_boundary(&self.buffer, &self.boundary, &self.lf_boundary)
                    {
                        let after = index + length;
                        match suffix(
                            &self.buffer[after..],
                            eof,
                            &self.newline,
                            self.first_pending,
                        ) {
                            Boundary::More => {
                                self.buffer.advance(index);
                                break;
                            }
                            Boundary::Invalid => {
                                self.buffer.advance(after);
                                continue;
                            }
                            Boundary::Part(_, _) | Boundary::End => {
                                self.buffer.advance(after);
                            }
                        }
                    } else {
                        let keep = self
                            .boundary
                            .len()
                            .max(self.lf_boundary.len())
                            .saturating_sub(1);
                        if self.buffer.len() > keep {
                            self.buffer.advance(self.buffer.len() - keep);
                        }
                        break;
                    }
                    self.state = PartState::Boundary;
                }
                PartState::Boundary => {
                    match suffix(&self.buffer, eof, &self.newline, self.first_pending) {
                        Boundary::More => break,
                        Boundary::Invalid => return Err(Failure::Invalid),
                        Boundary::Part(n, switch_to_lf) => {
                            self.buffer.advance(n);
                            if switch_to_lf {
                                self.newline = b"\n".to_vec();
                                self.boundary = self.lf_boundary.clone();
                            }
                            self.first_pending = false;
                            self.state = PartState::Headers;
                        }
                        Boundary::End => {
                            self.buffer.clear();
                            self.state = PartState::End;
                            return Ok(());
                        }
                    }
                }
                PartState::Headers => {
                    let (line, separator) = if self.newline == b"\n" {
                        (b"\n".as_slice(), b"\n\n".as_slice())
                    } else {
                        (b"\r\n".as_slice(), b"\r\n\r\n".as_slice())
                    };
                    let headers = if self.buffer.starts_with(line) {
                        Some(line.len())
                    } else {
                        memchr::memmem::find(&self.buffer, separator).map(|at| at + separator.len())
                    };
                    let Some(size) = headers else {
                        if self.buffer.len() > HEADER_LIMIT {
                            return Err(Failure::Invalid);
                        }
                        break;
                    };
                    if size > HEADER_LIMIT {
                        return Err(Failure::Invalid);
                    }
                    self.part_count += 1;
                    if self.part_count > self.max_parts {
                        return Err(Failure::Invalid);
                    }
                    let raw = self.buffer.split_to(size);
                    let (name, filename, quoted, structured_media, nested_boundary) =
                        part_headers(&raw, &self.newline).ok_or(Failure::Invalid)?;
                    self.nested_boundary = nested_boundary;
                    self.part_quoted = quoted;
                    if let Some(filename) = filename {
                        let text = format!("{name}= filename={filename}");
                        inspect(text.as_bytes()).map_err(Failure::Blocked)?;
                        self.text = Some(TextPart {
                            window: self
                                .full_window_limit
                                .map_or_else(Window::default, Window::complete),
                            quoted: quoted.then(BytesMut::new),
                            structured: structured_media.map(|media| (BytesMut::new(), media)),
                        });
                        self.file_data = if self.full_window_limit.is_some() {
                            Some(BytesMut::new())
                        } else {
                            None
                        };
                    } else {
                        let mut window = self
                            .full_window_limit
                            .map_or_else(Window::default, Window::complete);
                        if !name.is_empty() {
                            window.push(format!("{name}=").as_bytes(), inspect)?;
                        }
                        self.text = Some(TextPart {
                            window,
                            quoted: quoted.then(BytesMut::new),
                            structured: structured_media.map(|media| (BytesMut::new(), media)),
                        });
                        self.file_data = self.full_window_limit.map(|_| BytesMut::new());
                    }
                    self.state = PartState::Data;
                }
                PartState::Data => {
                    let finder = memchr::memmem::Finder::new(&self.boundary);
                    let mut consumed = 0;
                    for at in finder.find_iter(&self.buffer) {
                        let after = at + self.boundary.len();
                        match suffix(&self.buffer[after..], eof, &self.newline, false) {
                            Boundary::More => {
                                if eof && go_boundary_candidate(&self.buffer[after..], true) {
                                    if let Some(mut text) = self.text.take() {
                                        text.push(&self.buffer[..at], inspect)?;
                                        text.finish(inspect)?;
                                    }
                                    return Err(Failure::Invalid);
                                }
                                consumed = at;
                                break;
                            }
                            Boundary::Invalid => {
                                if go_boundary_candidate(&self.buffer[after..], eof) {
                                    if let Some(mut text) = self.text.take() {
                                        text.push(&self.buffer[..at], inspect)?;
                                        text.finish(inspect)?;
                                    }
                                    return Err(Failure::Invalid);
                                }
                                consumed = after;
                            }
                            Boundary::Part(_, _) | Boundary::End => {
                                Self::capture_part_bytes(&mut self.file_data, &self.buffer[..at]);
                                if let Some(mut text) = self.text.take() {
                                    text.push(&self.buffer[..at], inspect)?;
                                    text.finish(inspect)?;
                                }
                                if let Some(part) = self.file_data.take() {
                                    let part = if self.part_quoted {
                                        Bytes::from(
                                            decode_quoted_printable(&part)
                                                .ok_or(Failure::Invalid)?,
                                        )
                                    } else {
                                        part.freeze()
                                    };
                                    if let Some(boundary) = self.nested_boundary.take() {
                                        self.nested_candidates.push((part, boundary));
                                    } else if zip_candidate(&part) {
                                        self.archive_candidates.push(part);
                                    }
                                }
                                self.buffer.advance(after);
                                self.state = PartState::Boundary;
                                break;
                            }
                        }
                    }
                    if matches!(self.state, PartState::Boundary) {
                        continue;
                    }
                    let candidate_incomplete = consumed < self.buffer.len()
                        && self.buffer[consumed..].starts_with(&self.boundary)
                        && matches!(
                            suffix(
                                &self.buffer[consumed + self.boundary.len()..],
                                eof,
                                &self.newline,
                                false,
                            ),
                            Boundary::More
                        );
                    let take = if candidate_incomplete {
                        consumed
                    } else {
                        consumed.max(self.buffer.len().saturating_sub(self.boundary.len() - 1))
                    };
                    if let Some(text) = &mut self.text {
                        text.push(&self.buffer[..take], inspect)?;
                    }
                    Self::capture_part_bytes(&mut self.file_data, &self.buffer[..take]);
                    self.buffer.advance(take);
                    break;
                }
                PartState::End => return Ok(()),
            }
        }
        if eof { Err(Failure::Invalid) } else { Ok(()) }
    }
}

enum Boundary {
    More,
    Invalid,
    Part(usize, bool),
    End,
}

fn find_preamble_boundary(buffer: &[u8], crlf: &[u8], lf: &[u8]) -> Option<(usize, usize)> {
    let crlf = memchr::memmem::find(buffer, crlf).map(|index| (index, crlf.len()));
    let lf = memchr::memmem::find(buffer, lf).map(|index| (index, lf.len()));
    match (crlf, lf) {
        (Some(left), Some(right)) => Some(if left.0 <= right.0 { left } else { right }),
        (Some(found), None) | (None, Some(found)) => Some(found),
        (None, None) => None,
    }
}

fn suffix(bytes: &[u8], eof: bool, newline: &[u8], allow_lf: bool) -> Boundary {
    let closed = bytes.starts_with(b"--");
    let start = if closed { 2 } else { 0 };
    let Some(padding) = bytes[start..]
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))
    else {
        return if bytes.len() > HEADER_LIMIT {
            Boundary::Invalid
        } else if eof && closed {
            Boundary::End
        } else {
            Boundary::More
        };
    };
    let at = start + padding;
    if bytes[at..].starts_with(newline) {
        if closed {
            Boundary::End
        } else {
            Boundary::Part(at + newline.len(), false)
        }
    } else if allow_lf && !closed && newline == b"\r\n" && bytes[at..].starts_with(b"\n") {
        Boundary::Part(at + 1, true)
    } else if !eof && newline.starts_with(&bytes[at..]) {
        Boundary::More
    } else if !eof && matches!(&bytes[at..], b"-" | b"\r") {
        Boundary::More
    } else {
        Boundary::Invalid
    }
}

fn go_boundary_candidate(bytes: &[u8], eof: bool) -> bool {
    match bytes {
        [] => eof,
        [b' ' | b'\t' | b'\r' | b'\n', ..] => true,
        [b'-'] => false,
        [b'-', b'-', ..] => true,
        _ => false,
    }
}

fn part_headers(
    raw: &[u8],
    newline: &[u8],
) -> Option<(
    String,
    Option<String>,
    bool,
    Option<&'static str>,
    Option<String>,
)> {
    let unfolded = unfold_mime_headers(raw, newline)?;
    let header_count = unfolded
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty() && *line != b"\r")
        .count();
    if header_count > MAX_PART_HEADERS {
        return None;
    }
    let mut fields = vec![httparse::EMPTY_HEADER; header_count];
    let httparse::Status::Complete((_, fields)) =
        httparse::parse_headers(&unfolded, &mut fields).ok()?
    else {
        return None;
    };
    let disposition = fields
        .iter()
        .find(|field| field.name.eq_ignore_ascii_case("content-disposition"))
        .and_then(|field| std::str::from_utf8(trim_mime_space(field.value)).ok())
        .and_then(parse_mime_value);
    let name = disposition
        .as_ref()
        .filter(|(kind, _)| kind == "form-data")
        .and_then(|(_, parameters)| disposition_parameter(parameters, "name"))
        .unwrap_or_default();
    let filename = disposition
        .as_ref()
        .and_then(|(_, parameters)| disposition_parameter(parameters, "filename"));
    let mut content_types = fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("content-type"));
    let content_type = content_types
        .next()
        .map(|field| std::str::from_utf8(trim_mime_space(field.value)).ok())
        .flatten();
    if content_types.next().is_some() {
        return None;
    }
    let mut nested_boundary = None;
    let structured_media = if let Some(content_type) = content_type {
        let media = content_type.parse::<mime::Mime>().ok()?;
        let subtype = media.subtype().as_str();
        let suffix = media.suffix().map(|suffix| suffix.as_str());
        if media.type_() == mime::MULTIPART {
            nested_boundary = Some(multipart_boundary(content_type)?);
            None
        } else if subtype.eq_ignore_ascii_case("json")
            || suffix.is_some_and(|suffix| suffix.eq_ignore_ascii_case("json"))
        {
            Some("application/json")
        } else if subtype.eq_ignore_ascii_case("xml")
            || suffix.is_some_and(|suffix| suffix.eq_ignore_ascii_case("xml"))
        {
            Some("application/xml")
        } else {
            None
        }
    } else {
        None
    };
    let mut transfers = fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("content-transfer-encoding"));
    let transfer = transfers.next().map(|field| trim_mime_space(field.value));
    if transfers.next().is_some() {
        return None;
    }
    let quoted = match transfer {
        None => false,
        Some(value)
            if [b"".as_slice(), b"7bit", b"8bit", b"binary"]
                .iter()
                .any(|encoding| value.eq_ignore_ascii_case(encoding)) =>
        {
            false
        }
        Some(value) if value.eq_ignore_ascii_case(b"quoted-printable") => true,
        Some(value) if value.eq_ignore_ascii_case(b"base64") => return None,
        _ => return None,
    };
    if (structured_media.is_some() || nested_boundary.is_some()) && quoted {
        return None;
    }
    Some((name, filename, quoted, structured_media, nested_boundary))
}

fn decode_quoted_printable(input: &[u8]) -> Option<Vec<u8>> {
    let mut decoded = Vec::with_capacity(input.len());
    let mut position = 0;
    while position < input.len() {
        if input[position] != b'=' {
            decoded.push(input[position]);
            position += 1;
        } else if input[position + 1..].starts_with(b"\r\n") {
            position += 3;
        } else if input[position + 1..].starts_with(b"\n") {
            position += 2;
        } else {
            if input.len() - position < 3 {
                return None;
            }
            let high = char::from(input[position + 1]).to_digit(16)?;
            let low = char::from(input[position + 2]).to_digit(16)?;
            decoded.push((high * 16 + low) as u8);
            position += 3;
        }
    }
    Some(decoded)
}

fn unfold_mime_headers(raw: &[u8], newline: &[u8]) -> Option<Vec<u8>> {
    let mut unfolded = Vec::with_capacity(raw.len());
    let mut saw_header = false;
    let double_newline = [newline, newline].concat();
    let content = raw
        .strip_suffix(double_newline.as_slice())
        .or_else(|| raw.strip_suffix(newline))?;
    if content.is_empty() {
        return Some(b"\r\n".to_vec());
    }
    for line in content.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            return None;
        }
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if !saw_header || !unfolded.ends_with(b"\r\n") {
                return None;
            }
            unfolded.truncate(unfolded.len() - 2);
            unfolded.push(b' ');
            unfolded.extend_from_slice(trim_mime_space(line));
            unfolded.extend_from_slice(b"\r\n");
        } else {
            saw_header = true;
            unfolded.extend_from_slice(line);
            unfolded.extend_from_slice(b"\r\n");
        }
    }
    unfolded.extend_from_slice(b"\r\n");
    Some(unfolded)
}

fn trim_mime_space(mut value: &[u8]) -> &[u8] {
    while value
        .first()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        value = &value[1..];
    }
    while value
        .last()
        .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
    {
        value = &value[..value.len() - 1];
    }
    value
}

fn parse_mime_value(raw: &str) -> Option<(String, std::collections::HashMap<String, String>)> {
    let end = raw.find(';').unwrap_or(raw.len());
    let kind = raw[..end].trim();
    if !valid_disposition_kind(kind) {
        return None;
    }
    let kind = kind.to_ascii_lowercase();
    let bytes = raw.as_bytes();
    let mut index = end;
    let mut parameters = std::collections::HashMap::new();
    loop {
        skip_space(raw, &mut index);
        if index == bytes.len() {
            break;
        }
        if bytes[index] != b';' {
            return None;
        }
        index += 1;
        skip_space(raw, &mut index);
        if index == bytes.len() {
            break;
        }
        let key_start = index;
        while bytes.get(index).is_some_and(|byte| is_mime_token(*byte)) {
            index += 1;
        }
        if index == key_start {
            return None;
        }
        let key = raw[key_start..index].to_ascii_lowercase();
        skip_space(raw, &mut index);
        if bytes.get(index) != Some(&b'=') {
            return None;
        }
        index += 1;
        skip_space(raw, &mut index);
        let value = if bytes.get(index) == Some(&b'"') {
            index += 1;
            let mut value = Vec::new();
            let mut closed = false;
            while let Some(&byte) = bytes.get(index) {
                match byte {
                    b'"' => {
                        index += 1;
                        closed = true;
                        break;
                    }
                    b'\r' | b'\n' => return None,
                    b'\\'
                        if bytes
                            .get(index + 1)
                            .is_some_and(|next| is_mime_special(*next)) =>
                    {
                        value.push(bytes[index + 1]);
                        index += 2;
                    }
                    _ => {
                        value.push(byte);
                        index += 1;
                    }
                }
            }
            if !closed {
                return None;
            }
            String::from_utf8_lossy(&value).into_owned()
        } else {
            let value_start = index;
            while bytes.get(index).is_some_and(|byte| is_mime_token(*byte)) {
                index += 1;
            }
            if index == value_start {
                return None;
            }
            raw[value_start..index].to_owned()
        };
        if parameters
            .insert(key, value.clone())
            .is_some_and(|previous| previous != value)
        {
            return None;
        }
    }
    Some((kind, parameters))
}

fn valid_disposition_kind(kind: &str) -> bool {
    let mut parts = kind.split('/');
    let Some(first) = parts.next() else {
        return false;
    };
    if first.is_empty() || !first.bytes().all(is_mime_token) {
        return false;
    }
    match parts.next() {
        None => true,
        Some(second) => {
            !second.is_empty() && second.bytes().all(is_mime_token) && parts.next().is_none()
        }
    }
}

fn skip_space(value: &str, index: &mut usize) {
    while let Some(ch) = value[*index..].chars().next() {
        if !ch.is_whitespace() {
            break;
        }
        *index += ch.len_utf8();
    }
}

fn is_mime_token(byte: u8) -> bool {
    (33..=126).contains(&byte) && !is_mime_special(byte)
}

fn is_mime_special(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')'
            | b'<'
            | b'>'
            | b'@'
            | b','
            | b';'
            | b':'
            | b'\\'
            | b'"'
            | b'/'
            | b'['
            | b']'
            | b'?'
            | b'='
    )
}

fn disposition_parameter(
    parameters: &std::collections::HashMap<String, String>,
    name: &str,
) -> Option<String> {
    let plain = parameters.get(name).cloned();
    let extended_key = format!("{name}*");
    if let Some(extended) = parameters.get(&extended_key) {
        return decode_filename_star(extended)
            .map(|decoded| String::from_utf8_lossy(&decoded).into_owned())
            .or(plain);
    }
    let mut decoded = Vec::new();
    let mut found = false;
    for index in 0usize.. {
        let plain_key = format!("{name}*{index}");
        let encoded_key = format!("{name}*{index}*");
        if let Some(value) = parameters.get(&plain_key) {
            decoded.extend_from_slice(value.as_bytes());
            found = true;
        } else if let Some(value) = parameters.get(&encoded_key) {
            found = true;
            if index == 0 {
                if let Some(value) = decode_filename_star(value) {
                    decoded.extend_from_slice(&value);
                }
            } else if let Some(value) = percent_hex_unescape(value) {
                decoded.extend_from_slice(&value);
            }
        } else {
            break;
        }
    }
    if found {
        Some(String::from_utf8_lossy(&decoded).into_owned())
    } else {
        plain
    }
}

fn decode_filename_star(value: &str) -> Option<Vec<u8>> {
    let mut parts = value.splitn(3, '\'');
    let charset = parts.next()?.to_ascii_lowercase();
    parts.next()?;
    if !matches!(charset.as_str(), "utf-8" | "us-ascii") {
        return None;
    }
    percent_hex_unescape(parts.next()?)
}

fn percent_hex_unescape(value: &str) -> Option<Vec<u8>> {
    let encoded = value.as_bytes();
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut index = 0;
    while index < encoded.len() {
        if encoded[index] == b'%' {
            let high = *encoded.get(index + 1)?;
            let low = *encoded.get(index + 2)?;
            decoded.push((hex_digit(high)? << 4) | hex_digit(low)?);
            index += 3;
        } else {
            decoded.push(encoded[index]);
            index += 1;
        }
    }
    Some(decoded)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multipart_reads_split_boundaries_and_inspects_names_and_decoded_fields() {
        let body = b"--sample\r\nContent-Disposition: form-data; name=\"image\"; filename*=UTF-8''cover%20page.jpg\r\n\r\nignored-binary\r\n--sample\r\nContent-Disposition: form-data; name=\"description\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhel=6Co=\r\nworld\r\n--sample--\r\n";
        let mut seen = Vec::new();
        let mut inspect = |bytes: &[u8]| {
            seen.push(String::from_utf8_lossy(bytes).into_owned());
            Ok::<_, ()>(())
        };
        for size in 1..=20 {
            let mut scanner = Multipart::new("sample");
            for (index, chunk) in body.chunks(size).enumerate() {
                scanner
                    .push(chunk, (index + 1) * size >= body.len(), &mut inspect)
                    .unwrap();
            }
        }
        for [filename, file, field] in seen.as_chunks::<3>().0 {
            assert_eq!(filename, "image= filename=cover page.jpg");
            assert_eq!(file, "ignored-binary");
            assert_eq!(field, "description=helloworld");
        }
        assert_eq!(seen.len(), 60);
    }

    #[test]
    fn text_inspection_includes_matches_across_window_boundaries() {
        let mut window = Window::default();
        let mut inspect = |bytes: &[u8]| {
            if memchr::memmem::find(bytes, b"fixture-marker").is_some() {
                Err(())
            } else {
                Ok(())
            }
        };
        window.push(&vec![b'a'; WINDOW - 4], &mut inspect).unwrap();
        window.push(b"fixture-", &mut inspect).unwrap();
        window.push(b"marker", &mut inspect).unwrap();
        assert!(matches!(
            window.finish(&mut inspect),
            Err(Failure::Blocked(()))
        ));
    }

    #[test]
    fn truncated_multipart_is_rejected() {
        let mut scanner = Multipart::new("sample");
        let body = b"--sample\r\nContent-Disposition: form-data; name=x\r\n\r\ntruncated";
        let mut inspect = |_: &[u8]| Ok::<_, ()>(());
        assert!(matches!(
            scanner.push(body, true, &mut inspect),
            Err(Failure::Invalid)
        ));
    }
}
