use super::*;

impl TextPart {
    pub(super) fn push<E>(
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

    pub(super) fn finish<E>(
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

impl Multipart {
    pub(super) fn new(boundary: &str) -> Self {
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

    pub(super) fn with_full_window(boundary: &str, limit: usize, max_parts: usize) -> Self {
        let mut parser = Self::new(boundary);
        parser.full_window_limit = Some(limit);
        parser.max_parts = max_parts;
        parser
    }

    pub(super) fn capture_part_bytes(part_data: &mut Option<BytesMut>, bytes: &[u8]) {
        if let Some(part) = part_data {
            part.extend_from_slice(bytes);
        }
    }

    pub(super) fn push<E>(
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

pub(super) fn find_preamble_boundary(
    buffer: &[u8],
    crlf: &[u8],
    lf: &[u8],
) -> Option<(usize, usize)> {
    let crlf = memchr::memmem::find(buffer, crlf).map(|index| (index, crlf.len()));
    let lf = memchr::memmem::find(buffer, lf).map(|index| (index, lf.len()));
    match (crlf, lf) {
        (Some(left), Some(right)) => Some(if left.0 <= right.0 { left } else { right }),
        (Some(found), None) | (None, Some(found)) => Some(found),
        (None, None) => None,
    }
}

pub(super) fn suffix(bytes: &[u8], eof: bool, newline: &[u8], allow_lf: bool) -> Boundary {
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

pub(super) fn go_boundary_candidate(bytes: &[u8], eof: bool) -> bool {
    match bytes {
        [] => eof,
        [b' ' | b'\t' | b'\r' | b'\n', ..] => true,
        [b'-'] => false,
        [b'-', b'-', ..] => true,
        _ => false,
    }
}

pub(super) fn part_headers(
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

pub(super) fn decode_quoted_printable(input: &[u8]) -> Option<Vec<u8>> {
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
