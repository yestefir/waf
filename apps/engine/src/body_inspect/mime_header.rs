pub(super) fn unfold_mime_headers(raw: &[u8], newline: &[u8]) -> Option<Vec<u8>> {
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

pub(super) fn trim_mime_space(mut value: &[u8]) -> &[u8] {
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

pub(super) fn parse_mime_value(
    raw: &str,
) -> Option<(String, std::collections::HashMap<String, String>)> {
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

pub(super) fn valid_disposition_kind(kind: &str) -> bool {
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

pub(super) fn skip_space(value: &str, index: &mut usize) {
    while let Some(ch) = value[*index..].chars().next() {
        if !ch.is_whitespace() {
            break;
        }
        *index += ch.len_utf8();
    }
}

pub(super) fn is_mime_token(byte: u8) -> bool {
    (33..=126).contains(&byte) && !is_mime_special(byte)
}

pub(super) fn is_mime_special(byte: u8) -> bool {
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

pub(super) fn disposition_parameter(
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

pub(super) fn decode_filename_star(value: &str) -> Option<Vec<u8>> {
    let mut parts = value.splitn(3, '\'');
    let charset = parts.next()?.to_ascii_lowercase();
    parts.next()?;
    if !matches!(charset.as_str(), "utf-8" | "us-ascii") {
        return None;
    }
    percent_hex_unescape(parts.next()?)
}

pub(super) fn percent_hex_unescape(value: &str) -> Option<Vec<u8>> {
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

pub(super) fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
