use super::*;

pub fn decode(input: &str) -> String {
    let once = decode_percent_layer(input);
    decode_percent_layer(&once)
}

pub(super) fn decode_percent_layer(input: &str) -> String {
    percent_decode(input.replace('+', " ").as_bytes())
        .decode_utf8_lossy()
        .into_owned()
}

pub(super) fn decode_request_url_layers(input: &str) -> String {
    decode_percent_layer(&decode(input))
}

pub(super) fn push_decoded_request_input(
    inputs: &mut Vec<(Target, String)>,
    target: Target,
    input: &str,
) {
    let decoded = decode(input);
    let deeper = decode_percent_layer(&decoded);
    inputs.push((target, decoded.clone()));
    if deeper != decoded {
        inputs.push((target, deeper));
    }
}

pub(super) fn base64_targets(input: &str, align_partial_prefix: bool) -> Vec<(String, bool)> {
    let mut targets = Vec::new();
    visit_base64_targets(input, align_partial_prefix, |decoded, binary| {
        targets.push((decoded.to_owned(), binary));
        true
    });
    targets
}

pub(super) fn visit_base64_targets(
    input: &str,
    align_partial_prefix: bool,
    mut visit: impl FnMut(&str, bool) -> bool,
) {
    const MIN_TOKEN_BYTES: usize = 16;
    const TOKEN_WINDOW_BYTES: usize = 64 * 1024;
    const TOKEN_OVERLAP_BYTES: usize = MAX_RULE_PATTERN_BYTES.div_ceil(3) * 4;

    let bytes = input.as_bytes();
    let mut cursor = 0;
    while cursor < bytes.len() {
        while cursor < bytes.len() && !is_base64_byte(bytes[cursor]) {
            cursor += 1;
        }
        let token_start = cursor;
        let mut token = Vec::new();
        while cursor < bytes.len() {
            if is_base64_byte(bytes[cursor]) {
                token.push(bytes[cursor]);
                cursor += 1;
                continue;
            }
            if matches!(bytes[cursor], b'\r' | b'\n') {
                let line_break = cursor;
                while cursor < bytes.len() && matches!(bytes[cursor], b'\r' | b'\n') {
                    cursor += 1;
                }
                if !token.is_empty() && cursor < bytes.len() && is_base64_byte(bytes[cursor]) {
                    continue;
                }
                cursor = line_break;
            }
            break;
        }
        if token.len() < MIN_TOKEN_BYTES {
            continue;
        }
        let Ok(token) = std::str::from_utf8(&token) else {
            continue;
        };
        let phase_count = if align_partial_prefix && token_start == 0 {
            4
        } else {
            1
        };
        for phase in 0..phase_count {
            let Some(token) = token.get(phase..) else {
                continue;
            };
            if token.len() < MIN_TOKEN_BYTES {
                continue;
            }
            if token.len() <= TOKEN_WINDOW_BYTES {
                if let Some((decoded, binary)) = decode_base64(token) {
                    if !visit(&decoded, binary) {
                        return;
                    }
                }
                continue;
            }
            let mut window_start = 0;
            while window_start < token.len() {
                let end = (window_start + TOKEN_WINDOW_BYTES).min(token.len());
                if let Some((decoded, binary)) = decode_base64(&token[window_start..end]) {
                    if !visit(&decoded, binary) {
                        return;
                    }
                }
                if end == token.len() {
                    break;
                }
                window_start = end - TOKEN_OVERLAP_BYTES;
            }
        }
    }
}

fn decode_base64(input: &str) -> Option<(String, bool)> {
    STANDARD
        .decode(input)
        .or_else(|_| STANDARD_NO_PAD.decode(input))
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| URL_SAFE_NO_PAD.decode(input))
        .ok()
        .map(|decoded| {
            let text = String::from_utf8_lossy(&decoded);
            let binary = matches!(&text, std::borrow::Cow::Owned(_))
                || text
                    .chars()
                    .any(|ch| ch.is_control() && !matches!(ch, '\0' | '\t' | '\r' | '\n'));
            (text.into_owned(), binary)
        })
}

pub(super) fn is_base64_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_' | b'=')
}

pub(super) fn xss_entity_targets(input: &str) -> Vec<String> {
    let mut targets = Vec::new();
    if let Some(decoded) = decode_xss_html_entities(input) {
        targets.push(decoded);
    }
    let mut candidates = targets.clone();
    candidates.push(input.to_owned());
    for target in candidates {
        let compact = target
            .chars()
            .filter(|character| !matches!(character, '\t' | '\r' | '\n'))
            .collect::<String>();
        if compact != target && !targets.contains(&compact) {
            targets.push(compact);
        }
    }
    targets
}

pub(super) fn decode_xss_html_entities(input: &str) -> Option<String> {
    static NAMED: LazyLock<HashMap<&'static [u8], &'static str>> = LazyLock::new(|| {
        html_escape::NAMED_ENTITIES
            .iter()
            .copied()
            .collect::<HashMap<_, _>>()
    });
    static MAX_NAME_BYTES: LazyLock<usize> = LazyLock::new(|| {
        NAMED
            .keys()
            .map(|name| name.len())
            .max()
            .unwrap_or_default()
    });

    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut copied = 0;
    let mut cursor = 0;
    let mut changed = false;
    while let Some(relative) = bytes[cursor..].iter().position(|byte| *byte == b'&') {
        let start = cursor + relative;
        let (end, value) = if let Some((end, character)) = xss_numeric_entity(bytes, start) {
            (end, character.to_string())
        } else {
            let mut name_end = start + 1;
            while name_end < bytes.len()
                && name_end - (start + 1) < *MAX_NAME_BYTES
                && bytes[name_end].is_ascii_alphanumeric()
            {
                name_end += 1;
            }
            let entity = (start + 2..=name_end)
                .rev()
                .find_map(|end| NAMED.get(&bytes[start + 1..end]).map(|value| (end, *value)));
            let Some((mut end, value)) = entity else {
                cursor = start + 1;
                continue;
            };
            if bytes.get(end) == Some(&b';') {
                end += 1;
            } else if bytes
                .get(end)
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'=')
            {
                cursor = start + 1;
                continue;
            }
            (end, value.to_owned())
        };
        output.push_str(&input[copied..start]);
        output.push_str(&value);
        cursor = end;
        copied = end;
        changed = true;
    }
    if changed {
        output.push_str(&input[copied..]);
        Some(output)
    } else {
        None
    }
}

pub(super) fn xss_numeric_entity(bytes: &[u8], start: usize) -> Option<(usize, char)> {
    if bytes.get(start..start + 2) != Some(b"&#") {
        return None;
    }
    let mut digits = start + 2;
    let radix = if matches!(bytes.get(digits), Some(b'x' | b'X')) {
        digits += 1;
        16
    } else {
        10
    };
    let digit_start = digits;
    while bytes.get(digits).is_some_and(|byte| match radix {
        16 => byte.is_ascii_hexdigit(),
        _ => byte.is_ascii_digit(),
    }) {
        digits += 1;
    }
    if digits == digit_start {
        return None;
    }
    let value = u32::from_str_radix(
        std::str::from_utf8(&bytes[digit_start..digits]).ok()?,
        radix,
    )
    .ok()?;
    let character = char::from_u32(value)?;
    let end = if bytes.get(digits) == Some(&b';') {
        digits + 1
    } else {
        digits
    };
    Some((end, character))
}
