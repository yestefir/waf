use super::*;

pub(super) fn has_valid_percent_escapes(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    true
}

pub(super) fn go_request_uri_has_valid_escapes(uri: &str, phase: Phase) -> bool {
    if matches!(phase, Phase::Request) {
        let (before_fragment, fragment) = uri.split_once('#').unwrap_or((uri, ""));
        let path_and_authority = before_fragment
            .split_once('?')
            .map_or(before_fragment, |(before_query, _)| before_query);
        return has_valid_percent_escapes(path_and_authority)
            && has_valid_percent_escapes(fragment);
    }
    let path_and_authority = uri
        .split_once('?')
        .map_or(uri, |(before_query, _)| before_query);
    has_valid_percent_escapes(path_and_authority)
}

pub(super) fn go_uri_scheme_end(uri: &str) -> Option<usize> {
    let colon = uri.find(':')?;
    let scheme = &uri[..colon];
    let mut bytes = scheme.bytes();
    if !bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b'-'))
    {
        return None;
    }
    Some(colon)
}

pub(super) fn go_uri_authority(uri: &str, phase: Phase) -> Option<&str> {
    let uri = if matches!(phase, Phase::Request) {
        uri.split_once('#')
            .map_or(uri, |(before_fragment, _)| before_fragment)
    } else {
        uri
    };
    let before_query = uri
        .split_once('?')
        .map_or(uri, |(before_query, _)| before_query);
    if let Some(scheme_end) = go_uri_scheme_end(before_query) {
        let authority_and_path = before_query[scheme_end + 1..].strip_prefix("//")?;
        return Some(authority_and_path.split('/').next().unwrap_or_default());
    }
    if matches!(phase, Phase::Request)
        && before_query.starts_with("//")
        && !before_query.starts_with("///")
    {
        return Some(before_query[2..].split('/').next().unwrap_or_default());
    }
    None
}

pub(super) fn go_uri_is_valid_without_authority(uri: &str, phase: Phase) -> bool {
    if uri.bytes().any(|byte| byte <= 0x1f || byte == 0x7f) {
        return false;
    }
    if matches!(phase, Phase::Body) {
        return uri == "*" || uri.starts_with('/') || go_uri_scheme_end(uri).is_some();
    }
    if go_uri_scheme_end(uri).is_some() || uri.is_empty() || uri.starts_with('/') {
        return true;
    }
    let first_segment = uri.split(['/', '?', '#']).next().unwrap_or_default();
    !first_segment.contains(':')
}

pub(super) fn go_decode_uri_path(path: &str) -> String {
    let bytes = percent_decode_str(path).collect::<Vec<_>>();
    let mut decoded = String::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match std::str::from_utf8(&bytes[index..]) {
            Ok(valid) => {
                decoded.push_str(valid);
                break;
            }
            Err(error) => {
                let valid_end = index + error.valid_up_to();
                if valid_end > index {
                    decoded.push_str(
                        std::str::from_utf8(&bytes[index..valid_end]).expect("valid UTF-8 prefix"),
                    );
                }
                decoded.push('\u{fffd}');
                index = valid_end + 1;
            }
        }
    }
    decoded
}

pub(super) fn go_uri_raw_path(raw_uri: &str, phase: Phase) -> String {
    if raw_uri == "*" {
        return "*".to_owned();
    }
    let raw_uri = if matches!(phase, Phase::Request) {
        raw_uri
            .split_once('#')
            .map_or(raw_uri, |(before_fragment, _)| before_fragment)
    } else {
        raw_uri
    };
    let path_and_authority = raw_uri
        .split_once('?')
        .map_or(raw_uri, |(before_query, _)| before_query);
    if let Some(scheme_end) = go_uri_scheme_end(path_and_authority) {
        let rest = &path_and_authority[scheme_end + 1..];
        if let Some(authority_and_path) = rest.strip_prefix("//") {
            return authority_and_path
                .find('/')
                .map_or_else(String::new, |slash| authority_and_path[slash..].to_owned());
        }
        return if rest.starts_with('/') {
            rest.to_owned()
        } else {
            String::new()
        };
    }
    if matches!(phase, Phase::Request)
        && path_and_authority.starts_with("//")
        && !path_and_authority.starts_with("///")
    {
        let authority_and_path = &path_and_authority[2..];
        return authority_and_path
            .find('/')
            .map_or_else(String::new, |slash| authority_and_path[slash..].to_owned());
    }
    path_and_authority.to_owned()
}

pub(super) fn go_uri_query(raw_uri: &str, phase: Phase) -> Option<String> {
    if !matches!(phase, Phase::Request) {
        return None;
    }
    let raw_uri = raw_uri
        .split_once('#')
        .map_or(raw_uri, |(before_fragment, _)| before_fragment);
    raw_uri.split_once('?').map(|(_, query)| query.to_owned())
}

pub(super) fn uri_projection_component(value: &str, query: bool) -> String {
    let mut result = String::with_capacity(value.len());
    for character in value.chars() {
        if !character.is_ascii() {
            result.push(character);
            continue;
        }
        let byte = character as u8;
        let valid = if query {
            matches!(byte, 0x21 | 0x24..=0x3b | 0x3d | 0x3f..=0x7e)
        } else {
            matches!(byte, 0x21 | 0x24..=0x3b | 0x3d | 0x40..=0x5f | 0x61..=0x7a | 0x7c | 0x7e)
                || matches!(byte, b'{' | b'}')
        };
        if valid {
            result.push(character);
        } else {
            result.push_str(&format!("%{byte:02X}"));
        }
    }
    result
}

pub(super) fn go_uri_projection(raw_path: &str, query: Option<&str>) -> Result<Uri, Status> {
    let path = if raw_path.is_empty() {
        "/".to_owned()
    } else if raw_path == "*" || raw_path.starts_with('/') {
        uri_projection_component(raw_path, false)
    } else {
        format!("/{}", uri_projection_component(raw_path, false))
    };
    let mut projected = path;
    if let Some(query) = query {
        projected.push('?');
        projected.push_str(&uri_projection_component(query, true));
    }
    projected
        .parse()
        .map_err(|_| Status::unknown("invalid request URI"))
}
