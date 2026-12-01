pub fn xml_contains_unsupported_entities(body: &[u8]) -> bool {
    let Some(source) = xml_source(body) else {
        return true;
    };
    let bytes = source.as_bytes();
    let mut position = 0;
    while position < bytes.len() {
        let rest = &bytes[position..];
        let skipped = if rest.starts_with(b"<!--") {
            find_xml_terminator(rest, b"-->")
        } else if rest.starts_with(b"<![CDATA[") {
            find_xml_terminator(rest, b"]]>")
        } else if rest.starts_with(b"<?") {
            find_xml_terminator(rest, b"?>")
        } else {
            None
        };
        if let Some(length) = skipped {
            position += length;
            continue;
        }
        if rest.starts_with(b"<!--")
            || rest.starts_with(b"<![CDATA[")
            || rest.starts_with(b"<?")
            || rest.starts_with(b"<!DOCTYPE")
            || rest.starts_with(b"<!ENTITY")
            || rest.starts_with(b"<!")
        {
            return true;
        }
        if rest[0] == b'<' {
            position += 1;
            let mut quote = None;
            let mut closed = false;
            while position < bytes.len() {
                let byte = bytes[position];
                match quote {
                    Some(mark) if byte == mark => {
                        quote = None;
                        position += 1;
                    }
                    Some(_) if byte == b'<' => return true,
                    Some(_) if byte == b'&' => {
                        let Some(end) = xml_reference_end(bytes, position) else {
                            return true;
                        };
                        position = end;
                    }
                    Some(_) => position += 1,
                    None if byte == b'>' => {
                        closed = true;
                        position += 1;
                        break;
                    }
                    None if byte == b'<' || byte == b'&' => return true,
                    None if matches!(byte, b'\'' | b'"') => {
                        quote = Some(byte);
                        position += 1;
                    }
                    None => position += 1,
                }
            }
            if !closed || quote.is_some() {
                return true;
            }
            continue;
        }
        if rest[0] == b'&' {
            let Some(end) = xml_reference_end(bytes, position) else {
                return true;
            };
            position = end;
        } else {
            let character = source[position..].chars().next().expect("XML text remains");
            position += character.len_utf8();
        }
    }
    false
}

pub fn xml_contains_xinclude(body: &[u8]) -> bool {
    const XINCLUDE_NAMESPACE: &str = "http://www.w3.org/2001/XInclude";
    let Some(source) = xml_source(body) else {
        return true;
    };
    let source = source.as_ref();
    let bytes = source.as_bytes();
    let mut tags = Vec::<String>::new();
    let mut position = 0;
    while position < bytes.len() {
        let rest = &bytes[position..];
        let skipped = if rest.starts_with(b"<!--") {
            find_xml_terminator(rest, b"-->")
        } else if rest.starts_with(b"<![CDATA[") {
            find_xml_terminator(rest, b"]]>")
        } else if rest.starts_with(b"<?") {
            find_xml_terminator(rest, b"?>")
        } else {
            None
        };
        if let Some(length) = skipped {
            position += length;
            continue;
        }
        if rest.starts_with(b"<!--") || rest.starts_with(b"<![CDATA[") || rest.starts_with(b"<?") {
            return true;
        }
        if rest.first() != Some(&b'<') {
            position += source[position..]
                .chars()
                .next()
                .expect("XML content remains")
                .len_utf8();
            continue;
        }
        let start = position;
        position += 1;
        let mut quote = None;
        let mut closed = false;
        while position < bytes.len() {
            let byte = bytes[position];
            match quote {
                Some(mark) if byte == mark => quote = None,
                Some(_) => {}
                None if matches!(byte, b'\'' | b'"') => quote = Some(byte),
                None if byte == b'>' => {
                    position += 1;
                    closed = true;
                    break;
                }
                _ => {}
            }
            position += 1;
        }
        if !closed {
            return true;
        }
        tags.push(source[start..position].to_owned());
    }

    let mut namespace_scopes = Vec::<std::collections::HashSet<String>>::new();
    for tag in &tags {
        let Some((name, attributes)) = xml_tag_parts(tag) else {
            continue;
        };
        if name.starts_with('/') {
            namespace_scopes.pop();
            continue;
        }
        if name.starts_with('!') || name.starts_with('?') {
            continue;
        }
        let mut xinclude_prefixes = namespace_scopes.last().cloned().unwrap_or_default();
        for (attribute, value) in xml_tag_attributes(attributes) {
            let prefix = if attribute == "xmlns" {
                Some("")
            } else {
                attribute.strip_prefix("xmlns:")
            };
            if let Some(prefix) = prefix {
                if decode_xml_attribute_references(value) == XINCLUDE_NAMESPACE {
                    xinclude_prefixes.insert(prefix.to_owned());
                } else {
                    xinclude_prefixes.remove(prefix);
                }
            }
        }
        let (prefix, local) = name.split_once(':').unwrap_or(("", name));
        if local == "include" && xinclude_prefixes.contains(prefix) {
            return true;
        }
        if !tag.trim_end().ends_with("/>") {
            namespace_scopes.push(xinclude_prefixes);
        }
    }
    false
}

pub(super) fn decode_xml_attribute_references(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut position = 0;
    while position < value.len() {
        let rest = &value[position..];
        if let Some(after_ampersand) = rest.strip_prefix('&')
            && let Some(end) = after_ampersand.find(';')
        {
            let reference = &after_ampersand[..end];
            if let Some(character) = xml_character_reference(reference) {
                output.push(character);
                position += end + 2;
                continue;
            }
        }
        let character = rest.chars().next().expect("XML attribute remains");
        output.push(character);
        position += character.len_utf8();
    }
    output
}

pub(super) fn xml_tag_parts(tag: &str) -> Option<(&str, &str)> {
    let tag = tag.strip_prefix('<')?.strip_suffix('>')?.trim();
    let end = tag.find(char::is_whitespace).unwrap_or(tag.len());
    Some((tag[..end].trim_end_matches('/'), tag[end..].trim()))
}

pub(super) fn xml_tag_attributes(mut attributes: &str) -> impl Iterator<Item = (&str, &str)> {
    std::iter::from_fn(move || {
        loop {
            attributes = attributes.trim_start();
            if attributes.is_empty() || attributes.starts_with('/') {
                return None;
            }
            let name_end = attributes
                .find(|character: char| character.is_whitespace() || matches!(character, '=' | '/'))
                .unwrap_or(attributes.len());
            if name_end == 0 {
                attributes = &attributes[1..];
                continue;
            }
            let name = &attributes[..name_end];
            attributes = attributes[name_end..].trim_start();
            let Some(rest) = attributes.strip_prefix('=') else {
                continue;
            };
            attributes = rest.trim_start();
            let Some(quote) = attributes
                .chars()
                .next()
                .filter(|quote| matches!(quote, '\'' | '"'))
            else {
                continue;
            };
            attributes = &attributes[quote.len_utf8()..];
            let Some(value_end) = attributes.find(quote) else {
                attributes = "";
                return None;
            };
            let value = &attributes[..value_end];
            attributes = &attributes[value_end + quote.len_utf8()..];
            return Some((name, value));
        }
    })
}

pub(super) fn find_xml_terminator(source: &[u8], marker: &[u8]) -> Option<usize> {
    memchr::memmem::find(source, marker).map(|at| at + marker.len())
}

pub(super) fn xml_reference_end(source: &[u8], start: usize) -> Option<usize> {
    let end = source[start + 1..]
        .iter()
        .position(|byte| *byte == b';')?
        .checked_add(start + 1)?;
    if end.saturating_sub(start) > 66 {
        return None;
    }
    let value = std::str::from_utf8(&source[start + 1..end]).ok()?;
    xml_character_reference(value)?;
    Some(end + 1)
}

pub(super) fn inspectable_xml<'a>(body: &'a [u8]) -> std::borrow::Cow<'a, str> {
    let source = xml_source(body).unwrap_or_else(|| String::from_utf8_lossy(body));
    if !source.contains('&') {
        return source;
    }
    let mut output = String::with_capacity(source.len());
    let mut position = 0;
    while position < source.len() {
        let rest = &source[position..];
        let terminator = if rest.starts_with("<!--") {
            Some(("-->", 4))
        } else if rest.starts_with("<![CDATA[") {
            Some(("]]>", 9))
        } else if rest.starts_with("<?") {
            Some(("?>", 2))
        } else {
            None
        };
        if let Some((terminator, prefix)) = terminator {
            let length = rest
                .find(terminator)
                .map_or(rest.len(), |end| end + terminator.len());
            let length = length.max(prefix.min(rest.len()));
            output.push_str(&rest[..length]);
            position += length;
            continue;
        }
        if rest.starts_with('&') {
            if let Some(end) = rest[1..].find(';') {
                let value = &rest[1..end + 1];
                let length = end + 2;
                if let Some(character) = xml_character_reference(value) {
                    output.push(character);
                } else {
                    output.push_str(&rest[..length]);
                }
                position += length;
                continue;
            }
        }
        let character = rest.chars().next().expect("nonempty XML text");
        output.push(character);
        position += character.len_utf8();
    }
    output.into()
}

pub(super) fn xml_source(body: &[u8]) -> Option<std::borrow::Cow<'_, str>> {
    if body.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
        || body.starts_with(&[0xFF, 0xFE, 0x00, 0x00])
        || body.starts_with(&[0x00, 0x00, 0x00, b'<'])
        || body.starts_with(&[b'<', 0x00, 0x00, 0x00])
    {
        return None;
    }
    let utf16 = if body.starts_with(&[0xFE, 0xFF]) {
        Some((2, true))
    } else if body.starts_with(&[0xFF, 0xFE]) {
        Some((2, false))
    } else if body.len() >= 4 && body[0] == 0 && body[2] == 0 {
        Some((0, true))
    } else if body.len() >= 4 && body[1] == 0 && body[3] == 0 {
        Some((0, false))
    } else {
        None
    };
    if let Some((offset, big_endian)) = utf16 {
        let bytes = body.get(offset..)?;
        if bytes.len() % 2 != 0 {
            return None;
        }
        let units = bytes
            .chunks_exact(2)
            .map(|pair| {
                let pair = [pair[0], pair[1]];
                if big_endian {
                    u16::from_be_bytes(pair)
                } else {
                    u16::from_le_bytes(pair)
                }
            })
            .collect::<Vec<_>>();
        return String::from_utf16(&units).ok().map(Into::into);
    }
    std::str::from_utf8(body).ok().map(Into::into)
}

pub(super) fn xml_character_reference(value: &str) -> Option<char> {
    let codepoint = match value {
        "amp" => return Some('&'),
        "apos" => return Some('\''),
        "gt" => return Some('>'),
        "lt" => return Some('<'),
        "quot" => return Some('"'),
        value if value.starts_with("#x") || value.starts_with("#X") => {
            u32::from_str_radix(&value[2..], 16).ok()?
        }
        value if value.starts_with('#') => value[1..].parse::<u32>().ok()?,
        _ => return None,
    };
    let valid = matches!(codepoint, 0x9 | 0xA | 0xD)
        || matches!(codepoint, 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF);
    valid.then(|| char::from_u32(codepoint)).flatten()
}
