use super::*;

pub fn inspectable_text<'a>(body: &'a [u8], media: &str) -> std::borrow::Cow<'a, str> {
    let source = json_source(body);
    if media.contains("json") || json_candidate_text(&source) {
        let normalized_json_seq;
        let json_body = if media.trim() == "application/json-seq" {
            normalized_json_seq = source
                .chars()
                .filter(|character| *character != '\u{1e}')
                .collect::<String>();
            normalized_json_seq.as_bytes()
        } else {
            source.as_bytes()
        };
        if let Ok(parsed) = json_text_documents(json_body) {
            return parsed.into();
        }
        return source;
    }
    if media.contains("xml") {
        return inspectable_xml(body);
    }
    source
}

pub fn json_candidate(body: &[u8]) -> bool {
    json_candidate_text(&json_source(body))
}

pub(super) fn json_candidate_text(source: &str) -> bool {
    let trimmed = source.trim_start_matches('\u{FEFF}').trim_start();
    trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"')
}

pub(super) fn json_source(body: &[u8]) -> std::borrow::Cow<'_, str> {
    if let Some(body) = body.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(body);
    }
    let (encoding, offset) = if body.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        (Some(JsonEncoding::Utf32Be), 4)
    } else if body.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        (Some(JsonEncoding::Utf32Le), 4)
    } else if body.starts_with(&[0xFE, 0xFF]) {
        (Some(JsonEncoding::Utf16Be), 2)
    } else if body.starts_with(&[0xFF, 0xFE]) {
        (Some(JsonEncoding::Utf16Le), 2)
    } else if body.len() >= 4 && body[..3] == [0, 0, 0] {
        (Some(JsonEncoding::Utf32Be), 0)
    } else if body.len() >= 4 && body[1..].starts_with(&[0, 0, 0]) {
        (Some(JsonEncoding::Utf32Le), 0)
    } else if body.len() >= 4 && body[0] == 0 && body[2] == 0 {
        (Some(JsonEncoding::Utf16Be), 0)
    } else if body.len() >= 4 && body[1] == 0 && body[3] == 0 {
        (Some(JsonEncoding::Utf16Le), 0)
    } else {
        (None, 0)
    };
    let Some(encoding) = encoding else {
        return String::from_utf8_lossy(body);
    };
    let bytes = &body[offset..];
    match encoding {
        JsonEncoding::Utf16Be | JsonEncoding::Utf16Le => {
            let big_endian = encoding == JsonEncoding::Utf16Be;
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
            let mut text = String::from_utf16_lossy(&units);
            if bytes.len() % 2 != 0 {
                text.push('\u{FFFD}');
            }
            text.into()
        }
        JsonEncoding::Utf32Be | JsonEncoding::Utf32Le => {
            let big_endian = encoding == JsonEncoding::Utf32Be;
            let mut text = String::with_capacity(bytes.len() / 2);
            for chunk in bytes.chunks_exact(4) {
                let value = [chunk[0], chunk[1], chunk[2], chunk[3]];
                let codepoint = if big_endian {
                    u32::from_be_bytes(value)
                } else {
                    u32::from_le_bytes(value)
                };
                text.push(char::from_u32(codepoint).unwrap_or('\u{FFFD}'));
            }
            if bytes.len() % 4 != 0 {
                text.push('\u{FFFD}');
            }
            text.into()
        }
    }
}

pub(super) fn json_text(raw: &str) -> Result<String, serde_json::Error> {
    let events = json_events(raw)?;
    let mut text = String::new();
    let mut after_key = false;
    for event in events {
        match event {
            JsonEvent::Key(key) => {
                if !text.is_empty() && !after_key {
                    text.push('\u{1f}');
                }
                text.push_str(&key);
                text.push(':');
                after_key = true;
            }
            JsonEvent::Value(value) => {
                if !text.is_empty() && !after_key {
                    text.push('\u{1f}');
                }
                text.push_str(&value);
                after_key = false;
            }
            JsonEvent::Reset => after_key = false,
        }
    }
    Ok(text)
}

pub(super) fn json_text_documents(body: &[u8]) -> Result<String, serde_json::Error> {
    let mut documents =
        serde_json::Deserializer::from_slice(body).into_iter::<Box<serde_json::value::RawValue>>();
    let mut text = String::new();
    while let Some(document) = documents.next() {
        let parsed = json_text(document?.get())?;
        if !parsed.is_empty() {
            if !text.is_empty() {
                text.push('\u{1f}');
            }
            text.push_str(&parsed);
        }
    }
    Ok(text)
}

pub(super) fn json_events(raw: &str) -> Result<Vec<JsonEvent>, serde_json::Error> {
    let value = raw.trim_start();
    match value.as_bytes().first() {
        Some(b'"') => {
            serde_json::from_str::<String>(value).map(|value| vec![JsonEvent::Value(value)])
        }
        Some(b'{') => serde_json::from_str::<JsonObject>(value).map(|value| value.0),
        Some(b'[') => serde_json::from_str::<JsonArray>(value).map(|value| value.0),
        Some(b'-' | b'0'..=b'9') => Ok(vec![JsonEvent::Value(value.to_owned())]),
        _ => Ok(vec![JsonEvent::Reset]),
    }
}

impl<'de> Deserialize<'de> for JsonObject {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(JsonObjectVisitor)
    }
}

impl<'de> Deserialize<'de> for JsonArray {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(JsonArrayVisitor)
    }
}

impl<'de> de::Visitor<'de> for JsonObjectVisitor {
    type Value = JsonObject;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut events = vec![JsonEvent::Reset];
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value::<Box<serde_json::value::RawValue>>()?;
            events.push(JsonEvent::Key(key));
            events.extend(json_events(value.get()).map_err(de::Error::custom)?);
        }
        events.push(JsonEvent::Reset);
        Ok(JsonObject(events))
    }
}

impl<'de> de::Visitor<'de> for JsonArrayVisitor {
    type Value = JsonArray;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON array")
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut events = vec![JsonEvent::Reset];
        while let Some(value) = seq.next_element::<Box<serde_json::value::RawValue>>()? {
            events.extend(json_events(value.get()).map_err(de::Error::custom)?);
        }
        events.push(JsonEvent::Reset);
        Ok(JsonArray(events))
    }
}
