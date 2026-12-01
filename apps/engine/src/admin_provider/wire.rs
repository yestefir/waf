use super::*;

impl Default for Request {
    fn default() -> Self {
        Self {
            method: String::new(),
            uri: String::new(),
            _header: BTreeMap::new(),
            body: Vec::new(),
            _principal: String::new(),
        }
    }
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequestVisitor;

        impl<'de> Visitor<'de> for RequestVisitor {
            type Value = Request;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a REST API provider request")
            }

            fn visit_unit<E>(self) -> Result<Request, E> {
                Ok(Request::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Request, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut request = Request::default();
                while let Some(key) = map.next_key::<String>()? {
                    let value = map.next_value::<Box<RawValue>>()?;
                    if module::go_json_field_eq(&key, "method") {
                        decode_provider_string(value.as_ref(), &mut request.method)?;
                    } else if module::go_json_field_eq(&key, "uri") {
                        decode_provider_string(value.as_ref(), &mut request.uri)?;
                    } else if module::go_json_field_eq(&key, "principal") {
                        decode_provider_string(value.as_ref(), &mut request._principal)?;
                    } else if module::go_json_field_eq(&key, "body") {
                        if value.get() == "null" {
                            request.body.clear();
                        } else {
                            let encoded = serde_json::from_str::<String>(value.get())
                                .map_err(serde::de::Error::custom)?;
                            request.body = module::go_bytes::decode(&encoded)
                                .map_err(serde::de::Error::custom)?;
                        }
                    } else if module::go_json_field_eq(&key, "header") {
                        if value.get() == "null" {
                            request._header.clear();
                        } else {
                            let headers = serde_json::from_str::<
                                BTreeMap<String, Option<Vec<String>>>,
                            >(value.get())
                            .map_err(serde::de::Error::custom)?;
                            request._header.extend(headers);
                        }
                    } else {
                        let _ = serde_json::from_str::<IgnoredAny>(value.get())
                            .map_err(serde::de::Error::custom)?;
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(RequestVisitor)
    }
}

pub(super) fn decode_provider_string<E>(value: &RawValue, target: &mut String) -> Result<(), E>
where
    E: serde::de::Error,
{
    if value.get() != "null" {
        *target = serde_json::from_str(value.get()).map_err(E::custom)?;
    }
    Ok(())
}

impl<'de> Deserialize<'de> for RawObject {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RawObjectVisitor;

        impl<'de> Visitor<'de> for RawObjectVisitor {
            type Value = RawObject;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut fields = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    fields.push((key, map.next_value::<Box<RawValue>>()?));
                }
                Ok(RawObject(fields))
            }
        }

        deserializer.deserialize_map(RawObjectVisitor)
    }
}

pub(super) fn strict_json(body: &[u8], fields: &[&str], null_fields: &[&str]) -> Result<Value, ()> {
    let mut decoder = serde_json::Deserializer::from_slice(body);
    let object = RawObject::deserialize(&mut decoder).map_err(|_| ())?;
    decoder.end().map_err(|_| ())?;
    let mut value = serde_json::Map::new();
    for (key, raw) in object.0 {
        let field = fields
            .iter()
            .find(|field| module::go_json_field_eq(&key, field))
            .ok_or(())?;
        if raw.get() == "null" && !null_fields.contains(field) {
            continue;
        }
        value.insert(
            (*field).to_owned(),
            serde_json::from_str(raw.get()).map_err(|_| ())?,
        );
    }
    Ok(Value::Object(value))
}

pub(super) fn canonical_ip(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map_or_else(|| ip.to_string(), |v4| v4.to_string()),
        _ => ip.to_string(),
    }
}

pub(super) fn valid_site(site: &str) -> bool {
    let Some(first) = site.bytes().next() else {
        return false;
    };
    site.len() <= 64
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && site
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

pub(super) fn valid_account_ref(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}

pub(super) fn is_public_ip(value: &str) -> bool {
    value
        .parse::<std::net::IpAddr>()
        .is_ok_and(crate::client_ip::is_globally_routable)
}

pub(super) fn query_values(url: &url::Url) -> BTreeMap<String, Vec<String>> {
    let Some(query) = url.query() else {
        return BTreeMap::new();
    };
    if query.split('&').count() > 10_000 {
        return BTreeMap::new();
    }
    let mut values = BTreeMap::<String, Vec<String>>::new();
    for pair in query.split('&') {
        if pair.is_empty() || pair.contains(';') {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if key.is_empty() {
            continue;
        }
        let (Some(key), Some(value)) = (query_unescape(key), query_unescape(value)) else {
            continue;
        };
        values.entry(key).or_default().push(value);
    }
    values
}

pub(super) fn query_unescape(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' => {
                let high = *bytes.get(index + 1)?;
                let low = *bytes.get(index + 2)?;
                let digit = |byte| match byte {
                    b'0'..=b'9' => Some(byte - b'0'),
                    b'a'..=b'f' => Some(byte - b'a' + 10),
                    b'A'..=b'F' => Some(byte - b'A' + 10),
                    _ => None,
                };
                decoded.push((digit(high)? << 4) | digit(low)?);
                index += 3;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    Some(String::from_utf8_lossy(&decoded).into_owned())
}

pub(super) fn query_number(
    url: &url::Url,
    key: &str,
    default: i64,
    min: i64,
    max: i64,
) -> Result<i64, String> {
    let values = query_values(url);
    let Some(value) = values.get(key).and_then(|values| values.first()) else {
        return Ok(default);
    };
    if value.is_empty() {
        return Ok(default);
    }
    let number = value
        .parse::<i64>()
        .map_err(|_| format!("{key} must be between {min} and {max}"))?;
    if !(min..=max).contains(&number) {
        return Err(format!("{key} must be between {min} and {max}"));
    }
    Ok(number)
}

pub(super) fn query_value_str(url: &url::Url, key: &str) -> String {
    query_values(url)
        .get(key)
        .and_then(|values| values.first())
        .cloned()
        .unwrap_or_default()
}
