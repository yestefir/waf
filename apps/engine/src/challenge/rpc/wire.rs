use super::*;

impl Settings {
    pub(super) fn into_config(self) -> Config {
        let mut config = Config {
            pages_dir: Some(self.pages_dir.into()),
            difficulty: u32::try_from(self.difficulty).unwrap_or(0),
            ttl_seconds: self.ttl_seconds,
            trust_seconds: self.trust_seconds,
            max_replay_entries: usize::try_from(self.max_replay_entries).unwrap_or(0),
            allow_local_replay_storage: self.allow_local_replay_storage,
            always_challenge: self.always_challenge.unwrap_or(true),
            exempt_paths: self.exempt_paths,
            sites: self
                .sites
                .into_iter()
                .map(|(site, policy)| (site, policy.unwrap_or_default()))
                .collect(),
            ..Config::default()
        };
        config.adaptive.enabled = self.adaptive;
        if self.adaptive {
            config.risk.clean_difficulty_cap.get_or_insert(10);
        }
        config
    }

    pub(super) fn secret(&self) -> Result<String, Box<dyn Error>> {
        for name in ["WAF_CHALLENGE_SECRET", "WAF_JS_CHALLENGE_SECRET"] {
            if let Ok(secret) = std::env::var(name)
                && !secret.is_empty()
            {
                if secret.trim().is_empty() {
                    return Err(
                        "challenge secret is required (config or WAF_CHALLENGE_SECRET)".into(),
                    );
                }
                return Ok(secret);
            }
        }
        if !self.secret.trim().is_empty() {
            return Ok(self.secret.clone());
        }
        if let Ok(secret) = std::env::var("WAF_SECRET")
            && !secret.is_empty()
        {
            let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]);
            let prk = salt.extract(secret.as_bytes());
            let mut bytes = [0; 32];
            prk.expand(&[b"waf-challenge-secret/v1"], hkdf::HKDF_SHA256)
                .and_then(|key| key.fill(&mut bytes))
                .map_err(|_| "cannot derive challenge secret")?;
            return Ok(hex(&bytes));
        }
        Err("challenge secret is required (config or WAF_CHALLENGE_SECRET)".into())
    }
}

impl<'de> Deserialize<'de> for GearReply {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct GearReplyVisitor;

        impl<'de> Visitor<'de> for GearReplyVisitor {
            type Value = GearReply;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a challenge gear response object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut reply = GearReply::default();
                while let Some(key) = map.next_key::<String>()? {
                    if key.eq_ignore_ascii_case("required") {
                        if let Some(value) = map.next_value::<Option<bool>>()? {
                            reply.required = Some(value);
                        }
                    } else if key.eq_ignore_ascii_case("difficulty") {
                        if let Some(value) = map.next_value::<Option<i64>>()? {
                            reply.difficulty = Some(value);
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(reply)
            }
        }

        deserializer.deserialize_map(GearReplyVisitor)
    }
}

impl<'de> Deserialize<'de> for RawFields {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FieldsVisitor;

        impl<'de> Visitor<'de> for FieldsVisitor {
            type Value = RawFields;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut fields = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    fields.push((key, map.next_value()?));
                }
                Ok(RawFields(fields))
            }
        }

        deserializer.deserialize_map(FieldsVisitor)
    }
}

pub(super) fn decode_raw<T: DeserializeOwned>(
    raw: &RawValue,
    fields: &[(&str, JsonFieldType)],
    null_preserves: &[&str],
) -> Result<T, Status> {
    if raw.get().trim() == "null" {
        return serde_json::from_str(raw.get())
            .map_err(|_| Status::unknown("invalid challenge request"));
    }
    let raw_fields: RawFields = serde_json::from_str(raw.get())
        .map_err(|_| Status::unknown("invalid challenge request"))?;
    let mut normalized = serde_json::Map::new();
    for (key, raw_value) in raw_fields.0 {
        let matched = fields
            .iter()
            .find(|(field, _)| module::go_json_field_eq(&key, field))
            .copied();
        let canonical = matched.map_or(key.as_str(), |(field, _)| field);
        if null_preserves.contains(&canonical) && raw_value.get().trim() == "null" {
            continue;
        }
        let value = if raw_value.get().trim() != "null" {
            match matched.map(|(_, field_type)| field_type) {
                Some(JsonFieldType::Strings) => {
                    let strings = serde_json::from_str::<Vec<Option<String>>>(raw_value.get())
                        .map_err(|_| Status::unknown("invalid challenge request"))?;
                    Value::Array(
                        strings
                            .into_iter()
                            .map(|value| Value::String(value.unwrap_or_default()))
                            .collect(),
                    )
                }
                Some(JsonFieldType::Headers) => {
                    let headers = serde_json::from_str::<
                        std::collections::BTreeMap<String, Option<Vec<Option<String>>>>,
                    >(raw_value.get())
                    .map_err(|_| Status::unknown("invalid challenge request"))?;
                    let headers: Headers = headers
                        .into_iter()
                        .map(|(name, values)| {
                            (
                                name,
                                values
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(Option::unwrap_or_default)
                                    .collect(),
                            )
                        })
                        .collect();
                    serde_json::to_value(headers)
                        .map_err(|_| Status::unknown("invalid challenge request"))?
                }
                Some(JsonFieldType::String) => {
                    serde_json::from_str::<String>(raw_value.get())
                        .map_err(|_| Status::unknown("invalid challenge request"))?;
                    serde_json::from_str(raw_value.get())
                        .map_err(|_| Status::unknown("invalid challenge request"))?
                }
                Some(JsonFieldType::Boolean) => {
                    serde_json::from_str::<bool>(raw_value.get())
                        .map_err(|_| Status::unknown("invalid challenge request"))?;
                    serde_json::from_str(raw_value.get())
                        .map_err(|_| Status::unknown("invalid challenge request"))?
                }
                Some(JsonFieldType::Integer) => {
                    serde_json::from_str::<i64>(raw_value.get())
                        .map_err(|_| Status::unknown("invalid challenge request"))?;
                    serde_json::from_str(raw_value.get())
                        .map_err(|_| Status::unknown("invalid challenge request"))?
                }
                None => serde_json::from_str(raw_value.get())
                    .map_err(|_| Status::unknown("invalid challenge request"))?,
            }
        } else {
            Value::Null
        };
        if canonical == "header" && value.is_object() {
            if let Some(Value::Object(existing)) = normalized.get_mut(canonical) {
                let incoming = value.as_object().expect("header value is an object");
                existing.extend(incoming.clone());
            } else {
                normalized.insert(canonical.to_owned(), value);
            }
        } else {
            normalized.insert(canonical.to_owned(), value);
        }
    }
    serde_json::from_value(Value::Object(normalized))
        .map_err(|_| Status::unknown("invalid challenge request"))
}

pub(super) fn decode_go_headers(input: Headers) -> Result<HeaderMap, Status> {
    let headers = input
        .into_iter()
        .filter(|(name, _)| is_go_canonical_header_name(name))
        .collect();
    decode_headers(headers)
}

pub(super) fn is_go_canonical_header_name(name: &str) -> bool {
    let Ok(parsed) = HeaderName::from_bytes(name.as_bytes()) else {
        return false;
    };
    let mut canonical = Vec::with_capacity(name.len());
    let mut uppercase = true;
    for byte in parsed.as_str().bytes() {
        if byte == b'-' {
            canonical.push(byte);
            uppercase = true;
        } else if uppercase {
            canonical.push(byte.to_ascii_uppercase());
            uppercase = false;
        } else {
            canonical.push(byte);
        }
    }
    name.as_bytes() == canonical
}

pub(super) fn request_target(raw: &str) -> Result<RequestTarget, Status> {
    let invalid = || Status::unknown("invalid challenge URI");
    let path = |raw_path: &str| {
        percent_decode_str(raw_path)
            .decode_utf8_lossy()
            .into_owned()
    };
    let build_path = |path_and_query: &str| {
        Uri::builder()
            .path_and_query(path_and_query)
            .build()
            .map_err(|_| invalid())
    };

    if raw == "*" {
        return Ok(RequestTarget {
            uri: build_path(raw)?,
            path: raw.into(),
        });
    }
    if raw.starts_with('/') {
        let raw_path = raw.split_once('?').map_or(raw, |(path, _)| path);
        return Ok(RequestTarget {
            uri: build_path(raw)?,
            path: path(raw_path),
        });
    }

    let Some(colon) = raw.find(':') else {
        return Err(invalid());
    };
    let scheme = &raw[..colon];
    if !scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        || !scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return Err(invalid());
    }
    let rest = &raw[colon + 1..];
    if rest.starts_with("//") {
        let rest_without_query = rest.split_once('?').map_or(rest, |(value, _)| value);
        let authority_path = &rest_without_query[2..];
        let raw_path = authority_path
            .find('/')
            .map_or("", |slash| &authority_path[slash..]);
        let uri = if authority_path.is_empty() || authority_path.starts_with('/') {
            let suffix = raw_path_and_query(raw_path, rest.split_once('?').map(|(_, q)| q));
            build_path(&suffix)?
        } else {
            raw.parse::<Uri>().map_err(|_| invalid())?
        };
        return Ok(RequestTarget {
            uri,
            path: path(raw_path),
        });
    }

    let (raw_path, query) = rest
        .split_once('?')
        .map_or((rest, None), |(path, query)| (path, Some(query)));
    let target_path = if raw_path.starts_with('/') {
        raw_path
    } else {
        ""
    };
    let suffix = raw_path_and_query(target_path, query);
    Ok(RequestTarget {
        uri: build_path(&suffix)?,
        path: path(target_path),
    })
}

pub(super) fn raw_path_and_query(path: &str, query: Option<&str>) -> String {
    let mut value = path.to_owned();
    if let Some(query) = query {
        value.push('?');
        value.push_str(query);
    }
    value
}
