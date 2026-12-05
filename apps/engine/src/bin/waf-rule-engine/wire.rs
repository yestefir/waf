use super::*;

impl<'de> Deserialize<'de> for Inspection {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct InspectionVisitor;

        impl<'de> Visitor<'de> for InspectionVisitor {
            type Value = Inspection;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an inspection request object or null")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Inspection::default())
            }

            fn visit_map<M>(self, mut fields: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut request = Inspection::default();
                while let Some(key) = fields.next_key::<String>()? {
                    let field = [
                        "client_ip",
                        "method",
                        "uri",
                        "header",
                        "body",
                        "window_continuation",
                        "status",
                        "rules_version",
                        "nextjs_image_hosts",
                        "rule_packs",
                        "nextjs_max_action_bytes",
                    ]
                    .into_iter()
                    .find(|field| waf::module::go_json_field_eq(&key, field));
                    match field {
                        Some("client_ip") => {
                            if let Some(value) = fields.next_value::<Option<String>>()? {
                                request.client_ip = value;
                            }
                        }
                        Some("method") => {
                            if let Some(value) = fields.next_value::<Option<String>>()? {
                                request.method = value;
                            }
                        }
                        Some("uri") => {
                            if let Some(value) = fields.next_value::<Option<String>>()? {
                                request.uri = value;
                            }
                        }
                        Some("header") => {
                            let value = fields
                                .next_value::<Option<HashMap<String, Option<Vec<Option<String>>>>>>(
                                )?;
                            if let Some(value) = value {
                                request
                                    .header
                                    .get_or_insert_with(HashMap::new)
                                    .extend(value);
                            } else {
                                request.header = None;
                            }
                        }
                        Some("body") => {
                            request.body = fields.next_value::<Option<String>>()?;
                        }
                        Some("window_continuation") => {
                            request.window_continuation =
                                fields.next_value::<Option<bool>>()?.unwrap_or(false);
                        }
                        Some("status") => {
                            if let Some(value) = fields.next_value::<Option<i64>>()? {
                                request.status = value;
                            }
                        }
                        Some("rules_version") => {
                            request.rules_version = fields.next_value::<Option<u64>>()?;
                        }
                        Some("rule_packs") => {
                            request.rule_packs = fields
                                .next_value::<Option<Vec<waf::rule_packs::Pack>>>()?
                                .unwrap_or_default();
                        }
                        Some("nextjs_max_action_bytes") => {
                            request.nextjs_max_action_bytes = fields.next_value::<Option<u64>>()?;
                        }
                        Some("nextjs_image_hosts") => {
                            request.nextjs_image_hosts = fields
                                .next_value::<Option<Vec<String>>>()?
                                .unwrap_or_default();
                        }
                        _ => {
                            let _: IgnoredAny = fields.next_value()?;
                        }
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(InspectionVisitor)
    }
}

impl Inspection {
    pub(super) fn headers(&self) -> Result<HeaderMap, Status> {
        let mut result = HeaderMap::new();
        for (name, values) in self.header.iter().flatten() {
            let Some(canonical) = go_canonical_header_name(name) else {
                continue;
            };
            if canonical != *name {
                continue;
            }
            let name = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| Status::unknown("invalid header name"))?;
            for value in values.iter().flat_map(|values| values.iter()) {
                let value = value.as_deref().unwrap_or_default();
                result.append(
                    name.clone(),
                    HeaderValue::from_str(value)
                        .map_err(|_| Status::unknown("invalid header value"))?,
                );
            }
        }
        Ok(result)
    }
}

pub(super) fn go_canonical_header_name(name: &str) -> Option<String> {
    HeaderName::from_bytes(name.as_bytes()).ok()?;
    let mut uppercase = true;
    Some(
        name.bytes()
            .map(|byte| {
                let result = if uppercase {
                    byte.to_ascii_uppercase()
                } else {
                    byte.to_ascii_lowercase()
                };
                uppercase = byte == b'-';
                result
            })
            .map(char::from)
            .collect(),
    )
}

impl Decision {
    pub(super) fn deny(category: &str, rule: &str) -> Self {
        Self {
            allowed: false,
            status: Some(403),
            reason: Some(format!("{category}:{rule}")),
        }
    }

    pub(super) fn from_rule(rule: Option<&Rule>) -> Self {
        match rule {
            Some(rule) => Self::deny(&rule.category, &rule.name),
            None => Self {
                allowed: true,
                status: None,
                reason: None,
            },
        }
    }
}
