use super::*;

pub(super) fn default_on_null<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

pub(super) fn visitor_records<'de, D>(
    deserializer: D,
) -> Result<Vec<crate::visitors::ReplicatedRecord>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(
        Option::<Vec<Option<crate::visitors::ReplicatedRecord>>>::deserialize(deserializer)?
            .unwrap_or_default()
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect(),
    )
}

pub(super) fn empty_list_as_null<T: Serialize>(items: Vec<T>) -> Value {
    if items.is_empty() {
        Value::Null
    } else {
        json!(items)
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

pub(super) const REQUEST_FIELDS: &[&str] = &[
    "ip",
    "reason",
    "source",
    "expires_at",
    "hours",
    "threshold",
    "days",
    "limit",
    "before_id",
    "site",
    "category",
    "severity",
    "ray",
    "event",
    "records",
    "since",
    "cursor",
    "cursor_ip",
    "before",
    "before_ip",
    "account_ref",
    "old_ip",
    "new_ip",
    "vouched",
    "set",
    "directory",
];

pub(super) const EVENT_FIELDS: &[&str] = &[
    "id",
    "time",
    "site",
    "ip",
    "method",
    "path",
    "category",
    "rule",
    "severity",
    "action",
    "user_agent",
    "detail",
];

pub(super) const VISITOR_FIELDS: &[&str] = &["IP", "First", "Last", "Strike", "Clean", "Slots"];

pub(super) const SET_FIELDS: &[&str] = &["Requests", "Responses", "UserAgents", "Digest"];

pub(super) const PATTERN_FIELDS: &[&str] = &[
    "Name",
    "Category",
    "Pattern",
    "Targets",
    "Severity",
    "MinStatus",
    "Description",
];

pub(super) fn normalize_object(raw: &RawValue, fields: &[&str]) -> Result<Value, Status> {
    if !raw.get().trim_start().starts_with('{') {
        return serde_json::from_str(raw.get())
            .map_err(|_| Status::unknown("invalid PostgreSQL request"));
    }
    let raw_fields: RawFields = serde_json::from_str(raw.get())
        .map_err(|_| Status::unknown("invalid PostgreSQL request"))?;
    let mut normalized = serde_json::Map::new();
    for (key, value) in raw_fields.0 {
        let canonical = fields
            .iter()
            .find(|field| module::go_json_field_eq(&key, field))
            .copied()
            .unwrap_or(&key);
        if value.get().trim() == "null" && null_preserves(fields, canonical) {
            continue;
        }
        let value = match canonical {
            "event" => normalize_object(&value, EVENT_FIELDS)?,
            "records" => normalize_array(&value, VISITOR_FIELDS)?,
            "set" => normalize_set(&value)?,
            _ => serde_json::from_str(value.get())
                .map_err(|_| Status::unknown("invalid PostgreSQL request"))?,
        };
        if matches!(canonical, "event" | "set")
            && let Some(previous) = normalized.get_mut(canonical)
        {
            merge_json_object(previous, value);
            continue;
        }
        normalized.insert(canonical.to_owned(), value);
    }
    Ok(Value::Object(normalized))
}

pub(super) fn merge_json_object(target: &mut Value, source: Value) {
    match source {
        Value::Object(source) => {
            if let Value::Object(target) = target {
                for (key, value) in source {
                    if let Some(previous) = target.get_mut(&key) {
                        merge_json_object(previous, value);
                    } else {
                        target.insert(key, value);
                    }
                }
            } else {
                *target = Value::Object(source);
            }
        }
        value => *target = value,
    }
}

pub(super) fn null_preserves(fields: &[&str], field: &str) -> bool {
    if fields == REQUEST_FIELDS {
        !matches!(field, "expires_at" | "records")
    } else if fields == SET_FIELDS {
        field == "Digest"
    } else if fields == PATTERN_FIELDS {
        field != "Targets"
    } else {
        fields == EVENT_FIELDS || fields == VISITOR_FIELDS
    }
}

pub(super) fn normalize_set(raw: &RawValue) -> Result<Value, Status> {
    if !raw.get().trim_start().starts_with('{') {
        return serde_json::from_str(raw.get())
            .map_err(|_| Status::unknown("invalid PostgreSQL request"));
    }
    let raw_fields: RawFields = serde_json::from_str(raw.get())
        .map_err(|_| Status::unknown("invalid PostgreSQL request"))?;
    let mut normalized = serde_json::Map::new();
    for (key, value) in raw_fields.0 {
        let canonical = SET_FIELDS
            .iter()
            .find(|field| module::go_json_field_eq(&key, field))
            .copied()
            .unwrap_or(&key);
        if value.get().trim() == "null" && canonical == "Digest" {
            continue;
        }
        let value = if ["Requests", "Responses", "UserAgents"]
            .iter()
            .any(|field| module::go_json_field_eq(canonical, field))
        {
            normalize_array(&value, PATTERN_FIELDS)?
        } else {
            serde_json::from_str(value.get())
                .map_err(|_| Status::unknown("invalid PostgreSQL request"))?
        };
        normalized.insert(canonical.to_owned(), value);
    }
    Ok(Value::Object(normalized))
}

pub(super) fn normalize_array(raw: &RawValue, fields: &[&str]) -> Result<Value, Status> {
    if !raw.get().trim_start().starts_with('[') {
        return serde_json::from_str(raw.get())
            .map_err(|_| Status::unknown("invalid PostgreSQL request"));
    }
    let items: Vec<Box<RawValue>> = serde_json::from_str(raw.get())
        .map_err(|_| Status::unknown("invalid PostgreSQL request"))?;
    items
        .iter()
        .map(|item| {
            if fields == PATTERN_FIELDS && item.get().trim() == "null" {
                Ok(Value::Object(serde_json::Map::new()))
            } else {
                normalize_object(item, fields)
            }
        })
        .collect::<Result<Vec<_>, _>>()
        .map(|items| json!(items))
}

pub(super) fn normalize_request(raw: &RawValue) -> Result<Value, Status> {
    if raw.get().trim() == "null" {
        return Ok(Value::Null);
    }
    normalize_object(raw, REQUEST_FIELDS)
}

pub(super) fn normalize_rule_patterns(mut patterns: Value) -> Value {
    if let Value::Array(patterns) = &mut patterns {
        for pattern in patterns {
            if let Value::Object(pattern) = pattern {
                for field in ["Severity", "Description"] {
                    if pattern.get(field).is_none_or(Value::is_null) {
                        pattern.insert(field.to_owned(), Value::String(String::new()));
                    }
                }
            }
        }
    }
    patterns
}

pub(super) fn canonical_ip(input: &str) -> Option<String> {
    if let Ok(ip) = input.parse::<std::net::IpAddr>() {
        return Some(ip.to_canonical().to_string());
    }
    let (address, zone) = input.split_once('%')?;
    if zone.is_empty() {
        return None;
    }
    let ip = address.parse::<std::net::Ipv6Addr>().ok()?;
    Some(match ip.to_ipv4_mapped() {
        Some(ip) => ip.to_string(),
        None => format!("{ip}%{zone}"),
    })
}

pub(super) fn decode_request(value: Value) -> Result<Request, Status> {
    let mut request = serde_json::from_value::<Option<Request>>(value)
        .map_err(|_| Status::unknown("invalid PostgreSQL request"))?
        .unwrap_or_default();
    if request.limit == 0 {
        request.limit = 100;
    }
    if request.hours == 0 {
        request.hours = 24;
    }
    if !(1..=8760).contains(&request.hours) || !(1..=1000).contains(&request.limit) {
        return Err(Status::unknown("query bounds invalid"));
    }
    Ok(request)
}
