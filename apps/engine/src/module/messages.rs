use super::*;

impl<'de> Deserialize<'de> for Peer {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct PeerVisitor;

        impl<'de> Visitor<'de> for PeerVisitor {
            type Value = Peer;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module peer object")
            }

            fn visit_unit<E>(self) -> Result<Peer, E>
            where
                E: serde::de::Error,
            {
                Ok(Peer::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Peer, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut peer = Peer::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "manifest") {
                        let raw = map.next_value::<Box<RawValue>>()?;
                        if raw.get().trim() != "null" {
                            peer.manifest = serde_json::from_str(raw.get())
                                .map_err(serde::de::Error::custom)?;
                        }
                    } else if go_json_field_eq(&key, "address") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut peer.address,
                        )?;
                    } else if go_json_field_eq(&key, "token") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut peer.token,
                        )?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(peer)
            }
        }

        deserializer.deserialize_any(PeerVisitor)
    }
}

impl<'de> Deserialize<'de> for Configuration {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ConfigurationVisitor;

        impl<'de> Visitor<'de> for ConfigurationVisitor {
            type Value = Configuration;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module configuration object")
            }

            fn visit_unit<E>(self) -> Result<Configuration, E>
            where
                E: serde::de::Error,
            {
                Ok(Configuration::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Configuration, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut config = Configuration::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "peers") {
                        decode_peers_field(map.next_value()?, &mut config.peers)?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(config)
            }
        }

        deserializer.deserialize_any(ConfigurationVisitor)
    }
}

pub(super) fn decode_peers_field<E>(
    raw: Box<RawValue>,
    peers: &mut BTreeMap<String, Peer>,
) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() == "null" {
        peers.clear();
        return Ok(());
    }
    let decoded = serde_json::from_str::<BTreeMap<String, Option<Peer>>>(raw.get())
        .map_err(E::custom)?
        .into_iter()
        .map(|(id, peer)| (id, peer.unwrap_or_default()));
    peers.extend(decoded);
    Ok(())
}

impl<'de> Deserialize<'de> for Bootstrap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BootstrapVisitor;

        impl<'de> Visitor<'de> for BootstrapVisitor {
            type Value = Bootstrap;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module bootstrap object")
            }

            fn visit_unit<E>(self) -> Result<Bootstrap, E>
            where
                E: serde::de::Error,
            {
                Ok(Bootstrap::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Bootstrap, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut bootstrap = Bootstrap::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "id") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut bootstrap.id,
                        )?;
                    } else if go_json_field_eq(&key, "protocol") {
                        decode_i64_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut bootstrap.protocol,
                        )?;
                    } else if go_json_field_eq(&key, "address") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut bootstrap.address,
                        )?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(bootstrap)
            }
        }

        deserializer.deserialize_any(BootstrapVisitor)
    }
}

impl<'de> Deserialize<'de> for ModuleStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StatusVisitor;

        impl<'de> Visitor<'de> for StatusVisitor {
            type Value = ModuleStatus;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module status object")
            }

            fn visit_unit<E>(self) -> Result<ModuleStatus, E>
            where
                E: serde::de::Error,
            {
                Ok(ModuleStatus::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<ModuleStatus, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut status = ModuleStatus::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "manifest") {
                        let raw = map.next_value::<Box<RawValue>>()?;
                        if raw.get().trim() != "null" {
                            status.manifest = serde_json::from_str(raw.get())
                                .map_err(serde::de::Error::custom)?;
                        }
                    } else if go_json_field_eq(&key, "ready") {
                        decode_bool_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut status.ready,
                        )?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(status)
            }
        }

        deserializer.deserialize_any(StatusVisitor)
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

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module request object")
            }

            fn visit_unit<E>(self) -> Result<Request, E>
            where
                E: serde::de::Error,
            {
                Ok(Request::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Request, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut request = Request::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "site") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut request.site,
                        )?;
                    } else if go_json_field_eq(&key, "client_ip") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut request.client_ip,
                        )?;
                    } else if go_json_field_eq(&key, "method") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut request.method,
                        )?;
                    } else if go_json_field_eq(&key, "uri") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut request.uri,
                        )?;
                    } else if go_json_field_eq(&key, "header") {
                        decode_request_headers(map.next_value()?, &mut request.header)?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(RequestVisitor)
    }
}

impl<'de> Deserialize<'de> for Decision {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DecisionVisitor;

        impl<'de> Visitor<'de> for DecisionVisitor {
            type Value = Decision;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module decision object")
            }

            fn visit_unit<E>(self) -> Result<Decision, E>
            where
                E: serde::de::Error,
            {
                Ok(Decision::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Decision, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut decision = Decision::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "allowed") {
                        decode_bool_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut decision.allowed,
                        )?;
                    } else if go_json_field_eq(&key, "status") {
                        decode_i64_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut decision.status,
                        )?;
                    } else if go_json_field_eq(&key, "reason") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut decision.reason,
                        )?;
                    } else if go_json_field_eq(&key, "retry_after") {
                        decode_i64_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut decision.retry_after,
                        )?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(decision)
            }
        }

        deserializer.deserialize_any(DecisionVisitor)
    }
}

pub(super) fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

impl Default for Event {
    fn default() -> Self {
        Self {
            name: String::new(),
            source: String::new(),
            data: raw_null(),
        }
    }
}

impl<'de> Deserialize<'de> for Event {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EventVisitor;

        impl<'de> Visitor<'de> for EventVisitor {
            type Value = Event;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module event object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Event, A::Error>
            where
                A: MapAccess<'de>,
            {
                let (mut name, mut source, mut data) = (String::new(), String::new(), None);
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "name") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut name,
                        )?;
                    } else if go_json_field_eq(&key, "source") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut source,
                        )?;
                    } else if go_json_field_eq(&key, "data") {
                        data = Some(map.next_value()?);
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(Event {
                    name,
                    source,
                    data: data.unwrap_or_else(raw_null),
                })
            }
        }

        deserializer.deserialize_map(EventVisitor)
    }
}

pub(super) fn decode_string_field<E>(raw: &RawValue, value: &mut String) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

pub(super) fn decode_bool_field<E>(raw: &RawValue, value: &mut bool) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

pub(super) fn decode_i64_field<E>(raw: &RawValue, value: &mut i64) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

pub(super) fn decode_request_headers<E>(
    raw: Box<RawValue>,
    headers: &mut BTreeMap<String, Option<Vec<String>>>,
) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() == "null" {
        headers.clear();
        return Ok(());
    }
    let decoded = serde_json::from_str::<BTreeMap<String, Option<Vec<Option<String>>>>>(raw.get())
        .map_err(E::custom)?
        .into_iter()
        .map(|(name, values)| {
            (
                name,
                values.map(|values| values.into_iter().map(Option::unwrap_or_default).collect()),
            )
        });
    headers.extend(decoded);
    Ok(())
}

pub(super) fn decode_dependencies<E>(raw: Box<RawValue>) -> Result<Vec<DependencyRequirement>, E>
where
    E: serde::de::Error,
{
    Ok(
        serde_json::from_str::<Option<Vec<Option<DependencyRequirement>>>>(raw.get())
            .map_err(E::custom)?
            .unwrap_or_default()
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect(),
    )
}

pub(super) fn decode_strict_dependencies<E>(
    raw: Box<RawValue>,
) -> Result<Vec<DependencyRequirement>, E>
where
    E: serde::de::Error,
{
    Ok(
        serde_json::from_str::<Option<Vec<Option<StrictDependencyFields>>>>(raw.get())
            .map_err(E::custom)?
            .unwrap_or_default()
            .into_iter()
            .map(|dependency| {
                dependency.map_or_else(DependencyRequirement::default, |value| value.0)
            })
            .collect(),
    )
}

impl Default for Envelope {
    fn default() -> Self {
        Self {
            method: String::new(),
            payload: raw_null(),
            payload_present: false,
        }
    }
}

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EnvelopeVisitor;

        impl<'de> Visitor<'de> for EnvelopeVisitor {
            type Value = Envelope;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module API envelope")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Envelope, A::Error>
            where
                A: MapAccess<'de>,
            {
                let (mut method, mut payload) = (String::new(), None);
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "method") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut method,
                        )?;
                    } else if go_json_field_eq(&key, "payload") {
                        payload = Some(map.next_value()?);
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                let payload_present = payload.is_some();
                Ok(Envelope {
                    method,
                    payload: payload.unwrap_or_else(raw_null),
                    payload_present,
                })
            }
        }

        deserializer.deserialize_map(EnvelopeVisitor)
    }
}

pub(super) fn raw_null() -> Box<RawValue> {
    RawValue::from_string("null".into()).expect("valid JSON null")
}
