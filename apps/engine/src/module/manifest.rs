use super::*;

pub fn deserialize_go_string_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<Vec<Option<String>>>::deserialize(deserializer).map(|values| {
        values
            .unwrap_or_default()
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect()
    })
}

pub fn deserialize_go_optional_string_vec<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<Vec<Option<String>>>::deserialize(deserializer).map(|values| {
        values.map(|values| values.into_iter().map(Option::unwrap_or_default).collect())
    })
}

impl<'de> Deserialize<'de> for ModuleRequirement {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequirementVisitor;

        impl<'de> Visitor<'de> for RequirementVisitor {
            type Value = ModuleRequirement;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module requirement object")
            }

            fn visit_unit<E>(self) -> Result<ModuleRequirement, E>
            where
                E: serde::de::Error,
            {
                Ok(ModuleRequirement::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<ModuleRequirement, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut requirement = ModuleRequirement::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "module") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut requirement.module,
                        )?;
                    } else if go_json_field_eq(&key, "name") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut requirement.name,
                        )?;
                    } else if go_json_field_eq(&key, "description") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut requirement.description,
                        )?;
                    } else if go_json_field_eq(&key, "provides") {
                        requirement.provides = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&key, "dependencies") {
                        requirement.dependencies = decode_dependencies(map.next_value()?)?;
                    } else if go_json_field_eq(&key, "subscribes") {
                        requirement.subscribes = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&key, "emits") {
                        requirement.emits = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&key, "consumers") {
                        requirement.consumers = decode_string_list(map.next_value()?)?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(requirement)
            }
        }

        deserializer.deserialize_any(RequirementVisitor)
    }
}

impl ModuleRequirement {
    pub fn convert_to_manifest_requires(&self) -> BTreeMap<String, String> {
        self.dependencies
            .iter()
            .filter(|dependency| dependency.required)
            .map(|dependency| {
                (
                    dependency.module.clone(),
                    if dependency.version.is_empty() {
                        "^1.0.0".into()
                    } else {
                        dependency.version.clone()
                    },
                )
            })
            .collect()
    }
}

impl<'de> Deserialize<'de> for DependencyRequirement {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DependencyVisitor;

        impl<'de> Visitor<'de> for DependencyVisitor {
            type Value = DependencyRequirement;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a dependency requirement object")
            }

            fn visit_unit<E>(self) -> Result<DependencyRequirement, E>
            where
                E: serde::de::Error,
            {
                Ok(DependencyRequirement::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<DependencyRequirement, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut dependency = DependencyRequirement::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "module") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.module,
                        )?;
                    } else if go_json_field_eq(&key, "required") {
                        decode_bool_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.required,
                        )?;
                    } else if go_json_field_eq(&key, "version") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.version,
                        )?;
                    } else if go_json_field_eq(&key, "active_when_missing") {
                        decode_bool_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.active_when_missing,
                        )?;
                    } else if go_json_field_eq(&key, "fallback_behavior") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.fallback_behavior,
                        )?;
                    } else if go_json_field_eq(&key, "capabilities_used") {
                        dependency.capabilities_used = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&key, "description") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.description,
                        )?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(dependency)
            }
        }

        deserializer.deserialize_any(DependencyVisitor)
    }
}

pub fn parse_requirement(data: &str) -> Result<ModuleRequirement, String> {
    let requirement = serde_json::from_str::<StrictRequirementFields>(data)
        .map(|requirement| requirement.0)
        .map_err(|error| {
            let message = error.to_string();
            if let Some(message) = message.strip_prefix("json: unknown field ") {
                format!(
                    "json: unknown field {}",
                    message.split(" at line ").next().unwrap_or(message)
                )
            } else {
                format!("invalid embedded module requirement: {message}")
            }
        })?;
    if !valid_id(&requirement.module) {
        return Err("embedded module requirement has invalid module id".into());
    }
    Ok(requirement)
}

pub fn must_parse_requirement(data: &str) -> ModuleRequirement {
    parse_requirement(data).unwrap_or_else(|error| panic!("embedded module requirement: {error}"))
}

impl<'de> Deserialize<'de> for StrictRequirementFields {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequirementFieldsVisitor;

        impl<'de> Visitor<'de> for RequirementFieldsVisitor {
            type Value = StrictRequirementFields;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module requirement object")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictRequirementFields(ModuleRequirement::default()))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut requirement = ModuleRequirement::default();
                while let Some(field) = map.next_key::<String>()? {
                    if go_json_field_eq(&field, "module") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut requirement.module,
                        )?;
                    } else if go_json_field_eq(&field, "name") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut requirement.name,
                        )?;
                    } else if go_json_field_eq(&field, "description") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut requirement.description,
                        )?;
                    } else if go_json_field_eq(&field, "provides") {
                        requirement.provides = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&field, "dependencies") {
                        requirement.dependencies = decode_strict_dependencies(map.next_value()?)?;
                    } else if go_json_field_eq(&field, "subscribes") {
                        requirement.subscribes = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&field, "emits") {
                        requirement.emits = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&field, "consumers") {
                        requirement.consumers = decode_string_list(map.next_value()?)?;
                    } else {
                        return Err(serde::de::Error::custom(format!(
                            "json: unknown field {field:?}"
                        )));
                    }
                }
                Ok(StrictRequirementFields(requirement))
            }
        }

        deserializer.deserialize_any(RequirementFieldsVisitor)
    }
}

impl<'de> Deserialize<'de> for StrictDependencyFields {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DependencyFieldsVisitor;

        impl<'de> Visitor<'de> for DependencyFieldsVisitor {
            type Value = StrictDependencyFields;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a dependency requirement object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut dependency = DependencyRequirement::default();
                while let Some(field) = map.next_key::<String>()? {
                    if go_json_field_eq(&field, "module") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.module,
                        )?;
                    } else if go_json_field_eq(&field, "required") {
                        decode_bool_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.required,
                        )?;
                    } else if go_json_field_eq(&field, "version") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.version,
                        )?;
                    } else if go_json_field_eq(&field, "active_when_missing") {
                        decode_bool_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.active_when_missing,
                        )?;
                    } else if go_json_field_eq(&field, "fallback_behavior") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.fallback_behavior,
                        )?;
                    } else if go_json_field_eq(&field, "capabilities_used") {
                        dependency.capabilities_used = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&field, "description") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.description,
                        )?;
                    } else {
                        return Err(serde::de::Error::custom(format!(
                            "json: unknown field {field:?}"
                        )));
                    }
                }
                Ok(StrictDependencyFields(dependency))
            }
        }

        deserializer.deserialize_map(DependencyFieldsVisitor)
    }
}

impl<'de> Deserialize<'de> for Manifest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ManifestVisitor;

        impl<'de> Visitor<'de> for ManifestVisitor {
            type Value = Manifest;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module manifest object")
            }

            fn visit_unit<E>(self) -> Result<Manifest, E>
            where
                E: serde::de::Error,
            {
                Ok(Manifest::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Manifest, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut manifest = Manifest::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "id") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut manifest.id,
                        )?;
                    } else if go_json_field_eq(&key, "version") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut manifest.version,
                        )?;
                    } else if go_json_field_eq(&key, "protocol") {
                        let raw = map.next_value::<Box<RawValue>>()?;
                        if raw.get().trim() != "null" {
                            manifest.protocol = serde_json::from_str(raw.get())
                                .map_err(serde::de::Error::custom)?;
                        }
                    } else if go_json_field_eq(&key, "description") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut manifest.description,
                        )?;
                    } else if go_json_field_eq(&key, "capabilities") {
                        manifest.capabilities = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&key, "requires") {
                        decode_string_map_field(map.next_value()?, &mut manifest.requires)?;
                    } else if go_json_field_eq(&key, "optional") {
                        decode_string_map_field(map.next_value()?, &mut manifest.optional)?;
                    } else if go_json_field_eq(&key, "subscriptions") {
                        manifest.subscriptions = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&key, "requirements") {
                        let raw = map.next_value::<Box<RawValue>>()?;
                        let value = serde_json::from_str::<Option<ModuleRequirement>>(raw.get())
                            .map_err(serde::de::Error::custom)?;
                        manifest.requirements = value
                            .map(serde_json::to_value)
                            .transpose()
                            .map_err(serde::de::Error::custom)?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(manifest)
            }
        }

        deserializer.deserialize_any(ManifestVisitor)
    }
}

pub(super) fn decode_string_list<E>(raw: Box<RawValue>) -> Result<Vec<String>, E>
where
    E: serde::de::Error,
{
    Ok(
        serde_json::from_str::<Option<Vec<Option<String>>>>(raw.get())
            .map_err(E::custom)?
            .unwrap_or_default()
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect(),
    )
}

pub(super) fn decode_string_map_field<E>(
    raw: Box<RawValue>,
    values: &mut BTreeMap<String, String>,
) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() == "null" {
        values.clear();
        return Ok(());
    }
    let decoded = serde_json::from_str::<BTreeMap<String, Option<String>>>(raw.get())
        .map_err(E::custom)?
        .into_iter()
        .map(|(key, value)| (key, value.unwrap_or_default()));
    values.extend(decoded);
    Ok(())
}

impl Manifest {
    pub fn new(id: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            version: version.into(),
            protocol: PROTOCOL_VERSION,
            description: String::new(),
            capabilities: Vec::new(),
            requires: BTreeMap::new(),
            optional: BTreeMap::new(),
            subscriptions: Vec::new(),
            requirements: None,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self
            .requirements
            .as_ref()
            .is_some_and(|info| info.get("module").and_then(Value::as_str) != Some(&self.id))
        {
            let module = self
                .requirements
                .as_ref()
                .and_then(|info| info.get("module"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(format!(
                "module {}: requirement contract belongs to {}",
                self.id, module
            ));
        }
        if !valid_id(&self.id) {
            return Err(format!("invalid module id {:?}", self.id));
        }
        version_error(&self.version)?;
        if self.protocol != PROTOCOL_VERSION {
            return Err(format!(
                "module {} uses protocol {}; core supports {}",
                self.id, self.protocol, PROTOCOL_VERSION
            ));
        }
        for (id, requirement) in &self.requires {
            if !valid_id(id) || id == &self.id {
                return Err(format!("module {}: invalid dependency {:?}", self.id, id));
            }
            if let Err(error) = version_error(requirement.strip_prefix('^').unwrap_or(requirement))
            {
                return Err(format!("dependency {id}: {error}"));
            }
        }
        for (id, requirement) in &self.optional {
            if !valid_id(id) || id == &self.id {
                return Err(format!(
                    "module {}: invalid optional dependency {:?}",
                    self.id, id
                ));
            }
            if self.requires.contains_key(id) {
                return Err(format!("module {}: duplicate dependency {:?}", self.id, id));
            }
            if let Err(error) = version_error(requirement.strip_prefix('^').unwrap_or(requirement))
            {
                return Err(format!("optional dependency {id}: {error}"));
            }
        }
        Ok(())
    }
}

pub fn valid_id(id: &str) -> bool {
    id.len() <= 64
        && id.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub(super) fn parse_version(text: &str) -> Option<[u64; 3]> {
    let mut parts = text.split('.');
    let mut version = [0; 3];
    for part in &mut version {
        let text = parts.next()?;
        if (text.starts_with('0') && text.len() != 1)
            || !text.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        *part = text.parse::<i64>().ok()?.try_into().ok()?;
    }
    parts.next().is_none().then_some(version)
}

pub(super) fn version_error(text: &str) -> Result<(), String> {
    let quoted = format!("{text:?}");
    let parts: Vec<_> = text.split('.').collect();
    if parts.len() != 3 {
        return Err(format!(
            "invalid version {quoted}: expected major.minor.patch"
        ));
    }
    for part in parts {
        if part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(format!("invalid version {quoted}"));
        }
        if part.parse::<i64>().is_err() {
            return Err(format!(
                "strconv.Atoi: parsing {part:?}: value out of range"
            ));
        }
    }
    Ok(())
}

pub fn compatible(actual: &str, requirement: &str) -> bool {
    let Some(actual) = parse_version(actual) else {
        return false;
    };
    let caret = requirement.strip_prefix('^');
    let Some(required) = parse_version(caret.unwrap_or(requirement)) else {
        return false;
    };
    if caret.is_none() || required[..2] == [0, 0] {
        actual == required
    } else if required[0] == 0 {
        actual[..2] == required[..2] && actual >= required
    } else {
        actual[0] == required[0] && actual >= required
    }
}
