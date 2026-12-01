use super::*;

pub(super) fn map(value: Value, field: &str) -> Result<Mapping> {
    match value {
        Value::Mapping(map) => Ok(map),
        Value::Null => Ok(Mapping::new()),
        _ => Err(format!("{field} must be a mapping").into()),
    }
}

pub(super) fn take_map(source: &mut Mapping, key: &str) -> Result<Mapping> {
    map(source.remove(key).unwrap_or_default(), key)
}

pub(super) fn take_sequence(source: &mut Mapping, key: &str) -> Result<Vec<Value>> {
    match source.remove(key).unwrap_or_default() {
        Value::Sequence(rows) => Ok(rows),
        Value::Null => Ok(Vec::new()),
        _ => Err(format!("{key} must be a sequence").into()),
    }
}

pub(super) fn flag(source: &mut Mapping, key: &str) -> Result<bool> {
    match source.remove(key).unwrap_or_default() {
        Value::Bool(enabled) => Ok(enabled),
        Value::Null => Ok(false),
        _ => Err(format!("{key} must be a boolean").into()),
    }
}

pub(super) fn integer(value: Option<Value>, key: &str) -> Result<Option<i64>> {
    value
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_i64()
                .ok_or_else(|| format!("{key} must be an integer").into())
        })
        .transpose()
}

pub(super) fn number(value: Option<Value>, key: &str) -> Result<Option<f64>> {
    value
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_f64()
                .filter(|value| value.is_finite())
                .ok_or_else(|| format!("{key} must be finite").into())
        })
        .transpose()
}

pub(super) fn positive(
    source: &mut Mapping,
    target: &mut Mapping,
    key: &str,
    default: i64,
) -> Result<()> {
    let value = integer(source.remove(key), key)?
        .filter(|value| *value > 0)
        .unwrap_or(default);
    target.insert(key.into(), value.into());
    Ok(())
}

pub(super) fn copy(source: &mut Mapping, target: &mut Mapping, fields: &[(&str, &str)]) {
    for &(from, to) in fields {
        if let Some(value) = source.remove(from).filter(|value| !value.is_null()) {
            target.insert(to.into(), value);
        }
    }
}

pub(super) fn copy_same(source: &mut Mapping, target: &mut Mapping, fields: &[&str]) {
    for field in fields {
        copy(source, target, &[(*field, *field)]);
    }
}

pub(super) fn insert_map(source: &mut Mapping, key: &str, map: Mapping) {
    if !map.is_empty() {
        source.insert(key.into(), Value::Mapping(map));
    }
}

pub(super) fn insert_sequence(source: &mut Mapping, key: &str, rows: Vec<Value>) {
    if !rows.is_empty() {
        source.insert(key.into(), Value::Sequence(rows));
    }
}

pub(super) fn meaningful(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_str)
        .is_some_and(|text| !text.trim().is_empty())
}

pub(super) fn report(source: &Mapping, prefix: &str, notices: &mut BTreeSet<String>) {
    for field in source.keys() {
        let field = field.as_str().unwrap_or("[non-string key]");
        let path = if prefix.is_empty() {
            field.to_owned()
        } else {
            format!("{prefix}.{field}")
        };
        notices.insert(format!("{path}: no automatic mapping"));
    }
}

pub(super) fn rebase(source: &mut Mapping, key: &str, base: &Path) -> Result<()> {
    let Some(value) = source.get_mut(key) else {
        return Ok(());
    };
    let text = value
        .as_str()
        .ok_or_else(|| format!("{key} must be a path"))?;
    if text.is_empty() {
        source.remove(key);
    } else if !text.contains("${") {
        *value = base.join(text).to_str().ok_or("path is not UTF-8")?.into();
    }
    Ok(())
}

pub(super) fn env_name(text: &str) -> Option<&str> {
    let name = text
        .strip_prefix("${")
        .and_then(|text| text.strip_suffix('}'))
        .or_else(|| text.strip_prefix('$'))?;
    let mut chars = name.bytes();
    let first = chars.next()?;
    ((first.is_ascii_alphabetic() || first == b'_')
        && chars.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
    .then_some(name)
}

pub(super) fn secret(
    target: &mut Mapping,
    key: &str,
    value: Option<Value>,
    canonical: &str,
    notices: &mut BTreeSet<String>,
) {
    let previous = value.as_ref().and_then(Value::as_str).and_then(env_name);
    let name = previous.unwrap_or(canonical);
    target.insert(key.into(), format!("${{{name}}}").into());
    if previous.is_none() {
        notices.insert(format!(
            "{canonical}: set this environment variable before starting Rust"
        ));
    }
}

pub(super) fn page_dir(
    cwd: &Path,
    feature: &str,
    variable: &str,
    environment: &LegacyEnv,
    notices: &mut BTreeSet<String>,
) -> Value {
    let dir: PathBuf = cwd.join("modules").join(feature).join("pages");
    if environment.get(variable).is_some() || !dir.join("index.html").is_file() {
        notices.insert(format!(
            "{feature}.pages_dir: set {variable} to the existing page assets"
        ));
        format!("${{{variable}}}").into()
    } else {
        dir.to_string_lossy().as_ref().into()
    }
}

pub(super) fn quoted_references(yaml: &str) -> String {
    let mut out = String::with_capacity(yaml.len());
    for line in yaml.lines() {
        if let Some((prefix, value)) = line.rsplit_once(": ")
            && value.starts_with("${")
            && env_name(value).is_some()
        {
            out.push_str(prefix);
            out.push_str(": \"");
            out.push_str(value);
            out.push('"');
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}
