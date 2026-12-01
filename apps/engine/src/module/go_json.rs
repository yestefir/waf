use super::*;

pub fn go_json_field_eq(name: &str, field: &str) -> bool {
    name.chars().count() == field.len()
        && name.chars().zip(field.bytes()).all(|(name, field)| {
            let name = match name {
                '\u{212A}' => 'k',
                '\u{017F}' => 's',
                name => name,
            };
            name.eq_ignore_ascii_case(&(field as char))
        })
}

pub fn go_json_lossy_bytes(input: &[u8]) -> Vec<u8> {
    const REPLACEMENT: &[u8] = b"\\uFFFD";
    let mut output = Vec::with_capacity(input.len());
    let mut index = 0;
    let mut in_string = false;
    while index < input.len() {
        let byte = input[index];
        if !in_string {
            output.push(byte);
            if byte == b'"' {
                in_string = true;
            }
            index += 1;
            continue;
        }
        if byte == b'"' {
            output.push(byte);
            in_string = false;
            index += 1;
        } else if byte == b'\\' {
            if input.get(index + 1) == Some(&b'u') {
                let Some(unit) = input.get(index + 2..index + 6).and_then(parse_hex_unit) else {
                    output.push(byte);
                    index += 1;
                    continue;
                };
                if (0xD800..=0xDBFF).contains(&unit) {
                    let valid_pair = input
                        .get(index + 6..index + 12)
                        .filter(|escape| escape.starts_with(b"\\u"))
                        .and_then(|escape| parse_hex_unit(&escape[2..]))
                        .is_some_and(|low| (0xDC00..=0xDFFF).contains(&low));
                    if valid_pair {
                        output.extend_from_slice(&input[index..index + 12]);
                        index += 12;
                    } else {
                        output.extend_from_slice(REPLACEMENT);
                        index += 6;
                    }
                } else if (0xDC00..=0xDFFF).contains(&unit) {
                    output.extend_from_slice(REPLACEMENT);
                    index += 6;
                } else {
                    output.extend_from_slice(&input[index..index + 6]);
                    index += 6;
                }
            } else {
                let end = (index + 2).min(input.len());
                output.extend_from_slice(&input[index..end]);
                index = end;
            }
        } else if byte.is_ascii() {
            output.push(byte);
            index += 1;
        } else {
            let width = match byte {
                0xC2..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF4 => 4,
                _ => 1,
            };
            if width > 1
                && input
                    .get(index..index + width)
                    .is_some_and(|bytes| std::str::from_utf8(bytes).is_ok())
            {
                output.extend_from_slice(&input[index..index + width]);
                index += width;
            } else {
                output.extend_from_slice("�".as_bytes());
                index += 1;
            }
        }
    }
    output
}

pub(super) fn parse_hex_unit(bytes: &[u8]) -> Option<u16> {
    if bytes.len() != 4 {
        return None;
    }
    bytes.iter().try_fold(0u16, |value, &byte| {
        let digit = match byte {
            b'0'..=b'9' => u16::from(byte - b'0'),
            b'a'..=b'f' => u16::from(byte - b'a' + 10),
            b'A'..=b'F' => u16::from(byte - b'A' + 10),
            _ => return None,
        };
        Some((value << 4) | digit)
    })
}

pub fn go_json_to_vec(value: &impl Serialize) -> Result<Vec<u8>, serde_json::Error> {
    let mut json = Vec::new();
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut json,
        GoJsonFormatter,
    ))?;
    let mut output = Vec::with_capacity(json.len());
    let mut in_string = false;
    let mut index = 0;
    while index < json.len() {
        let byte = json[index];
        if !in_string && matches!(byte, b' ' | b'\n' | b'\r' | b'\t') {
            index += 1;
            continue;
        }
        if in_string && byte == b'\\' {
            output.extend_from_slice(&json[index..index + 2]);
            index += 2;
            continue;
        }
        if byte == b'"' {
            in_string = !in_string;
            output.push(byte);
            index += 1;
            continue;
        }
        if in_string {
            let escaped = match byte {
                b'<' => Some(&b"\\u003c"[..]),
                b'>' => Some(&b"\\u003e"[..]),
                b'&' => Some(&b"\\u0026"[..]),
                0xe2 if json.get(index..index + 3) == Some(&[0xe2, 0x80, 0xa8]) => {
                    index += 3;
                    output.extend_from_slice(b"\\u2028");
                    continue;
                }
                0xe2 if json.get(index..index + 3) == Some(&[0xe2, 0x80, 0xa9]) => {
                    index += 3;
                    output.extend_from_slice(b"\\u2029");
                    continue;
                }
                _ => None,
            };
            if let Some(escaped) = escaped {
                output.extend_from_slice(escaped);
                index += 1;
                continue;
            }
        }
        output.push(byte);
        index += 1;
    }
    Ok(output)
}

pub(super) fn unsupported_json_float(value: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("json: unsupported value: {value}"),
    )
}

impl serde_json::ser::Formatter for GoJsonFormatter {
    fn write_f32<W>(&mut self, writer: &mut W, value: f32) -> std::io::Result<()>
    where
        W: ?Sized + std::io::Write,
    {
        if !value.is_finite() {
            return Err(unsupported_json_float(if value.is_nan() {
                "NaN"
            } else if value.is_sign_positive() {
                "+Inf"
            } else {
                "-Inf"
            }));
        }
        serde_json::ser::Formatter::write_f32(&mut serde_json::ser::CompactFormatter, writer, value)
    }

    fn write_f64<W>(&mut self, writer: &mut W, value: f64) -> std::io::Result<()>
    where
        W: ?Sized + std::io::Write,
    {
        if !value.is_finite() {
            return Err(unsupported_json_float(if value.is_nan() {
                "NaN"
            } else if value.is_sign_positive() {
                "+Inf"
            } else {
                "-Inf"
            }));
        }
        serde_json::ser::Formatter::write_f64(&mut serde_json::ser::CompactFormatter, writer, value)
    }
}

pub(crate) fn go_json_to_raw_value(
    value: &impl Serialize,
) -> Result<Box<RawValue>, serde_json::Error> {
    let json = go_json_to_vec(value)?;
    let json = String::from_utf8(json).expect("JSON output is UTF-8");
    RawValue::from_string(json)
}
