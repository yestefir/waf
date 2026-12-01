use super::*;

pub(super) fn has_invalid_go_unicode_properties(pattern: &str) -> bool {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] != '\\' {
            index += 1;
            continue;
        }
        let Some(&kind) = chars.get(index + 1) else {
            break;
        };
        if kind == 'Q' {
            index += 2;
            while index < chars.len() {
                if chars[index] == '\\' && chars.get(index + 1) == Some(&'E') {
                    index += 2;
                    break;
                }
                index += 1;
            }
            continue;
        }
        if matches!(kind, 'p' | 'P') {
            let (name, next_index) = if chars.get(index + 2) == Some(&'{') {
                let start = index + 3;
                let Some(offset) = chars[start..].iter().position(|&ch| ch == '}') else {
                    return false;
                };
                (
                    chars[start..start + offset].iter().collect::<String>(),
                    start + offset + 1,
                )
            } else if let Some(&name) = chars.get(index + 2) {
                (name.to_string(), index + 3)
            } else {
                return false;
            };
            let name = name.strip_prefix('^').unwrap_or(&name);
            if !valid_go_unicode_property(name) {
                return true;
            }
            index = next_index;
            continue;
        }
        index += 2;
    }
    false
}

pub(super) fn has_invalid_go_octal_escapes(pattern: &str) -> bool {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] != '\\' {
            index += 1;
            continue;
        }
        let Some(&escaped) = chars.get(index + 1) else {
            return false;
        };
        if escaped == 'Q' {
            index += 2;
            while index < chars.len() {
                if chars[index] == '\\' && chars.get(index + 1) == Some(&'E') {
                    index += 2;
                    break;
                }
                index += 1;
            }
            continue;
        }
        if matches!(escaped, '1'..='7')
            && !chars
                .get(index + 2)
                .is_some_and(|ch| matches!(ch, '0'..='7'))
        {
            return true;
        }
        index += 2;
    }
    false
}

pub(super) fn has_rust_only_unicode_escapes(pattern: &str) -> bool {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut index = 0;
    while index < chars.len() {
        if chars[index] != '\\' {
            index += 1;
            continue;
        }
        let Some(&escaped) = chars.get(index + 1) else {
            return false;
        };
        if escaped == 'Q' {
            index += 2;
            while index < chars.len() {
                if chars[index] == '\\' && chars.get(index + 1) == Some(&'E') {
                    index += 2;
                    break;
                }
                index += 1;
            }
            continue;
        }
        if matches!(escaped, 'u' | 'U') {
            return true;
        }
        index += 2;
    }
    false
}

pub(super) fn normalize_go_capture_names(pattern: &str) -> (String, bool) {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut output = String::with_capacity(pattern.len());
    let mut index = 0;
    let mut capture_index = 0;
    let mut in_class = false;
    let mut in_posix_class = false;
    let mut previous_unescaped = None;
    let mut invalid_name = false;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '\\' {
            output.push(ch);
            if let Some(&next) = chars.get(index + 1) {
                output.push(next);
                index += 2;
                if next == 'Q' {
                    while index < chars.len() {
                        if chars[index] == '\\' && chars.get(index + 1) == Some(&'E') {
                            output.push('\\');
                            output.push('E');
                            index += 2;
                            break;
                        }
                        output.push(chars[index]);
                        index += 1;
                    }
                }
            } else {
                index += 1;
            }
            previous_unescaped = None;
            continue;
        }
        if !in_class && ch == '(' && chars.get(index + 1) == Some(&'?') {
            let name_start =
                if chars.get(index + 2) == Some(&'P') && chars.get(index + 3) == Some(&'<') {
                    Some(index + 4)
                } else if chars.get(index + 2) == Some(&'<') {
                    Some(index + 3)
                } else {
                    None
                };
            if let Some(name_start) = name_start {
                if let Some(name_end) = chars[name_start..].iter().position(|&ch| ch == '>') {
                    let name_end = name_start + name_end;
                    let name = &chars[name_start..name_end];
                    invalid_name |= name.is_empty()
                        || name
                            .iter()
                            .any(|ch| !ch.is_ascii_alphanumeric() && *ch != '_');
                    output.push_str(&format!("(?P<go_capture_{capture_index}>",));
                    capture_index += 1;
                    index = name_end + 1;
                    previous_unescaped = None;
                    continue;
                }
                invalid_name = true;
            }
        }
        if ch == '[' {
            if in_class && chars.get(index + 1) == Some(&':') {
                in_posix_class = true;
            } else if !in_class {
                in_class = true;
            }
        } else if ch == ']' {
            if in_posix_class && previous_unescaped == Some(':') {
                in_posix_class = false;
            } else if in_class {
                in_class = false;
            }
        }
        output.push(ch);
        previous_unescaped = Some(ch);
        index += 1;
    }
    (output, invalid_name)
}

pub(super) fn normalize_go_inline_flags(pattern: &str) -> (String, bool) {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut output = String::with_capacity(pattern.len());
    let mut index = 0;
    let mut in_class = false;
    let mut in_posix_class = false;
    let mut previous_unescaped = None;
    let mut invalid_flags = false;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '\\' {
            output.push(ch);
            if let Some(&next) = chars.get(index + 1) {
                output.push(next);
                index += 2;
                if next == 'Q' {
                    while index < chars.len() {
                        if chars[index] == '\\' && chars.get(index + 1) == Some(&'E') {
                            output.push('\\');
                            output.push('E');
                            index += 2;
                            break;
                        }
                        output.push(chars[index]);
                        index += 1;
                    }
                }
            } else {
                index += 1;
            }
            previous_unescaped = None;
            continue;
        }
        if !in_class && ch == '(' && chars.get(index + 1) == Some(&'?') {
            let mut cursor = index + 2;
            let mut before_negation = String::new();
            let mut after_negation = String::new();
            let mut negated = false;
            let mut valid = true;
            while let Some(&flag) = chars.get(cursor) {
                if flag == ':' || flag == ')' {
                    break;
                }
                if flag == '-' {
                    if negated {
                        valid = false;
                        break;
                    }
                    negated = true;
                } else if matches!(flag, 'i' | 'm' | 's' | 'U' | 'u' | 'R' | 'x') {
                    if matches!(flag, 'u' | 'R' | 'x') {
                        invalid_flags = true;
                    }
                    if negated {
                        after_negation.push(flag);
                    } else {
                        before_negation.push(flag);
                    }
                } else {
                    valid = false;
                    break;
                }
                cursor += 1;
            }
            if valid && chars.get(cursor).is_some_and(|&ch| ch == ':' || ch == ')') {
                let delimiter = chars[cursor];
                let has_rust_only_flag = before_negation
                    .chars()
                    .chain(after_negation.chars())
                    .any(|flag| matches!(flag, 'u' | 'R' | 'x'));
                if has_rust_only_flag {
                    output.extend(chars[index..=cursor].iter());
                } else {
                    let mut enabled = String::new();
                    let mut disabled = String::new();
                    for flag in ['i', 'm', 's', 'U'] {
                        let before = before_negation.contains(flag);
                        let after = after_negation.contains(flag);
                        if before && !after {
                            enabled.push(flag);
                        }
                        if after {
                            disabled.push(flag);
                        }
                    }
                    if enabled.is_empty() && disabled.is_empty() {
                        valid = false;
                    }
                    if valid {
                        output.push_str("(?");
                        output.push_str(&enabled);
                        if !disabled.is_empty() {
                            output.push('-');
                            output.push_str(&disabled);
                        }
                        output.push(delimiter);
                    } else {
                        output.extend(chars[index..=cursor].iter());
                    }
                }
                index = cursor + 1;
                previous_unescaped = None;
                continue;
            }
        }
        if ch == '[' {
            if in_class && chars.get(index + 1) == Some(&':') {
                in_posix_class = true;
            } else if !in_class {
                in_class = true;
            }
        } else if ch == ']' {
            if in_posix_class && previous_unescaped == Some(':') {
                in_posix_class = false;
            } else if in_class {
                in_class = false;
            }
        }
        output.push(ch);
        previous_unescaped = Some(ch);
        index += 1;
    }
    (output, invalid_flags)
}

pub(super) fn normalize_go_repeat_syntax(pattern: &str) -> (String, bool) {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut output = String::with_capacity(pattern.len());
    let mut index = 0;
    let mut in_class = false;
    let mut in_posix_class = false;
    let mut previous_unescaped = None;
    let mut class_last_simple = false;
    let mut class_first = true;
    let mut range_endpoint = None;
    let mut invalid_repeat_size = false;
    while index < chars.len() {
        let ch = chars[index];
        if ch == '\\' {
            let escape_start = index;
            output.push(ch);
            if let Some(&next) = chars.get(index + 1) {
                output.push(next);
                index += 2;
                if next == 'Q' {
                    let mut quoted = false;
                    while index < chars.len() {
                        if chars[index] == '\\' && chars.get(index + 1) == Some(&'E') {
                            output.push('\\');
                            output.push('E');
                            index += 2;
                            break;
                        }
                        output.push(chars[index]);
                        quoted = true;
                        index += 1;
                    }
                    class_last_simple = in_class && quoted;
                } else if matches!(next, 'x' | 'p' | 'P') && chars.get(index) == Some(&'{') {
                    output.push('{');
                    index += 1;
                    while index < chars.len() {
                        output.push(chars[index]);
                        index += 1;
                        if chars[index - 1] == '}' {
                            break;
                        }
                    }
                    class_last_simple = in_class && next == 'x';
                } else if in_class {
                    class_last_simple =
                        !matches!(next, 'd' | 'D' | 's' | 'S' | 'w' | 'W' | 'p' | 'P');
                }
            } else {
                index += 1;
            }
            if range_endpoint == Some(escape_start) {
                class_last_simple = false;
                range_endpoint = None;
            }
            class_first = false;
            previous_unescaped = None;
            continue;
        }
        if !in_class && ch == '{' {
            if let Some((end, min, max)) = go_repeat_bounds(&chars, index) {
                invalid_repeat_size |=
                    min > 1000 || max.is_some_and(|value| value > 1000 || min > value);
                output.extend(chars[index..end].iter());
                index = end;
                previous_unescaped = None;
                continue;
            }
            output.push_str(r"\x{7B}");
            index += 1;
            previous_unescaped = None;
            continue;
        }
        if in_class && ch == '-' && chars.get(index + 1) == Some(&'-') {
            if class_last_simple {
                output.push('-');
                output.push_str(r"\x{2D}");
                class_last_simple = false;
                index += 2;
            } else if chars.get(index + 2) == Some(&']') {
                output.push_str(r"\x{2D}\x{2D}");
                class_last_simple = true;
                index += 2;
            } else {
                output.push_str(r"\x{2D}-");
                class_last_simple = false;
                range_endpoint = Some(index + 2);
                index += 2;
            }
            class_first = false;
            previous_unescaped = None;
            continue;
        }
        if in_class
            && ch != '-'
            && chars.get(index + 1) == Some(&'-')
            && chars.get(index + 2) == Some(&'-')
        {
            output.push(ch);
            output.push('-');
            output.push_str(r"\x{2D}");
            class_last_simple = false;
            class_first = false;
            index += 3;
            previous_unescaped = None;
            continue;
        }
        if in_class && chars.get(index + 1) == Some(&ch) && matches!(ch, '&' | '~') {
            let escaped = if ch == '&' { r"\x{26}" } else { r"\x{7E}" };
            output.push_str(escaped);
            output.push_str(escaped);
            index += 2;
            class_last_simple = true;
            class_first = false;
            previous_unescaped = None;
            continue;
        }
        let starts_posix_class = in_class
            && ch == '['
            && chars.get(index + 1) == Some(&':')
            && chars
                .get(index + 2..)
                .is_some_and(|remaining| remaining.windows(2).any(|pair| pair == [':', ']']));
        if in_class && ch == '[' && !starts_posix_class {
            output.push_str(r"\x{5B}");
            class_last_simple = true;
            class_first = false;
            index += 1;
            previous_unescaped = None;
            continue;
        }
        let opens_class = ch == '[' && !in_class;
        let closes_posix_class = ch == ']' && in_posix_class && previous_unescaped == Some(':');
        let closes_class = ch == ']' && in_class && !in_posix_class && !class_first;
        if ch == '[' {
            if starts_posix_class {
                in_posix_class = true;
            } else if !in_class {
                in_class = true;
                class_first = true;
                class_last_simple = false;
            }
        } else if ch == ']' {
            if closes_posix_class {
                in_posix_class = false;
                class_last_simple = false;
            } else if closes_class {
                in_class = false;
                class_last_simple = false;
            }
        }
        if in_class
            && !opens_class
            && !closes_posix_class
            && !closes_class
            && !(class_first && ch == '^')
        {
            if range_endpoint == Some(index) {
                class_last_simple = false;
                range_endpoint = None;
            } else {
                class_last_simple = ch != '-';
                if ch != '-'
                    && chars.get(index + 1) == Some(&'-')
                    && chars.get(index + 2) != Some(&']')
                {
                    range_endpoint = Some(index + 2);
                }
            }
            class_first = false;
        }
        output.push(ch);
        previous_unescaped = Some(ch);
        index += 1;
    }
    (output, invalid_repeat_size)
}
