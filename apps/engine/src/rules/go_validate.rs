use super::*;

pub(super) fn invalid_go_unicode_property(pattern: &str) -> Option<(usize, String)> {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut index = 0;
    let mut in_class = false;
    let mut in_posix_class = false;
    let mut previous_unescaped = None;
    while index < chars.len() {
        if chars[index] == '\\' {
            let Some(&next) = chars.get(index + 1) else {
                break;
            };
            if next == 'Q' && !in_class {
                index += 2;
                while index < chars.len() {
                    if chars[index] == '\\' && chars.get(index + 1) == Some(&'E') {
                        index += 2;
                        break;
                    }
                    index += 1;
                }
                previous_unescaped = None;
                continue;
            }
            if matches!(next, 'p' | 'P') {
                let (end, name) = if chars.get(index + 2) == Some(&'{') {
                    let start = index + 3;
                    let Some(offset) = chars[start..].iter().position(|&ch| ch == '}') else {
                        return Some((index, chars[index..].iter().collect()));
                    };
                    let end = start + offset + 1;
                    (end, chars[start..start + offset].iter().collect::<String>())
                } else if let Some(&name) = chars.get(index + 2) {
                    (index + 3, name.to_string())
                } else {
                    return Some((index, chars[index..].iter().collect()));
                };
                let name = name.strip_prefix('^').unwrap_or(&name);
                if !valid_go_unicode_property(name) {
                    return Some((index, chars[index..end].iter().collect()));
                }
                index = end;
                previous_unescaped = None;
                continue;
            }
            index += 2;
            previous_unescaped = None;
            continue;
        }
        if chars[index] == '[' {
            if in_class && chars.get(index + 1) == Some(&':') {
                in_posix_class = true;
            } else if !in_class {
                in_class = true;
            }
        } else if chars[index] == ']' {
            if in_posix_class && previous_unescaped == Some(':') {
                in_posix_class = false;
            } else if in_class {
                in_class = false;
            }
        }
        previous_unescaped = Some(chars[index]);
        index += 1;
    }
    None
}

pub(super) fn invalid_go_posix_class(pattern: &str) -> Option<(usize, String)> {
    const POSIX_CLASSES: &[&str] = &[
        "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct",
        "space", "upper", "word", "xdigit", "^alnum", "^alpha", "^ascii", "^blank", "^cntrl",
        "^digit", "^graph", "^lower", "^print", "^punct", "^space", "^upper", "^word", "^xdigit",
    ];
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut index = 0;
    let mut in_class = false;
    let mut class_first = false;
    while index < chars.len() {
        if chars[index] == '\\' {
            if chars.get(index + 1) == Some(&'Q') && !in_class {
                index += 2;
                while index < chars.len() {
                    if chars[index] == '\\' && chars.get(index + 1) == Some(&'E') {
                        index += 2;
                        break;
                    }
                    index += 1;
                }
            } else {
                index += 2;
            }
            continue;
        }
        if in_class && chars[index] == '[' && chars.get(index + 1) == Some(&':') {
            if let Some(relative_end) = chars[index + 2..]
                .windows(2)
                .position(|pair| pair == [':', ']'])
            {
                let end = index + 2 + relative_end + 2;
                let name = chars[index + 2..end - 2].iter().collect::<String>();
                if !POSIX_CLASSES.contains(&name.as_str()) {
                    return Some((index, chars[index..end].iter().collect()));
                }
                index = end;
                class_first = false;
                continue;
            }
        }
        match chars[index] {
            '[' if !in_class => {
                in_class = true;
                class_first = true;
            }
            ']' if in_class && class_first => class_first = false,
            ']' if in_class => in_class = false,
            ch if in_class && !(class_first && ch == '^') => class_first = false,
            _ => {}
        }
        index += 1;
    }
    None
}

pub(super) fn invalid_go_capture_name(pattern: &str) -> Option<(usize, String)> {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut index = 0;
    let mut in_class = false;
    let mut in_posix_class = false;
    let mut class_first = false;
    let mut previous_unescaped = None;
    while index < chars.len() {
        if chars[index] == '\\' {
            if chars.get(index + 1) == Some(&'Q') && !in_class {
                index += 2;
                while index < chars.len() {
                    if chars[index] == '\\' && chars.get(index + 1) == Some(&'E') {
                        index += 2;
                        break;
                    }
                    index += 1;
                }
            } else {
                index += 2;
            }
            previous_unescaped = None;
            continue;
        }
        if !in_class && chars[index] == '(' && chars.get(index + 1) == Some(&'?') {
            let name_start = if chars.get(index + 2) == Some(&'P')
                && chars.get(index + 3) == Some(&'<')
                && chars.len() > index + 4
            {
                Some(index + 4)
            } else if chars.get(index + 2) == Some(&'<') && chars.len() > index + 3 {
                Some(index + 3)
            } else {
                None
            };
            if let Some(name_start) = name_start {
                let Some(name_offset) = chars[name_start..].iter().position(|&ch| ch == '>') else {
                    return Some((index, chars[index..].iter().collect()));
                };
                let name_end = name_start + name_offset;
                let name = &chars[name_start..name_end];
                if name.is_empty()
                    || name
                        .iter()
                        .any(|ch| !ch.is_ascii_alphanumeric() && *ch != '_')
                {
                    return Some((index, chars[index..=name_end].iter().collect()));
                }
            }
        }
        if chars[index] == '[' {
            if in_class && chars.get(index + 1) == Some(&':') {
                in_posix_class = true;
            } else if !in_class {
                in_class = true;
                class_first = true;
            }
        } else if chars[index] == ']' {
            if in_posix_class && previous_unescaped == Some(':') {
                in_posix_class = false;
                class_first = false;
            } else if in_class && class_first {
                class_first = false;
            } else if in_class {
                in_class = false;
                class_first = false;
            }
        }
        if in_class && !(class_first && chars[index] == '^') {
            class_first = false;
        }
        previous_unescaped = Some(chars[index]);
        index += 1;
    }
    None
}

pub(super) fn invalid_go_inline_flags(pattern: &str) -> Option<(usize, String)> {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut index = 0;
    let mut in_class = false;
    let mut in_posix_class = false;
    let mut previous_unescaped = None;
    while index < chars.len() {
        if chars[index] == '\\' {
            if chars.get(index + 1) == Some(&'Q') && !in_class {
                index += 2;
                while index < chars.len() {
                    if chars[index] == '\\' && chars.get(index + 1) == Some(&'E') {
                        index += 2;
                        break;
                    }
                    index += 1;
                }
                previous_unescaped = None;
                continue;
            }
            index += 2;
            previous_unescaped = None;
            continue;
        }
        if !in_class && chars[index] == '(' && chars.get(index + 1) == Some(&'?') {
            let named_capture = (chars.get(index + 2) == Some(&'P')
                && chars.get(index + 3) == Some(&'<')
                && chars.len() > index + 4)
                || (chars.get(index + 2) == Some(&'<') && chars.len() > index + 3);
            if named_capture {
                if let Some(name_end) = chars[index..].iter().position(|&ch| ch == '>') {
                    index += name_end + 1;
                    previous_unescaped = None;
                    continue;
                }
                return None;
            }
            let mut cursor = index + 2;
            let mut negated = false;
            let mut saw_flag = false;
            while cursor < chars.len() {
                match chars[cursor] {
                    'i' | 'm' | 's' | 'U' => {
                        saw_flag = true;
                        cursor += 1;
                    }
                    '-' if !negated => {
                        negated = true;
                        saw_flag = false;
                        cursor += 1;
                    }
                    ':' | ')' if !negated || saw_flag => break,
                    _ => return Some((index, chars[index..=cursor].iter().collect())),
                }
            }
            if cursor == chars.len() || negated && !saw_flag {
                let end = (cursor + 1).min(chars.len());
                return Some((index, chars[index..end].iter().collect()));
            }
            index = cursor + 1;
            previous_unescaped = None;
            continue;
        }
        if chars[index] == '[' {
            if in_class && chars.get(index + 1) == Some(&':') {
                in_posix_class = true;
            } else if !in_class {
                in_class = true;
            }
        } else if chars[index] == ']' {
            if in_posix_class && previous_unescaped == Some(':') {
                in_posix_class = false;
            } else if in_class {
                in_class = false;
            }
        }
        previous_unescaped = Some(chars[index]);
        index += 1;
    }
    None
}

pub(super) fn invalid_go_escape(pattern: &str) -> Option<(usize, &'static str, String)> {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut index = 0;
    let mut in_class = false;
    let mut in_posix_class = false;
    let mut class_first = false;
    let mut previous_unescaped = None;
    let mut class_previous_simple = false;
    let mut class_range_pending = false;
    while index < chars.len() {
        if chars[index] == '\\' {
            let Some(&escaped) = chars.get(index + 1) else {
                return Some((
                    index,
                    "trailing backslash at end of expression",
                    String::new(),
                ));
            };
            if escaped == 'Q' && !in_class {
                index += 2;
                while index < chars.len() {
                    if chars[index] == '\\' && chars.get(index + 1) == Some(&'E') {
                        index += 2;
                        break;
                    }
                    index += 1;
                }
                previous_unescaped = None;
                continue;
            }
            if in_class
                && class_range_pending
                && matches!(escaped, 'd' | 'D' | 's' | 'S' | 'w' | 'W' | 'p' | 'P')
            {
                return Some((
                    index,
                    "invalid escape sequence",
                    chars[index..(index + 2).min(chars.len())].iter().collect(),
                ));
            }
            if matches!(escaped, 'p' | 'P') {
                let end = if chars.get(index + 2) == Some(&'{') {
                    chars[index + 3..]
                        .iter()
                        .position(|&ch| ch == '}')
                        .map(|offset| index + 4 + offset)
                } else if chars.get(index + 2).is_some() {
                    Some(index + 3)
                } else {
                    None
                };
                if let Some(end) = end {
                    index = end;
                    previous_unescaped = None;
                    if in_class {
                        class_previous_simple = false;
                    }
                    class_range_pending = false;
                    continue;
                }
            }
            if escaped == 'x' {
                if chars.get(index + 2) == Some(&'{') {
                    let mut cursor = index + 3;
                    let digits_start = cursor;
                    let mut value = 0_u32;
                    while let Some(ch) = chars.get(cursor).and_then(|ch| ch.to_digit(16)) {
                        value = value.saturating_mul(16).saturating_add(ch);
                        cursor += 1;
                        if value > 0x10ffff {
                            break;
                        }
                    }
                    if cursor == digits_start || chars.get(cursor) != Some(&'}') || value > 0x10ffff
                    {
                        let end = if chars.get(cursor) == Some(&'}') || cursor < chars.len() {
                            cursor + 1
                        } else {
                            cursor.max((index + 3).min(chars.len()))
                        };
                        return Some((
                            index,
                            "invalid escape sequence",
                            chars[index..end].iter().collect(),
                        ));
                    }
                    index = cursor + 1;
                    previous_unescaped = None;
                    class_previous_simple = in_class;
                    class_range_pending = false;
                    continue;
                }
                if !chars
                    .get(index + 2)
                    .is_some_and(|ch| ch.is_ascii_hexdigit())
                    || !chars
                        .get(index + 3)
                        .is_some_and(|ch| ch.is_ascii_hexdigit())
                {
                    let end = (index + 4).min(chars.len());
                    return Some((
                        index,
                        "invalid escape sequence",
                        chars[index..end].iter().collect(),
                    ));
                }
                index += 4;
                previous_unescaped = None;
                class_previous_simple = in_class;
                class_range_pending = false;
                continue;
            }

            let mut octal_end = index + 2;
            if matches!(escaped, '0'..='7') {
                while octal_end < (index + 4).min(chars.len())
                    && matches!(chars[octal_end], '0'..='7')
                {
                    octal_end += 1;
                }
            }
            let valid = match escaped {
                'a' | 'f' | 'n' | 'r' | 't' | 'v' | 'd' | 'D' | 's' | 'S' | 'w' | 'W' | 'p'
                | 'P' => true,
                '0' => true,
                '1'..='7' => chars
                    .get(index + 2)
                    .is_some_and(|ch| matches!(ch, '0'..='7')),
                'A' | 'B' | 'z' => !in_class,
                'b' => !in_class,
                'C' | 'u' | 'U' | '8' | '9' => false,
                ch if ch.is_ascii_alphanumeric() => false,
                ch if ch.is_ascii() => true,
                _ => false,
            };
            if !valid {
                return Some((
                    index,
                    "invalid escape sequence",
                    chars[index..(index + 2).min(chars.len())].iter().collect(),
                ));
            }

            let end = if matches!(escaped, '0'..='7') {
                octal_end
            } else {
                index + 2
            };
            index = end;
            previous_unescaped = None;
            if in_class {
                class_previous_simple =
                    !matches!(escaped, 'd' | 'D' | 's' | 'S' | 'w' | 'W' | 'p' | 'P');
            }
            class_range_pending = false;
            continue;
        }
        if chars[index] == '[' {
            if in_class && chars.get(index + 1) == Some(&':') {
                in_posix_class = true;
                class_previous_simple = false;
            } else if !in_class {
                in_class = true;
                class_first = true;
                class_previous_simple = false;
            }
        } else if chars[index] == ']' {
            if in_posix_class && previous_unescaped == Some(':') {
                in_posix_class = false;
                class_first = false;
                class_previous_simple = false;
            } else if in_class && class_first {
                class_first = false;
                class_previous_simple = true;
            } else if in_class {
                in_class = false;
                class_first = false;
                class_previous_simple = false;
            }
        }
        if in_class && !in_posix_class && chars[index] != '[' && chars[index] != ']' {
            if chars[index] == '-' {
                class_range_pending = class_previous_simple;
                class_previous_simple = !class_previous_simple;
            } else if class_first && chars[index] == '^' {
                class_previous_simple = false;
                class_range_pending = false;
            } else {
                class_previous_simple = true;
                class_range_pending = false;
            }
        }
        if in_class && !(class_first && chars[index] == '^') {
            class_first = false;
        }
        previous_unescaped = Some(chars[index]);
        index += 1;
    }
    None
}

pub(super) fn invalid_go_parentheses(pattern: &str) -> Option<(usize, &'static str, String)> {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut index = 0;
    let mut in_class = false;
    let mut in_posix_class = false;
    let mut class_first = false;
    let mut previous_unescaped = None;
    let mut open_parens = Vec::new();
    while index < chars.len() {
        if chars[index] == '\\' {
            if chars.get(index + 1) == Some(&'Q') && !in_class {
                index += 2;
                while index < chars.len() {
                    if chars[index] == '\\' && chars.get(index + 1) == Some(&'E') {
                        index += 2;
                        break;
                    }
                    index += 1;
                }
            } else {
                index += 2;
            }
            previous_unescaped = None;
            continue;
        }
        if in_class && chars[index] == '[' && chars.get(index + 1) == Some(&':') {
            in_posix_class = true;
        } else if !in_class && chars[index] == '[' {
            in_class = true;
            class_first = true;
        } else if chars[index] == ']' {
            if in_posix_class && previous_unescaped == Some(':') {
                in_posix_class = false;
                class_first = false;
            } else if in_class && class_first {
                class_first = false;
            } else if in_class && !in_posix_class {
                in_class = false;
            }
        }
        if !in_class {
            match chars[index] {
                '(' => open_parens.push(index),
                ')' if open_parens.pop().is_none() => {
                    return Some((index, "unexpected )", pattern.to_owned()));
                }
                _ => {}
            }
        }
        if in_class && !(class_first && chars[index] == '^') {
            class_first = false;
        }
        previous_unescaped = Some(chars[index]);
        index += 1;
    }
    (!open_parens.is_empty()).then(|| (chars.len(), "missing closing )", pattern.to_owned()))
}

pub(super) fn invalid_go_character_class(pattern: &str) -> Option<(usize, &'static str, String)> {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut index = 0;
    let mut class_start = None;
    let mut in_posix_class = false;
    let mut class_first = false;
    let mut previous_unescaped = None;
    while index < chars.len() {
        if chars[index] == '\\' {
            if chars.get(index + 1) == Some(&'Q') && class_start.is_none() {
                index += 2;
                while index < chars.len() {
                    if chars[index] == '\\' && chars.get(index + 1) == Some(&'E') {
                        index += 2;
                        break;
                    }
                    index += 1;
                }
            } else {
                index += 2;
            }
            previous_unescaped = None;
            continue;
        }
        if class_start.is_some() {
            if chars[index] == '[' && chars.get(index + 1) == Some(&':') {
                if let Some(relative_end) = chars[index + 2..]
                    .windows(2)
                    .position(|pair| pair == [':', ']'])
                {
                    let end = index + 2 + relative_end + 2;
                    in_posix_class = true;
                    previous_unescaped = Some(':');
                    index = end - 1;
                    continue;
                }
            }
            if chars[index] == ']' {
                if in_posix_class && previous_unescaped == Some(':') {
                    in_posix_class = false;
                    class_first = false;
                } else if class_first {
                    class_first = false;
                } else if !in_posix_class {
                    class_start = None;
                }
            } else if !(class_first && chars[index] == '^') {
                class_first = false;
            }
        } else if chars[index] == '[' {
            class_start = Some(index);
            class_first = true;
        }
        previous_unescaped = Some(chars[index]);
        index += 1;
    }
    class_start.map(|start| {
        (
            chars.len(),
            "missing closing ]",
            chars[start..].iter().collect(),
        )
    })
}

pub(super) fn invalid_go_class_range(pattern: &str) -> Option<(usize, String)> {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut index = 0;
    let mut in_class = false;
    let mut class_first = false;
    while index < chars.len() {
        if !in_class {
            if chars[index] == '\\' {
                if chars.get(index + 1) == Some(&'Q') {
                    index += 2;
                    while index < chars.len() {
                        if chars[index] == '\\' && chars.get(index + 1) == Some(&'E') {
                            index += 2;
                            break;
                        }
                        index += 1;
                    }
                } else {
                    index += 2;
                }
                continue;
            }
            if chars[index] == '[' {
                in_class = true;
                class_first = true;
            }
            index += 1;
            continue;
        }
        if chars[index] == '[' && chars.get(index + 1) == Some(&':') {
            if let Some(relative_end) = chars[index + 2..]
                .windows(2)
                .position(|pair| pair == [':', ']'])
            {
                index += 2 + relative_end + 2;
                class_first = false;
                continue;
            }
        }
        if chars[index] == ']' && !class_first {
            in_class = false;
            index += 1;
            continue;
        }
        if class_first && chars[index] == '^' {
            index += 1;
            continue;
        }
        class_first = false;
        if chars[index] == '\\'
            && matches!(
                chars.get(index + 1),
                Some('d' | 'D' | 's' | 'S' | 'w' | 'W' | 'p' | 'P')
            )
        {
            index += 2;
            if matches!(chars[index - 1], 'p' | 'P') && chars.get(index) == Some(&'{') {
                index += 1;
                while index < chars.len() && chars[index] != '}' {
                    index += 1;
                }
                if index < chars.len() {
                    index += 1;
                }
            }
            continue;
        }
        if let Some((low, low_end)) = go_regex_class_scalar(&chars, index) {
            if chars.get(low_end) == Some(&'-') && chars.get(low_end + 1) != Some(&']') {
                if let Some((high, high_end)) = go_regex_class_scalar(&chars, low_end + 1) {
                    if high < low {
                        return Some((index, chars[index..high_end].iter().collect()));
                    }
                    index = high_end;
                    continue;
                }
            }
            index = low_end;
            continue;
        }
        index += 1;
    }
    None
}

pub(super) fn go_regex_class_scalar(chars: &[char], index: usize) -> Option<(u32, usize)> {
    let ch = *chars.get(index)?;
    if ch != '\\' {
        return Some((ch as u32, index + 1));
    }
    let escaped = *chars.get(index + 1)?;
    match escaped {
        'a' => Some(('\u{7}' as u32, index + 2)),
        'f' => Some(('\u{c}' as u32, index + 2)),
        'n' => Some(('\n' as u32, index + 2)),
        'r' => Some(('\r' as u32, index + 2)),
        't' => Some(('\t' as u32, index + 2)),
        'v' => Some(('\u{b}' as u32, index + 2)),
        '0'..='7' => {
            if escaped != '0'
                && !chars
                    .get(index + 2)
                    .is_some_and(|ch| matches!(ch, '0'..='7'))
            {
                return None;
            }
            let mut value = escaped.to_digit(8)?;
            let mut end = index + 2;
            while end < (index + 4).min(chars.len()) && matches!(chars[end], '0'..='7') {
                value = value * 8 + chars[end].to_digit(8)?;
                end += 1;
            }
            Some((value, end))
        }
        'x' => {
            if chars.get(index + 2) == Some(&'{') {
                let mut end = index + 3;
                let mut value = 0_u32;
                while let Some(digit) = chars.get(end).and_then(|ch| ch.to_digit(16)) {
                    value = value.checked_mul(16)?.checked_add(digit)?;
                    end += 1;
                }
                (chars.get(end) == Some(&'}')).then_some((value, end + 1))
            } else {
                let high = chars.get(index + 2)?.to_digit(16)?;
                let low = chars.get(index + 3)?.to_digit(16)?;
                Some((high * 16 + low, index + 4))
            }
        }
        ch if ch.is_ascii() && !ch.is_ascii_alphanumeric() => Some((ch as u32, index + 2)),
        _ => None,
    }
}
