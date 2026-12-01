use super::*;

pub(super) fn invalid_go_nested_repeat_size(pattern: &str) -> Option<(usize, String)> {
    let source_repeats = go_counted_repeat_spans(pattern);
    if source_repeats.len() < 2 {
        return None;
    }
    let normalized = go_regex_pattern(pattern);
    let ast = parse_regex_ast(&normalized)
        .or_else(|| normalized.strip_suffix('\\').and_then(parse_regex_ast))?;
    let mut repeat_index = 0;
    let invalid_repeat = find_invalid_nested_repeat(&ast, &mut repeat_index)?;
    let (start, end) = *source_repeats.get(invalid_repeat)?;
    Some((
        start,
        pattern.chars().skip(start).take(end - start).collect(),
    ))
}

pub(super) fn has_invalid_nested_repeat_size(pattern: &str) -> bool {
    if go_counted_repeat_spans(pattern).len() < 2 {
        return false;
    }
    let Some(ast) = parse_regex_ast(pattern) else {
        return false;
    };
    find_invalid_nested_repeat(&ast, &mut 0).is_some()
}

pub(super) fn parse_regex_ast(pattern: &str) -> Option<regex_syntax::ast::Ast> {
    let mut parser = regex_syntax::ast::parse::ParserBuilder::new();
    parser.octal(true).nest_limit(GO_REGEX_NEST_LIMIT);
    parser.build().parse(pattern).ok()
}

pub(super) fn go_repeat_parse_error(pattern: &str) -> Option<(usize, &'static str, String)> {
    let mut parser = regex_syntax::ast::parse::ParserBuilder::new();
    parser.octal(true).nest_limit(GO_REGEX_NEST_LIMIT);
    let Err(error) = parser.build().parse(pattern) else {
        return None;
    };
    if !matches!(
        error.kind(),
        regex_syntax::ast::ErrorKind::RepetitionMissing
    ) {
        return None;
    }
    let span = error.span();
    let byte_offset = span.start.offset;
    let offset = pattern
        .get(..byte_offset)
        .unwrap_or_default()
        .chars()
        .count();
    if let Some(expression) = previous_go_repeat(pattern, byte_offset) {
        return Some((
            offset,
            "invalid nested repetition operator",
            expression.to_owned(),
        ));
    }
    Some((
        offset,
        "missing argument to repetition operator",
        pattern
            .get(byte_offset..span.end.offset)
            .unwrap_or(pattern)
            .to_owned(),
    ))
}

pub(super) fn find_invalid_nested_repeat(
    ast: &regex_syntax::ast::Ast,
    repeat_index: &mut usize,
) -> Option<usize> {
    use regex_syntax::ast::{Ast, RepetitionKind};
    match ast {
        Ast::Repetition(repetition) => {
            if let Some(index) = find_invalid_nested_repeat(&repetition.ast, repeat_index) {
                return Some(index);
            }
            if matches!(repetition.op.kind, RepetitionKind::Range(_)) {
                let index = *repeat_index;
                *repeat_index += 1;
                if !repeat_tree_valid(ast, 1000) {
                    return Some(index);
                }
            }
        }
        Ast::Group(group) => return find_invalid_nested_repeat(&group.ast, repeat_index),
        Ast::Alternation(alternation) => {
            for ast in &alternation.asts {
                if let Some(index) = find_invalid_nested_repeat(ast, repeat_index) {
                    return Some(index);
                }
            }
        }
        Ast::Concat(concat) => {
            for ast in &concat.asts {
                if let Some(index) = find_invalid_nested_repeat(ast, repeat_index) {
                    return Some(index);
                }
            }
        }
        _ => {}
    }
    None
}

pub(super) fn repeat_tree_valid(ast: &regex_syntax::ast::Ast, budget: u64) -> bool {
    use regex_syntax::ast::{Ast, RepetitionKind, RepetitionRange};
    match ast {
        Ast::Repetition(repetition) => {
            let (is_counted, count) = match &repetition.op.kind {
                RepetitionKind::Range(RepetitionRange::Exactly(value)) => (true, *value as u64),
                RepetitionKind::Range(RepetitionRange::AtLeast(min)) => (true, *min as u64),
                RepetitionKind::Range(RepetitionRange::Bounded(_, max)) => (true, *max as u64),
                _ => (false, 1),
            };
            let count = count.max(1);
            if is_counted && count > budget {
                return false;
            }
            repeat_tree_valid(
                &repetition.ast,
                if is_counted { budget / count } else { budget },
            )
        }
        Ast::Group(group) => repeat_tree_valid(&group.ast, budget),
        Ast::Alternation(alternation) => alternation
            .asts
            .iter()
            .all(|ast| repeat_tree_valid(ast, budget)),
        Ast::Concat(concat) => concat.asts.iter().all(|ast| repeat_tree_valid(ast, budget)),
        _ => true,
    }
}

pub(super) fn go_counted_repeat_spans(pattern: &str) -> Vec<(usize, usize)> {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut spans = Vec::new();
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
        if !in_class
            && chars[index] == '{'
            && let Some((mut end, _, _)) = go_repeat_bounds(&chars, index)
        {
            if chars.get(end) == Some(&'?') {
                end += 1;
            }
            spans.push((index, end));
            index = end;
            previous_unescaped = None;
            continue;
        }
        if in_class && !(class_first && chars[index] == '^') {
            class_first = false;
        }
        previous_unescaped = Some(chars[index]);
        index += 1;
    }
    spans
}

pub(super) fn go_invalid_repeat_size(pattern: &str) -> Option<(usize, String)> {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut index = 0;
    let mut in_class = false;
    let mut in_posix_class = false;
    let mut class_first = false;
    let mut previous_unescaped = None;
    while index < chars.len() {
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
            previous_unescaped = None;
            continue;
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
        if !in_class
            && chars[index] == '{'
            && let Some((end, min, max)) = go_repeat_bounds(&chars, index)
            && (min > 1000 || max.is_some_and(|value| value > 1000 || min > value))
        {
            return Some((index, chars[index..end].iter().collect()));
        }
        if in_class && !(class_first && chars[index] == '^') {
            class_first = false;
        }
        previous_unescaped = Some(chars[index]);
        index += 1;
    }
    None
}

pub(super) fn previous_go_repeat(pattern: &str, end: usize) -> Option<&str> {
    let prefix = pattern.get(..end)?;
    let chars = prefix.chars().collect::<Vec<_>>();
    let last = *chars.last()?;
    if last == '?' && chars.len() > 1 {
        let repeat_end = chars.len() - 1;
        let previous = chars[repeat_end - 1];
        if matches!(previous, '*' | '+' | '?') {
            let backslashes = chars[..repeat_end - 1]
                .iter()
                .rev()
                .take_while(|&&ch| ch == '\\')
                .count();
            if backslashes % 2 == 0 {
                let start_byte = prefix.char_indices().nth(repeat_end - 1)?.0;
                return pattern.get(start_byte..end);
            }
        }
        if previous == '}' {
            let start = chars[..repeat_end].iter().rposition(|&ch| ch == '{')?;
            let (parsed_end, _, _) = go_repeat_bounds(&chars[..repeat_end], start)?;
            if parsed_end == repeat_end {
                let start_byte = prefix.char_indices().nth(start)?.0;
                return pattern.get(start_byte..end);
            }
        }
    }
    if matches!(last, '*' | '+' | '?') {
        let backslashes = chars[..chars.len() - 1]
            .iter()
            .rev()
            .take_while(|&&ch| ch == '\\')
            .count();
        if backslashes % 2 == 0 {
            return pattern.get(end - last.len_utf8()..end);
        }
    }
    if last != '}' {
        return None;
    }
    let start = chars.iter().rposition(|&ch| ch == '{')?;
    let backslashes = chars[..start]
        .iter()
        .rev()
        .take_while(|&&ch| ch == '\\')
        .count();
    if backslashes % 2 != 0 {
        return None;
    }
    let (repeat_end, _, _) = go_repeat_bounds(&chars, start)?;
    if repeat_end != chars.len() {
        return None;
    }
    let start_byte = prefix.char_indices().nth(start)?.0;
    pattern.get(start_byte..end)
}

pub(super) fn go_repeat_bounds(chars: &[char], start: usize) -> Option<(usize, u64, Option<u64>)> {
    let mut index = start + 1;
    let min_start = index;
    while chars.get(index).is_some_and(char::is_ascii_digit) {
        index += 1;
    }
    if index == min_start || (index - min_start > 1 && chars[min_start] == '0') {
        return None;
    }
    let min = chars[min_start..index]
        .iter()
        .fold(0_u64, |value, ch| {
            value
                .saturating_mul(10)
                .saturating_add(ch.to_digit(10).unwrap_or(0) as u64)
        })
        .min(1001);
    let max = if chars.get(index) == Some(&',') {
        index += 1;
        let max_start = index;
        while chars.get(index).is_some_and(char::is_ascii_digit) {
            index += 1;
        }
        if index == max_start {
            None
        } else {
            if index - max_start > 1 && chars[max_start] == '0' {
                return None;
            }
            Some(
                chars[max_start..index]
                    .iter()
                    .fold(0_u64, |value, ch| {
                        value
                            .saturating_mul(10)
                            .saturating_add(ch.to_digit(10).unwrap_or(0) as u64)
                    })
                    .min(1001),
            )
        }
    } else {
        Some(min)
    };
    if chars.get(index) != Some(&'}') {
        return None;
    }
    Some((index + 1, min, max))
}
