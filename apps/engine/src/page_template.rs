//! Liquid templates for the pages the WAF serves itself.
//!
//! Pages run on the request path and their authors are not the WAF's authors, so
//! the language is deliberately smaller than full Liquid: no loops (`for`,
//! `tablerow`, `cycle`), no counters and no file access (`include`, `render`).
//! A template that uses them fails to parse, at load, instead of tying up a
//! worker at request time. Conditionals, `assign`, `capture`, `raw` and all
//! standard filters are available.

use std::sync::OnceLock;

use liquid::{Object, Parser, ParserBuilder, model::Value};
use liquid_lib::stdlib;

use crate::page_assets::Assets;

/// Rendered pages larger than this are refused.
pub const MAX_RENDERED_BYTES: usize = 512 * 1024;

pub struct Template {
    inner: liquid::Template,
}

fn parser() -> &'static Parser {
    static PARSER: OnceLock<Parser> = OnceLock::new();
    PARSER.get_or_init(|| {
        ParserBuilder::new()
            .tag(stdlib::AssignTag)
            .block(stdlib::RawBlock)
            .block(stdlib::IfBlock)
            .block(stdlib::UnlessBlock)
            .block(stdlib::CommentBlock)
            .block(stdlib::CaptureBlock)
            .block(stdlib::CaseBlock)
            .filter(stdlib::Abs)
            .filter(stdlib::Append)
            .filter(stdlib::AtLeast)
            .filter(stdlib::AtMost)
            .filter(stdlib::Capitalize)
            .filter(stdlib::Ceil)
            .filter(stdlib::Compact)
            .filter(stdlib::Concat)
            .filter(stdlib::Date)
            .filter(stdlib::Default)
            .filter(stdlib::DividedBy)
            .filter(stdlib::Downcase)
            .filter(stdlib::Escape)
            .filter(stdlib::EscapeOnce)
            .filter(stdlib::First)
            .filter(stdlib::Floor)
            .filter(stdlib::Join)
            .filter(stdlib::Last)
            .filter(stdlib::Lstrip)
            .filter(stdlib::Map)
            .filter(stdlib::Minus)
            .filter(stdlib::Modulo)
            .filter(stdlib::NewlineToBr)
            .filter(stdlib::Plus)
            .filter(stdlib::Prepend)
            .filter(stdlib::Remove)
            .filter(stdlib::RemoveFirst)
            .filter(stdlib::Replace)
            .filter(stdlib::ReplaceFirst)
            .filter(stdlib::Reverse)
            .filter(stdlib::Round)
            .filter(stdlib::Rstrip)
            .filter(stdlib::Size)
            .filter(stdlib::Slice)
            .filter(stdlib::Sort)
            .filter(stdlib::SortNatural)
            .filter(stdlib::Split)
            .filter(stdlib::Strip)
            .filter(stdlib::StripHtml)
            .filter(stdlib::StripNewlines)
            .filter(stdlib::Times)
            .filter(stdlib::Truncate)
            .filter(stdlib::TruncateWords)
            .filter(stdlib::Uniq)
            .filter(stdlib::Upcase)
            .filter(stdlib::UrlDecode)
            .filter(stdlib::UrlEncode)
            .filter(stdlib::Where)
            .build()
            .expect("the Liquid parser is built from fixed parts")
    })
}

impl Template {
    pub fn parse(source: &str) -> Result<Self, String> {
        parser()
            .parse(source)
            .map(|inner| Self { inner })
            .map_err(|error| error.to_string())
    }

    pub fn render(&self, globals: &Object) -> Result<String, String> {
        let html = self
            .inner
            .render(globals)
            .map_err(|error| error.to_string())?;
        if html.len() > MAX_RENDERED_BYTES {
            return Err("rendered page exceeds 512 KiB".into());
        }
        Ok(html)
    }
}

/// `vars.json` of the page directories: free-form values for the template, such
/// as a title, a logo URL or colors, available as `vars`.
pub fn vars(assets: &Assets) -> Result<Object, String> {
    let Some(text) = assets
        .optional("vars.json")
        .map_err(|error| error.to_string())?
    else {
        return Ok(Object::new());
    };
    let json: serde_json::Value =
        serde_json::from_str(&text).map_err(|error| format!("vars.json: {error}"))?;
    let serde_json::Value::Object(_) = &json else {
        return Err("vars.json must hold a JSON object".into());
    };
    match liquid::model::to_value(&json).map_err(|error| format!("vars.json: {error}"))? {
        Value::Object(object) => Ok(object),
        _ => Err("vars.json must hold a JSON object".into()),
    }
}

/// The host name a visitor used, as a template may print it in HTML or inside a
/// quoted JavaScript string: plain DNS-style names only, otherwise empty.
pub fn safe_host(host: &str) -> String {
    let host = crate::config::normalize_host(host);
    if host.len() <= 253
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        host
    } else {
        String::new()
    }
}

/// HTML-escaped copy of a value that comes from a visitor or an account.
pub fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use liquid::ValueView;

    #[test]
    fn renders_conditions_and_filters() {
        let template = Template::parse(
            "{% if waf.mode == \"pow\" %}work{% else %}other{% endif %} {{ title | upcase }}",
        )
        .unwrap();
        let globals = liquid::object!({"waf": {"mode": "pow"}, "title": "shop"});
        assert_eq!(template.render(&globals).unwrap(), "work SHOP");
    }

    #[test]
    fn loops_and_file_access_are_refused() {
        for source in [
            "{% for i in (1..1000000000) %}x{% endfor %}",
            "{% tablerow i in (1..9) %}x{% endtablerow %}",
            "{% cycle 'a', 'b' %}",
            "{% include 'other' %}",
            "{% render 'other' %}",
            "{% increment counter %}",
        ] {
            assert!(Template::parse(source).is_err(), "{source}");
        }
        // Script text with braces is fine; Liquid only reacts to `{{` and `{%`.
        assert!(Template::parse("<script>var a = {b: {c: 1}};</script>").is_ok());
        assert!(Template::parse("{% raw %}{{ not a value }}{% endraw %}").is_ok());
    }

    #[test]
    fn host_names_are_plain() {
        assert_eq!(safe_host("Shop.Example.com:8443"), "shop.example.com");
        assert_eq!(safe_host("a\"b.test"), "");
        assert_eq!(safe_host("a\\b.test"), "");
    }

    #[test]
    fn vars_must_be_an_object() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vars.json"), "[1]").unwrap();
        let assets = Assets::new(&[])
            .overlay(dir.path(), &["vars.json"])
            .unwrap();
        assert!(vars(&assets).is_err());
        std::fs::write(dir.path().join("vars.json"), "{\"title\": \"Shop\"}").unwrap();
        let object = vars(&assets).unwrap();
        assert_eq!(object.get("title").unwrap().to_kstr(), "Shop");
    }
}
