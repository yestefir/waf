pub(super) fn ssrf_url_targets(input: &str) -> Vec<String> {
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
