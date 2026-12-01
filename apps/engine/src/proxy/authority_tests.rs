use super::*;

#[test]
fn host_field_cardinality_and_http11_requirement_are_enforced() {
    let mut headers = HeaderMap::new();
    assert!(!request_host_supported(&headers, Version::HTTP_11));
    headers.insert(header::HOST, HeaderValue::from_static("one.example"));
    assert!(request_host_supported(&headers, Version::HTTP_11));
    headers.insert(header::HOST, HeaderValue::from_static("user@one.example"));
    assert!(!request_host_supported(&headers, Version::HTTP_11));
    headers.insert(header::HOST, HeaderValue::from_static("one.example:99999"));
    assert!(!request_host_supported(&headers, Version::HTTP_11));
    headers.insert(header::HOST, HeaderValue::from_static("one.example"));
    headers.append(header::HOST, HeaderValue::from_static("two.example"));
    assert!(!request_host_supported(&headers, Version::HTTP_11));
}

#[test]
fn site_method_policy_defaults_to_common_methods_and_allows_configured_extensions() {
    let site: Site = serde_yaml::from_str(
        "name: test\nlisten: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\n",
    )
    .unwrap();
    assert!(method_allowed(&site, &Method::GET));
    assert!(method_allowed(&site, &Method::PATCH));
    assert!(!method_allowed(
        &site,
        &Method::from_bytes(b"PROPFIND").unwrap()
    ));
    let site: Site = serde_yaml::from_str(
        "name: test\nlisten: 127.0.0.1:8080\nupstream: http://127.0.0.1:3000\nallowed_methods: [GET, PROPFIND]\n",
    )
    .unwrap();
    assert!(method_allowed(
        &site,
        &Method::from_bytes(b"PROPFIND").unwrap()
    ));
}

#[test]
fn http2_host_must_match_authority_after_scheme_normalization() {
    let uri = "https://example.com/path".parse::<Uri>().unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(header::HOST, HeaderValue::from_static("EXAMPLE.COM:443"));
    assert!(request_authority_supported(&uri, &headers, Version::HTTP_2));
    headers.insert(header::HOST, HeaderValue::from_static("other.example"));
    assert!(!request_authority_supported(
        &uri,
        &headers,
        Version::HTTP_2
    ));
}
