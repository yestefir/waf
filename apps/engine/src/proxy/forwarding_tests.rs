use super::*;

#[test]
fn real_ip_is_one_address_and_forwarded_for_keeps_the_peer() {
    for (client, peer) in [
        ("203.0.113.9", "172.30.0.254"),
        ("2001:db8::1", "2001:db8::1"),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", HeaderValue::from_static("spoofed"));
        insert_client_ip_headers(&mut headers, client.parse().unwrap(), peer.parse().unwrap());
        assert_eq!(headers.get_all("x-real-ip").iter().count(), 1);
        assert_eq!(headers["x-real-ip"], client);
        assert_eq!(headers["x-forwarded-for"], format!("{client}, {peer}"));
    }
}
