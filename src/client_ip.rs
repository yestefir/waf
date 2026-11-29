use std::net::IpAddr;

use http::HeaderMap;
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, de};

pub struct Resolver {
    trusted: Vec<IpNet>,
    cloudflare: Vec<IpNet>,
}

impl Resolver {
    pub fn new(trusted: &[IpNet], cloudflare: &[IpNet]) -> Self {
        Self {
            trusted: trusted.to_vec(),
            cloudflare: cloudflare.to_vec(),
        }
    }

    pub fn trusts(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        contains(&self.trusted, address) || contains(&self.cloudflare, address)
    }

    pub fn resolve(&self, headers: &HeaderMap, peer: IpAddr) -> IpAddr {
        self.resolve_bytes(
            headers.get("x-forwarded-for").map(|value| value.as_bytes()),
            headers
                .get("cf-connecting-ip")
                .map(|value| value.as_bytes()),
            peer,
        )
    }

    pub fn resolve_values(
        &self,
        forwarded: Option<&str>,
        cloudflare: Option<&str>,
        peer: IpAddr,
    ) -> IpAddr {
        self.resolve_bytes(
            forwarded.map(str::as_bytes),
            cloudflare.map(str::as_bytes),
            peer,
        )
    }

    fn resolve_bytes(
        &self,
        forwarded: Option<&[u8]>,
        cloudflare: Option<&[u8]>,
        peer: IpAddr,
    ) -> IpAddr {
        let peer = peer.to_canonical();
        if !self.trusts(peer) {
            return peer;
        }

        let cf_ip = cloudflare
            .filter(|value| !value.is_empty())
            .and_then(parse_ip);
        if contains(&self.cloudflare, peer)
            && let Some(ip) = cf_ip
        {
            return ip;
        }

        let mut current = peer;
        if let Some(forwarded) = forwarded.filter(|value| !value.is_empty()) {
            for value in forwarded.rsplit(|byte| *byte == b',') {
                let Some(hop) = parse_ip(value) else {
                    break;
                };
                if !self.trusts(hop) {
                    return hop;
                }
                current = hop;
            }
        }
        // A trusted forwarder can preserve the Cloudflare identity when the
        // chain provides no untrusted client address of its own.
        cf_ip.unwrap_or(current)
    }
}

pub fn contains(networks: &[IpNet], ip: IpAddr) -> bool {
    networks.iter().any(|network| network.contains(&ip))
}

pub fn deserialize_networks<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<IpNet>, D::Error> {
    Vec::<String>::deserialize(deserializer)?
        .into_iter()
        .map(|value| {
            let network = value
                .parse::<IpNet>()
                .or_else(|_| value.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| de::Error::custom(format!("invalid IP address or CIDR {value:?}")))?;
            if let IpNet::V6(v6) = network
                && v6.prefix_len() >= 96
                && let Some(ip) = v6.addr().to_ipv4_mapped()
            {
                return ipnet::Ipv4Net::new(ip, v6.prefix_len() - 96)
                    .map(IpNet::V4)
                    .map_err(de::Error::custom);
            }
            Ok(network)
        })
        .collect()
}

fn parse_ip(value: &[u8]) -> Option<IpAddr> {
    std::str::from_utf8(value)
        .ok()?
        .trim()
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn go_client_ip_cases() {
        let resolver = Resolver::new(
            &[
                "10.0.0.0/8".parse().unwrap(),
                "127.0.0.1/32".parse().unwrap(),
            ],
            &["172.64.0.0/13".parse().unwrap()],
        );
        let cases = [
            (
                "untrusted peer",
                "198.51.100.7",
                "203.0.113.2",
                "203.0.113.3",
                "198.51.100.7",
                false,
            ),
            (
                "trusted chain",
                "10.0.0.1",
                "203.0.113.2, 198.51.100.7, 10.0.0.2",
                "",
                "198.51.100.7",
                true,
            ),
            (
                "malformed hop",
                "10.0.0.1",
                "203.0.113.2, invalid",
                "",
                "10.0.0.1",
                true,
            ),
            (
                "CDN precedence",
                "172.64.1.2",
                "198.51.100.7",
                "203.0.113.4",
                "203.0.113.4",
                true,
            ),
            (
                "forwarder fallback",
                "127.0.0.1",
                "",
                "203.0.113.5",
                "203.0.113.5",
                true,
            ),
            (
                "malformed CDN address",
                "172.64.1.2",
                "198.51.100.7",
                "invalid",
                "198.51.100.7",
                true,
            ),
            (
                "IPv6 peer",
                "2001:db8::1",
                "203.0.113.2",
                "",
                "2001:db8::1",
                false,
            ),
            (
                "mapped peer and client",
                "::ffff:10.0.0.1",
                "::ffff:203.0.113.8",
                "",
                "203.0.113.8",
                true,
            ),
        ];
        for (name, peer, xff, cf, expected, trusted) in cases {
            let mut headers = HeaderMap::new();
            headers.insert("x-forwarded-for", HeaderValue::from_str(xff).unwrap());
            headers.insert("cf-connecting-ip", HeaderValue::from_str(cf).unwrap());
            headers.insert("x-real-ip", HeaderValue::from_static("192.0.2.99"));
            let peer = peer.parse().unwrap();
            assert_eq!(resolver.trusts(peer), trusted, "{name}");
            assert_eq!(
                resolver.resolve(&headers, peer),
                expected.parse::<IpAddr>().unwrap(),
                "{name}"
            );
        }
    }

    #[test]
    fn uses_first_repeated_forwarding_field_like_go() {
        let resolver = Resolver::new(&[], &["172.64.0.0/13".parse().unwrap()]);
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_static("203.0.113.2"));
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.7, 172.64.1.2"),
        );
        headers.append("cf-connecting-ip", HeaderValue::from_static("203.0.113.4"));
        headers.append("cf-connecting-ip", HeaderValue::from_static("203.0.113.5"));
        let ip = resolver.resolve(&headers, "172.64.1.2".parse().unwrap());
        assert_eq!(ip, "203.0.113.4".parse::<IpAddr>().unwrap());

        headers.remove("cf-connecting-ip");
        let ip = resolver.resolve(&headers, "172.64.1.2".parse().unwrap());
        assert_eq!(ip, "203.0.113.2".parse::<IpAddr>().unwrap());
    }
}
