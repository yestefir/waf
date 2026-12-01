use std::net::IpAddr;

use http::HeaderMap;
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, de};

const MAX_FORWARDING_HOPS: usize = 32;

pub struct Resolver {
    trusted: NetworkIndex,
    cloudflare: NetworkIndex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolveError;

pub fn is_globally_routable(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && !ip.is_unspecified()
                && !ip.is_broadcast()
                && !ip.is_multicast()
                && octets[0] != 0
                && !(octets[0] == 100 && (64..=127).contains(&octets[1]))
                && !(octets[0] == 192
                    && octets[1] == 0
                    && octets[2] == 0
                    && !matches!(octets[3], 9 | 10))
                && !(octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                && !(octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
                && !(octets[0] == 198 && matches!(octets[1], 18 | 19))
                && !(octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                && !(octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
                && octets[0] < 240
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            !ip.is_loopback()
                && !ip.is_unique_local()
                && !ip.is_unicast_link_local()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && segments[0] & 0xe000 == 0x2000
                && !(segments[0] == 0x2001
                    && segments[1] < 0x0200
                    && !globally_routable_2001(segments))
                && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
                && segments[0] != 0x2002
                && !(segments[0] == 0x3fff && segments[1] <= 0x0fff)
        }
    }
}

fn globally_routable_2001(segments: [u16; 8]) -> bool {
    segments[0] == 0x2001
        && ((segments[1] == 1
            && segments[2..7].iter().all(|segment| *segment == 0)
            && matches!(segments[7], 1..=3))
            || segments[1] == 3
            || (segments[1] == 4 && segments[2] == 0x0112)
            || matches!(segments[1] & 0xfff0, 0x0020 | 0x0030))
}

pub fn rate_limit_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(ip) => IpAddr::V4(ip),
        IpAddr::V6(ip) => IpAddr::V6(ipnet::Ipv6Net::new(ip, 64).expect("IPv6 /64").network()),
    }
}

impl Resolver {
    pub fn new(trusted: &[IpNet], cloudflare: &[IpNet]) -> Self {
        Self {
            trusted: NetworkIndex::new(trusted),
            cloudflare: NetworkIndex::new(cloudflare),
        }
    }

    pub fn trusts(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        self.trusted.contains(address) || self.cloudflare.contains(address)
    }

    pub fn resolve(&self, headers: &HeaderMap, peer: IpAddr) -> Result<IpAddr, ResolveError> {
        let forwarded = join_values(headers.get_all("x-forwarded-for").iter());
        let cloudflare = {
            let mut values = headers.get_all("cf-connecting-ip").iter();
            let first = values.next();
            if values.next().is_some() && self.cloudflare.contains(peer.to_canonical()) {
                return Err(ResolveError);
            }
            first.map(|value| value.as_bytes())
        };
        self.resolve_bytes(forwarded.as_deref(), cloudflare, peer)
    }

    pub fn resolve_values(
        &self,
        forwarded: Option<&str>,
        cloudflare: Option<&str>,
        peer: IpAddr,
    ) -> Result<IpAddr, ResolveError> {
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
    ) -> Result<IpAddr, ResolveError> {
        let peer = peer.to_canonical();
        if !self.trusts(peer) {
            return Ok(peer);
        }

        let cf_ip = cloudflare
            .filter(|value| !value.is_empty())
            .and_then(parse_ip);
        if self.cloudflare.contains(peer) {
            if cloudflare.is_some_and(|value| !value.is_empty()) && cf_ip.is_none() {
                return Err(ResolveError);
            }
            if let Some(ip) = cf_ip {
                return Ok(ip);
            }
        }

        if let Some(forwarded) = forwarded.filter(|value| !value.is_empty()) {
            for (index, value) in forwarded.rsplit(|byte| *byte == b',').enumerate() {
                if index >= MAX_FORWARDING_HOPS {
                    return Err(ResolveError);
                }
                let Some(hop) = parse_ip(value) else {
                    return Err(ResolveError);
                };
                if !self.trusts(hop) {
                    return Ok(hop);
                }
            }
        }
        Err(ResolveError)
    }
}

fn join_values<'a>(values: impl Iterator<Item = &'a http::HeaderValue>) -> Option<Vec<u8>> {
    let mut joined = Vec::new();
    for value in values {
        if !joined.is_empty() {
            joined.push(b',');
        }
        joined.extend_from_slice(value.as_bytes());
    }
    (!joined.is_empty()).then_some(joined)
}

pub fn contains(networks: &[IpNet], ip: IpAddr) -> bool {
    networks.iter().any(|network| network.contains(&ip))
}

#[derive(Default)]
struct NetworkIndex {
    ranges: Vec<(u128, u128)>,
}

impl NetworkIndex {
    fn new(networks: &[IpNet]) -> Self {
        let mut ranges = networks
            .iter()
            .map(|network| match network {
                IpNet::V4(network) => {
                    let prefix = 96 + network.prefix_len();
                    let base = mapped_v4(u32::from(network.network()));
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    (base & mask, (base & mask) | !mask)
                }
                IpNet::V6(network) => {
                    let prefix = network.prefix_len();
                    let base = u128::from(network.network());
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    (base & mask, (base & mask) | !mask)
                }
            })
            .collect::<Vec<_>>();
        ranges.sort_unstable_by_key(|range| range.0);
        let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
        for (lo, hi) in ranges {
            if let Some(last) = merged.last_mut()
                && (lo <= last.1 || last.1.checked_add(1).is_some_and(|next| lo <= next))
            {
                last.1 = last.1.max(hi);
            } else {
                merged.push((lo, hi));
            }
        }
        Self { ranges: merged }
    }

    fn contains(&self, address: IpAddr) -> bool {
        let address = match address {
            IpAddr::V4(address) => mapped_v4(u32::from(address)),
            IpAddr::V6(address) => u128::from(address),
        };
        let index = self.ranges.partition_point(|(lo, _)| *lo <= address);
        index > 0 && self.ranges[index - 1].1 >= address
    }
}

fn mapped_v4(address: u32) -> u128 {
    (0xffff_u128 << 32) | u128::from(address)
}

pub fn deserialize_networks<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<IpNet>, D::Error> {
    let values = Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default();
    parse_networks(&values).map_err(de::Error::custom)
}

pub fn parse_networks(values: &[String]) -> Result<Vec<IpNet>, String> {
    values
        .iter()
        .map(|value| {
            let network = if let Ok(network) = value.parse::<IpNet>() {
                network
            } else {
                match value.parse::<IpAddr>() {
                    Ok(IpAddr::V4(address)) => IpNet::from(IpAddr::V4(address)),
                    Ok(IpAddr::V6(address)) if address.to_ipv4_mapped().is_some() => IpNet::V6(
                        ipnet::Ipv6Net::new(address, 32).map_err(|error| error.to_string())?,
                    ),
                    Ok(IpAddr::V6(address)) => IpNet::from(IpAddr::V6(address)),
                    Err(_) => {
                        return Err(format!("invalid CIDR address: {value}"));
                    }
                }
            };
            if let IpNet::V6(v6) = network
                && v6.prefix_len() >= 96
                && let Some(ip) = v6.addr().to_ipv4_mapped()
            {
                return ipnet::Ipv4Net::new(ip, v6.prefix_len() - 96)
                    .map(IpNet::V4)
                    .map_err(|error| error.to_string());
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
                "CDN precedence",
                "172.64.1.2",
                "198.51.100.7",
                "203.0.113.4",
                "203.0.113.4",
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
                resolver.resolve(&headers, peer).unwrap(),
                expected.parse::<IpAddr>().unwrap(),
                "{name}"
            );
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.2, invalid"),
        );
        assert!(
            resolver
                .resolve(&headers, "10.0.0.1".parse().unwrap())
                .is_err()
        );
        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.2"));
        headers.insert("cf-connecting-ip", HeaderValue::from_static("invalid"));
        assert!(
            resolver
                .resolve(&headers, "172.64.1.2".parse().unwrap())
                .is_err()
        );
        assert!(
            resolver
                .resolve(&HeaderMap::new(), "10.0.0.1".parse().unwrap())
                .is_err()
        );
    }

    #[test]
    fn combines_forwarding_fields_and_rejects_ambiguous_cloudflare_identity() {
        let resolver = Resolver::new(&[], &["172.64.0.0/13".parse().unwrap()]);
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_static("203.0.113.9"));
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.7, 172.64.1.2"),
        );
        headers.append("cf-connecting-ip", HeaderValue::from_static("203.0.113.4"));
        headers.append("cf-connecting-ip", HeaderValue::from_static("203.0.113.5"));
        assert!(
            resolver
                .resolve(&headers, "172.64.1.2".parse().unwrap())
                .is_err()
        );

        headers.remove("cf-connecting-ip");
        let ip = resolver
            .resolve(&headers, "172.64.1.2".parse().unwrap())
            .unwrap();
        assert_eq!(ip, "198.51.100.7".parse::<IpAddr>().unwrap());
    }
}
