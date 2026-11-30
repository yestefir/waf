use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use reqwest::{Client, StatusCode, Url, header::HeaderValue};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, DeserializeSeed, IgnoredAny, MapAccess, Visitor},
};
use tokio::sync::{Mutex as AsyncMutex, watch};

const MAX_BODY: usize = 65_536;
const MAX_CACHE_BYTES: usize = 64 << 20;
const MAX_CITY_BYTES: usize = 256;
const MAX_ORGANIZATION_BYTES: usize = 512;

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub api_url: String,
    pub timeout_ms: u64,
    pub cache_ttl_seconds: u64,
    pub cache_entries: u64,
    #[serde(skip)]
    pub timeout: Option<Duration>,
    #[serde(skip)]
    pub cache_ttl: Option<Duration>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            api_url: "https://api.yestefir.com/v1/geoip".into(),
            timeout_ms: 1500,
            cache_ttl_seconds: 600,
            cache_entries: 10_000,
            timeout: None,
            cache_ttl: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Network {
    Hosting,
    Unknown,
}

#[derive(Clone, Debug)]
pub struct Info {
    pub country: Option<String>,
    pub city: Option<String>,
    pub location: Option<(f64, f64)>,
    pub asn: Option<u32>,
    pub organization: Option<String>,
    pub network: Network,
}

impl Default for Info {
    fn default() -> Self {
        Self {
            country: None,
            city: None,
            location: None,
            asn: None,
            organization: None,
            network: Network::Unknown,
        }
    }
}

struct WireInfo {
    ip: String,
    country: Country,
    city: Option<String>,
    location: Location,
    asn: Option<u32>,
    organization: Option<String>,
    net: String,
}

impl Default for WireInfo {
    fn default() -> Self {
        Self {
            ip: String::new(),
            country: Country::default(),
            city: None,
            location: Location::default(),
            asn: None,
            organization: None,
            net: String::new(),
        }
    }
}

impl<'de> Deserialize<'de> for WireInfo {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct WireInfoVisitor;

        impl<'de> Visitor<'de> for WireInfoVisitor {
            type Value = WireInfo;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a GeoIP service response object")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(WireInfo::default())
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut response = WireInfo::default();
                while let Some(key) = map.next_key::<String>()? {
                    if crate::module::go_json_field_eq(&key, "ip") {
                        set_value_string(map.next_value()?, &mut response.ip)?;
                    } else if crate::module::go_json_field_eq(&key, "country") {
                        let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                        update_nested(raw.get(), CountrySeed(&mut response.country))?;
                    } else if crate::module::go_json_field_eq(&key, "city") {
                        response.city = decode_raw(map.next_value()?)?;
                    } else if crate::module::go_json_field_eq(&key, "location") {
                        let raw = map.next_value::<Box<serde_json::value::RawValue>>()?;
                        update_nested(raw.get(), LocationSeed(&mut response.location))?;
                    } else if crate::module::go_json_field_eq(&key, "asn") {
                        response.asn = decode_raw(map.next_value()?)?;
                    } else if crate::module::go_json_field_eq(&key, "organization") {
                        response.organization = decode_raw(map.next_value()?)?;
                    } else if crate::module::go_json_field_eq(&key, "net") {
                        set_value_string(map.next_value()?, &mut response.net)?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(response)
            }
        }

        deserializer.deserialize_any(WireInfoVisitor)
    }
}

#[derive(Default)]
struct Country {
    code: Option<String>,
}

#[derive(Default)]
struct Location {
    latitude: Option<f64>,
    longitude: Option<f64>,
}

struct CountrySeed<'a>(&'a mut Country);

impl<'de> DeserializeSeed<'de> for CountrySeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(CountryVisitor(self.0))
    }
}

struct CountryVisitor<'a>(&'a mut Country);

impl<'de> Visitor<'de> for CountryVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a GeoIP country object")
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        while let Some(key) = map.next_key::<String>()? {
            if crate::module::go_json_field_eq(&key, "code") {
                self.0.code = decode_raw(map.next_value()?)?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

struct LocationSeed<'a>(&'a mut Location);

impl<'de> DeserializeSeed<'de> for LocationSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(LocationVisitor(self.0))
    }
}

struct LocationVisitor<'a>(&'a mut Location);

impl<'de> Visitor<'de> for LocationVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a GeoIP location object")
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        while let Some(key) = map.next_key::<String>()? {
            if crate::module::go_json_field_eq(&key, "latitude") {
                self.0.latitude = decode_raw(map.next_value()?)?;
            } else if crate::module::go_json_field_eq(&key, "longitude") {
                self.0.longitude = decode_raw(map.next_value()?)?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

fn decode_raw<T, E>(raw: Box<serde_json::value::RawValue>) -> Result<T, E>
where
    T: for<'de> Deserialize<'de>,
    E: de::Error,
{
    serde_json::from_str(raw.get()).map_err(E::custom)
}

fn set_value_string<E>(raw: Box<serde_json::value::RawValue>, target: &mut String) -> Result<(), E>
where
    E: de::Error,
{
    if raw.get().trim() != "null" {
        *target = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

fn update_nested<S, E>(raw: &str, seed: S) -> Result<(), E>
where
    S: for<'de> DeserializeSeed<'de, Value = ()>,
    E: de::Error,
{
    if raw.trim() == "null" {
        return Ok(());
    }
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    seed.deserialize(&mut deserializer).map_err(E::custom)?;
    deserializer.end().map_err(E::custom)
}

pub struct Resolver {
    client: Client,
    endpoint: Url,
    key: HeaderValue,
    cache: Mutex<CacheState>,
    health: AsyncMutex<Option<(Instant, bool)>>,
    ttl: Duration,
}

struct CacheState {
    entries: HashMap<IpAddr, CacheEntry>,
    bytes: usize,
    head: Option<IpAddr>,
    tail: Option<IpAddr>,
    in_flight: HashMap<IpAddr, watch::Sender<Option<Result<Arc<Info>, &'static str>>>>,
    retry_at: Option<Instant>,
    capacity: usize,
    capacity_bytes: usize,
}

struct CacheEntry {
    info: Arc<Info>,
    expires_at: Instant,
    prev: Option<IpAddr>,
    next: Option<IpAddr>,
    weight: usize,
}

impl CacheState {
    fn remove(&mut self, ip: IpAddr) -> Option<CacheEntry> {
        let entry = self.entries.remove(&ip)?;
        self.bytes = self.bytes.saturating_sub(entry.weight);
        if let Some(prev) = entry.prev {
            self.entries.get_mut(&prev).expect("cache prev entry").next = entry.next;
        } else {
            self.head = entry.next;
        }
        if let Some(next) = entry.next {
            self.entries.get_mut(&next).expect("cache next entry").prev = entry.prev;
        } else {
            self.tail = entry.prev;
        }
        Some(entry)
    }

    fn insert_front(&mut self, ip: IpAddr, mut entry: CacheEntry) {
        self.bytes = self.bytes.saturating_add(entry.weight);
        entry.prev = None;
        entry.next = self.head;
        if let Some(head) = self.head {
            self.entries.get_mut(&head).expect("cache head entry").prev = Some(ip);
        } else {
            self.tail = Some(ip);
        }
        self.head = Some(ip);
        self.entries.insert(ip, entry);
    }

    fn touch(&mut self, ip: IpAddr) {
        if self.head == Some(ip) {
            return;
        }
        if let Some(entry) = self.remove(ip) {
            self.insert_front(ip, entry);
        }
    }

    fn insert(&mut self, ip: IpAddr, info: Arc<Info>, ttl: Duration) {
        let weight = info_weight(&info);
        if weight > self.capacity_bytes {
            return;
        }
        if self.entries.contains_key(&ip) {
            self.remove(ip);
        }
        while (self.entries.len() >= self.capacity
            || self.bytes.saturating_add(weight) > self.capacity_bytes)
            && let Some(tail) = self.tail
        {
            self.remove(tail);
        }
        self.insert_front(
            ip,
            CacheEntry {
                info,
                expires_at: Instant::now() + ttl,
                prev: None,
                next: None,
                weight,
            },
        );
    }
}

fn info_weight(info: &Info) -> usize {
    128usize
        .saturating_add(info.country.as_ref().map_or(0, String::len))
        .saturating_add(info.city.as_ref().map_or(0, String::len))
        .saturating_add(info.organization.as_ref().map_or(0, String::len))
}

struct FlightLeader<'a> {
    resolver: &'a Resolver,
    ip: IpAddr,
    sender: watch::Sender<Option<Result<Arc<Info>, &'static str>>>,
    completed: bool,
}

impl Drop for FlightLeader<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.resolver
            .cache
            .lock()
            .expect("GeoIP cache mutex poisoned")
            .in_flight
            .remove(&self.ip);
        self.sender.send_replace(Some(Err("GeoIP request failed")));
    }
}

impl Resolver {
    pub fn open(config: &Config) -> Result<Option<Self>, Box<dyn std::error::Error>> {
        if !config.enabled {
            return Ok(None);
        }
        let endpoint = Url::parse(&config.api_url).map_err(|_| "invalid geoip.api_url")?;
        if endpoint.host().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || !(endpoint.scheme() == "https"
                || endpoint.scheme() == "http"
                    && matches!(
                        endpoint.host_str(),
                        Some("127.0.0.1" | "[::1]" | "localhost")
                    ))
        {
            return Err("geoip.api_url requires HTTPS or a loopback HTTP endpoint".into());
        }
        let timeout = config
            .timeout
            .unwrap_or_else(|| Duration::from_millis(config.timeout_ms));
        let cache_ttl = config
            .cache_ttl
            .unwrap_or_else(|| Duration::from_secs(config.cache_ttl_seconds));
        if timeout.is_zero()
            || timeout > Duration::from_secs(10)
            || cache_ttl.is_zero()
            || cache_ttl > Duration::from_secs(86400)
            || !(1..=1_000_000).contains(&config.cache_entries)
        {
            return Err("invalid geoip timeout or cache settings".into());
        }
        let key = std::env::var("WAF_SERVICE_API_KEY").unwrap_or_default();
        let key = key.trim();
        if !(32..=1024).contains(&key.len()) {
            return Err("geoip.enabled requires WAF_SERVICE_API_KEY of 32..1024 bytes".into());
        }
        let mut key = HeaderValue::from_str(key).map_err(|_| "invalid WAF_SERVICE_API_KEY")?;
        key.set_sensitive(true);
        let client = Client::builder()
            .timeout(timeout)
            .user_agent("Go-http-client/1.1")
            .redirect(reqwest::redirect::Policy::none())
            .pool_max_idle_per_host(32)
            .build()?;
        Ok(Some(Self {
            client,
            endpoint,
            key,
            cache: Mutex::new(CacheState {
                entries: HashMap::new(),
                bytes: 0,
                head: None,
                tail: None,
                in_flight: HashMap::new(),
                retry_at: None,
                capacity: config.cache_entries as usize,
                capacity_bytes: MAX_CACHE_BYTES,
            }),
            health: AsyncMutex::new(None),
            ttl: cache_ttl,
        }))
    }

    pub async fn health_check(&self) -> Result<(), &'static str> {
        let mut health = self.health.lock().await;
        let now = Instant::now();
        if self
            .cache
            .lock()
            .expect("GeoIP cache mutex poisoned")
            .retry_at
            .is_some_and(|retry_at| now < retry_at)
        {
            *health = Some((now, false));
            return Err("GeoIP service temporarily unavailable");
        }
        if let Some((checked_at, ready)) = *health {
            let freshness = if ready {
                Duration::from_secs(30)
            } else {
                Duration::from_secs(5)
            };
            if now.duration_since(checked_at) < freshness {
                return if ready {
                    Ok(())
                } else {
                    Err("GeoIP service temporarily unavailable")
                };
            }
        }

        let ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        {
            let mut cache = self.cache.lock().expect("GeoIP cache mutex poisoned");
            if !cache.in_flight.contains_key(&ip) {
                cache.remove(ip);
            }
        }
        let result = self.lookup(ip).await.map(|_| ());
        *health = Some((Instant::now(), result.is_ok()));
        result
    }

    pub async fn lookup(&self, ip: IpAddr) -> Result<Arc<Info>, &'static str> {
        let ip = ip.to_canonical();
        let (sender, receiver) = {
            let now = Instant::now();
            let mut state = self.cache.lock().expect("GeoIP cache mutex poisoned");
            if let Some(entry) = state.entries.get(&ip) {
                if now < entry.expires_at {
                    let info = entry.info.clone();
                    state.touch(ip);
                    return Ok(info);
                }
                state.remove(ip);
            }
            if let Some(sender) = state.in_flight.get(&ip) {
                (None, sender.subscribe())
            } else {
                if state.retry_at.is_some_and(|retry_at| now < retry_at)
                    || state.in_flight.len() >= 32
                {
                    return Err("GeoIP service temporarily unavailable");
                }
                let (sender, receiver) = watch::channel(None);
                state.in_flight.insert(ip, sender.clone());
                (Some(sender), receiver)
            }
        };

        if let Some(sender) = sender {
            let mut leader = FlightLeader {
                resolver: self,
                ip,
                sender: sender.clone(),
                completed: false,
            };
            let response = self.fetch(ip).await.map(Arc::new);
            {
                let mut state = self.cache.lock().expect("GeoIP cache mutex poisoned");
                if let Ok(info) = &response {
                    state.insert(ip, info.clone(), self.ttl);
                } else {
                    state.retry_at = Some(Instant::now() + Duration::from_secs(5));
                }
                state.in_flight.remove(&ip);
            }
            sender.send_replace(Some(response.clone()));
            leader.completed = true;
            return response;
        }

        let mut receiver = receiver;
        loop {
            if let Some(result) = receiver.borrow_and_update().clone() {
                return result;
            }
            if receiver.changed().await.is_err() {
                return Err("GeoIP request failed");
            }
        }
    }

    async fn fetch(&self, ip: IpAddr) -> Result<Info, &'static str> {
        let mut response = self
            .client
            .get(self.endpoint.clone())
            .query(&[("ip", ip.to_string())])
            .header("Accept", "application/json")
            .header("X-API-Key", self.key.clone())
            .send()
            .await
            .map_err(|_| "GeoIP request failed")?;
        match response.status() {
            StatusCode::NOT_FOUND => return Ok(Info::default()),
            StatusCode::OK => {}
            _ => return Err("GeoIP service rejected request"),
        }
        let mut data = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "GeoIP response read failed")?
        {
            if data.len() + chunk.len() > MAX_BODY {
                return Err("GeoIP response too large");
            }
            data.extend_from_slice(&chunk);
        }
        parse(ip, &data)
    }
}

fn parse(ip: IpAddr, data: &[u8]) -> Result<Info, &'static str> {
    let normalized = crate::module::go_json_lossy_bytes(data);
    let wire: WireInfo =
        serde_json::from_slice(&normalized).map_err(|_| "invalid GeoIP response")?;
    if wire.ip != ip.to_string() {
        return Err("GeoIP response address mismatch");
    }
    let network = match wire.net.as_str() {
        "unknown" => Network::Unknown,
        "hosting" => Network::Hosting,
        _ => return Err("invalid GeoIP response"),
    };
    let country = wire.country.code;
    if country
        .as_ref()
        .is_some_and(|code| code.len() != 2 || !code.bytes().all(|byte| byte.is_ascii_uppercase()))
    {
        return Err("invalid GeoIP country code");
    }
    if wire
        .city
        .as_ref()
        .is_some_and(|city| city.len() > MAX_CITY_BYTES)
        || wire
            .organization
            .as_ref()
            .is_some_and(|organization| organization.len() > MAX_ORGANIZATION_BYTES)
    {
        return Err("GeoIP response field too large");
    }
    let location = match (wire.location.latitude, wire.location.longitude) {
        (None, None) => None,
        (Some(lat), Some(lon))
            if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon) =>
        {
            Some((lat, lon))
        }
        _ => return Err("invalid GeoIP coordinates"),
    };
    Ok(Info {
        country,
        city: wire.city,
        location,
        asn: wire.asn,
        organization: wire.organization,
        network,
    })
}
