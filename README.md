# WAF Rust

Go sürümünün davranış referansı `../waf-old` dizinidir. Bu Rust sürümü HTTP
isteklerini site ve host bazında yönlendirir ve seçilen upstream'e aktarır.

```powershell
Copy-Item waf.yml.example waf.yml
cargo run --locked -- --check waf.yml
cargo run --locked --release -- waf.yml
```

`--check` yapılandırmayı ve kural dosyalarını dinleyici açmadan doğrular.
`GET /__waf/health` WAF sürecinin çalıştığını, `GET /__waf/ready`
ise varsa Redis hız sınırı kararının alınabildiğini gösterir. `rules_dir` yolu
yapılandırma dosyasına göre çözülür. Örnek ayar, Go sürümünden alınan
`rules/` dizinini kullanır. Kurallar başlangıçta derlenir. Geçersiz dosya,
yinelenen kural adı veya derlenemeyen regex başlangıcı durdurur.
`rules_dir` olmadan YAML kural denetimi devre dışıdır.

## İstek işleme

- URL, başlık, gövde ve eşzamanlı istek limitleri upstream'den önce
  uygulanır. Gövde sınırları normal, `Next-Action`, multipart ve parça
  yükleme sırasıyla seçilir. Bir site gövde ve eşzamanlılık ayarlarını
  geçersiz kılabilir. Uzunluğu beyan edilmemiş gövdeler 413 alır.
- `trusted_proxies` içindeki eşler için `X-Forwarded-For` sağdan sola
  çözülür. IP izin listesi istek denetiminden ve hız sınırından muaftır.
  IP listeleri adres ve CIDR kabul eder. IPv6 hız kovaları /64 başına tutulur.
  Upstream'e iletilen IP başlıkları bu çözümden üretilir.
- Sürüm 1 YAML kuralları User-Agent, path, query, başlıklar ve metin
  gövdelerine uygulanır. JSON dizgileri ayrıştırılarak denetlenir. Bir
  eşleşme upstream'e ulaşmadan 403 üretir. Denetim bütçesini aşan metin
  gövdeleri 413, sıkıştırılmış metin gövdeleri 415 alır.
- Metin, JSON ve XML yanıtlarının en fazla `response_inspection_bytes` baytı
  istemciye gönderilmeden önce taranır. Eşleşme, upstream gövde ve başlıkları
  yerine genel bir 500 yanıtı üretir. `min_status` her kural için korunur.
  SSE, NDJSON, sıkıştırılmış ve ikili yanıtlar akış olarak aktarılır.
  WAF upstream'den sıkıştırılmamış yanıt ister.

## Birden çok replika

Replikaları yük dengeleyicinin arkasında çalıştırıp denetim adresi olarak
`GET /__waf/ready` kullanın. Yük dengeleyici istemci IP'sini aktarıyorsa
adreslerini `trusted_proxies` listesine girin.

Aşağıdaki bloğu mevcut `rate_limit` ayarına ekleyin ve `WAF_REDIS_URL`
değişkenini bir `redis://` veya `rediss://` bağlantı adresine ayarlayın.
Replikalar aynı Redis yazma uç noktasını, namespace'i, site adlarını ve hız
politikalarını paylaşmalıdır. Bağımsız kurulumlar kendi namespace'lerini
kullanabilir.

```yaml
rate_limit:
  redis:
    url: "${WAF_REDIS_URL}"
    namespace: waf-production
    timeout_ms: 200
```

Redis sunucu saati ve atomik Lua işlemiyle site/IP başına tek kota uygulanır.
Redis modu 429 yanıtında `Retry-After` döndürür. Redis işlemi başarısız olursa
veya zaman aşımına uğrarsa hız denetimine tabi istekler ve hazır olma denetimi
503 alır. Süreç sağlık kontrolü 200 vermeye devam eder. Redis ayarı olmadan
hız kotası süreç başına tutulur. Eşzamanlı istek sınırı her modda replika
başına uygulanır.

Redis için tek bir yazılabilir uç nokta kullanılır. Redis Cluster yönlendirmesi
ve Sentinel keşfi bu sürümün kapsamında değil. Redis'in kota kayıtlarını
süreleri dolmadan tahliye etmesi ilgili kovayı sıfırlar.
`--check` Redis adresini ağ bağlantısı açmadan doğrular.

Kapatma sinyali bütün dinleyicilerde yeni istek kabulünü durdurur. Devam eden
isteklere `timeouts.shutdown_seconds` kadar süre tanınır.

`WAF_TEST_REDIS_URL` yazılabilir bir test Redis'ini gösterdiğinde ortak kota
testi `cargo test --locked redis_replicas_share_one_burst -- --ignored`
komutuyla çalıştırılabilir. Test benzersiz bir namespace kullanır.

## Taşıma durumu

Multipart ve ikili yüklemelerin gövdeleri akış olarak iletilir. Upstream'e
aktarılırken normalizasyon gerektiren istek hedefleri 400 alır. Multipart alan
denetimi, WebSocket, kural istisnaları ve canlı kural yenileme ileride
taşınacak. Challenge, adaptif savunma, bakım modu, GeoIP, IP itibarı ve
paylaşımı, yönetim API'si ve PostgreSQL entegrasyonu henüz
Rust sürümüne taşınmadı. Eski Go yapılandırması için doğrudan YAML uyumluluğu
bulunmuyor.
