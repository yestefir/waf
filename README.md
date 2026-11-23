# WAF Rust

Go sürümünün davranış referansı `../waf-old` dizinidir. Bu Rust sürümü HTTP
isteklerini site ve host bazında yönlendirir ve seçilen upstream'e aktarır.

```powershell
Copy-Item waf.yml.example waf.yml
cargo run --locked -- --check waf.yml
cargo run --locked --release -- waf.yml
```

`--check` yapılandırmayı ve kural dosyalarını dinleyici açmadan doğrular.
`GET /__waf/health` WAF sürecinin çalıştığını gösterir. `rules_dir` yolu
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

## Taşıma durumu

Multipart ve ikili yüklemelerin gövdeleri akış olarak iletilir. Upstream'e
aktarılırken normalizasyon gerektiren istek hedefleri 400 alır. Multipart alan
denetimi, WebSocket, kural istisnaları ve canlı kural yenileme ileride
taşınacak. Challenge, adaptif savunma, bakım modu, GeoIP, IP itibarı ve
paylaşımı, yönetim API'si ve Redis/PostgreSQL entegrasyonları henüz
Rust sürümüne taşınmadı. Eski Go yapılandırması için doğrudan YAML uyumluluğu
bulunmuyor.
