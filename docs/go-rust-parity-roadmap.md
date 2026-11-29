# Go → Rust Eşitlik Yol Haritası

Go kaynak ağacı `../waf-old` davranış referansıdır. Bu liste modül kodlarının Rust karşılığının bulunduğunu değil, Go davranışıyla karşılaştırma ve doğrulama işinin durumunu izler. Hiçbir modül henüz uçtan uca eşitlik denetiminden geçmiş sayılmıyor.

## Modül sırası ve durumu

| Sıra | Go modülü | Rust karşılığı | Durum |
| ---: | --- | --- | --- |
| 1 | `sdk` | `src/module/` | Manifest doğrulama sırası/hataları, Go uyumlu zero/null defaults, signed protocol, typed requirement decode’u ve strict `parse_requirement`/`must_parse_requirement` yardımcıları; zorunlu dependency map dönüşümü; public Request/Decision modelleri, null defaults ve JSON alan/omitempty davranışı; public Resources modeli ve process snapshot API’si; client ve `Host.Statuses` caller context cancellation/deadline; setup öncesi signal watcher ve builder cancellation context’i; event/envelope ham JSON taşıması, tekrarlı alanlarda son değer kuralı, `handle_raw`, service/event/Stop hook caller context’i; config dizin hazırlığı, `load_config_file` ve `load_config_with_defaults`, stop davranışı, `Fail(err)` ilk hata aktarımı, Windows kaynak snapshot’ında kısmi hata davranışı, immediate Serve teardown, stop sırasında shared client kapatma, lifecycle panic ve deadline hata metinleri eşitlendi; lifecycle ve wire denetimi sürüyor |
| 2 | `client-ip` | `src/bin/waf-client-ip.rs`, `src/client_ip.rs` | İlk farklar kapatıldı; tam denetim sürüyor |
| 3 | `request-limits` | `src/bin/waf-request-limits.rs` | İlk farklar kapatıldı; tam denetim sürüyor |
| 4 | `ip-filter` | `src/bin/waf-ip-filter.rs` | İlk karşılaştırma yapıldı; regex ve tüm sınır durumları bekliyor |
| 5 | `rate-limit` | `src/bin/waf-rate-limit.rs` | İlk farklar kapatıldı; cluster ve yoğunluk davranışı bekliyor |
| 6 | `redis` | `src/bin/waf-redis.rs`, `src/redis_state.rs` | İlk farklar kapatıldı; canlı depolama davranışı bekliyor |
| 7 | `events` | `src/events/` | İlk farklar kapatıldı; saklama ve log davranışı bekliyor |
| 8 | `identity` | `src/identity_rpc.rs`, `src/identity.rs` | İlk farklar kapatıldı; token/GeoIP entegrasyonu bekliyor |
| 9 | `geoip` | `src/geoip_rpc.rs`, `src/geoip.rs` | Süre ve RPC farkları kapatıldı; hata/iptal akışı bekliyor |
| 10 | `crawler` | `src/crawler.rs`, `src/crawler/`, `src/crawler_ranges.rs` | RPC, süre, concurrency ve sıkıştırma farkları kapatıldı; DNS/range sınırları bekliyor |
| 11 | `reputation` | `src/reputation.rs`, `src/reputation/` | İlk farklar kapatıldı; PostgreSQL ile ortak davranış denetimi bekliyor |
| 12 | `challenge` | `src/challenge/` | Go config alanları, bilinmeyen alan reddi ve null/scalar davranışı eşitlendi; site override yenilemesi, lazy fallback ve okuma davranışı, RPC bazlı Redis status, Redis timeout’u, RPC limitleri, body-limit hata metinleri ve verify gövde okuma hatası kodları, 256 KiB placeholder genişleme bütçesi, RPC isteklerinde case-insensitive/sıralı tekrarlı alan ve null koruma çözümü, challenge-agear’a ham client IP aktarımı, site listesi girişleri ve geçersiz site filtrelemesi, secret/TTL doğrulaması, origin/header canonical authority, cookie ayrıştırma/quoted değer ve cookie sayısı sınırı ile Secure cookie kuralları, verify JSON body newline ve header varsayılanları, proof JSON’da tekrarlı/case-insensitive alan çözümü, token gövdesinde Go RawURLEncoding satır sonu ve trailing-bit davranışı, yerel RPC girdi doğrulama hatalarının Unknown gRPC kodu ve doğrulama sırası, ortak Redis trust/risk state’i, vouch iptali ve kapasite tahliyesi, clearance expiry, sabit boyutlu replay anahtarları ve monotonic heap tabanlı expiry temizliği, solve ölçümü ve challenge.gear yanıtında eksik/null alan varsayılanları ile signed difficulty doğrulaması eşitlendi; kalan stats/token/replay/RPC denetimi sürüyor |
| 13 | `challenge-agear` | `src/challenge/adaptive/` | Go config şeması ve bilinmeyen alan reddi, scalar/dizi ve `exempt_known` varsayılanları, duration taşma varsayılanları, RPC sıfır değerleri/hata sırası, case-insensitive ve null-korumalı RPC/event JSON alan çözümü, yerel handler doğrulama/başlamamış modül Unknown gRPC kodları ve çağrı iptali, raw observe visitor anahtarları, trafik ve visitor zamanını ayrı okuma, temiz gözlemlerde atomik bucket sayaçları, nanosecond bucket saatleri ve monotonic RPS/ısınma/cooldown süreleri, en yüksek tetiklenen gear seviyesi, sınırsız ve lazy site monitor kaydı, status reason/baseline ve adına göre site sıralaması, ısınma sırasında baseline sunumu, cooldown sırasında reason saklama ve normal seviyeye dönüşte reason temizleme, saniye hassasiyetli visitor/known-visitor zamanları ve Go gibi doğrudan gözlem timestamp güncellemesi, visitor cache shard/eviction/sayaç politikası, kalıcılık dirty eşiği (64 temiz istek) ve `uint32` delta taşma davranışı, ilk yükleme ve değişiklik senkronu için toplam timeout, 100 sayfalık değişiklik turu, 2.000’lik save batch, merge ve shutdown sınırları eşitlendi; tam karar ve kalıcılık denetimi sürüyor |
| 14 | `maintenance` | `src/maintenance/` | Sürüyor: varsayılan statik muafiyet, env override değerlerindeki boşluklar, Redis Lua sürüm karşılaştırması, Redis okumasında 300 ms toplam sınır, Go istemci bağlantı/yanıt sınırları, cache süreleri ve dolu cache’te yeni girdiyi eklememe/aynı token lookup’ını birleştirme davranışı, state.set/authorize JSON zero-value ve bilinmeyen alan davranışları, yinelenen access cookie’de ilk değeri ve yalnızca boş token reddini, uzak HTTP auth endpointleri ve yönlendirme desteğini, eşzamanlı Redis çağrılarını, RPC girişlerinde case-insensitive alanları, auth JSON’da ilk değer parse etmeyi ve body sınırı uygulamamayı, maintenance.check’te eksik/null giriş ve method doğrulama sırasını, `pages/` varsayılanı ve eksik kaynakta başlangıç hatasını, boş logout yolu varsayılanını, escaped avatar URL’lerini, profil render replacement/escape/script davranışlarını ve tema CSS boyut sınırını eşitleme tamamlandı; Redis fallback ve state yarışları denetleniyor |
| 15 | `postgres` | `src/postgres/`, `migrations/` | Global request bounds, Go `int` request genişliği, schema-independent status ping, RPC shutdown gate, Go uyumlu JSON alan eşlemesi ve netip IPv6 zone kabulü, events.add doğrulama sırası, history/top-ips timestamp RFC3339 yazımı ve signed before_id, event/request sayaçlarının ayrı üç denemeli flush, ilk flush zamanı ve shutdown kayıp davranışı, Go uyumlu retention transaction sınırları/timeout’u, operation-specific query timeout’ları, visitor touch başına DB upsert’i, rule activation snapshot upsert’i ve çağrıya özgü RPC sürüm sonucu, Go Pattern zero-value decode’u, bilinmeyen rule pattern alanları, nil/empty target ve rule-list JSON biçimleri, signed/null MinStatus serileştirmesi, rule severity/description boş string serileştirmesi ve eski snapshot normalizasyonu, visitor save negatif değer kabulü, Go `int`→PostgreSQL `int32` slot dönüşümü, eksik/null kayıt ve istek varsayılanları, top-ips tie sıralaması, ban list nullable scan, endpoint bazlı nil/empty JSON biçimleri, boş rule snapshot yanıtı ve migration drift notları eşitlendi; tam RPC, sorgu, migration ve şema denetimi sürüyor |
| 16 | `rule-engine` | `src/bin/waf-rule-engine.rs`, `src/rules.rs` | Go YAML `Unmarshal` unknown-field davranışı, rule-file eksik/null alan zero-value decode’u, unsupported target kontrolü ve validation sırası, Go `int`/null `MinStatus` ve response status decode’u, Pattern zero values ve validation sırası, null header stringleri, boş değer filtreleme ve Go canonical header yazımı, RawPath/Path çift görünümü, Unicode rune eşleştirmesi, request/response `FindString` ve user-agent/stored-leak `MatchString` sıfır genişlikli regex ayrımı, JSON gövde taramasında ham sayı yazımları ve iç içe JSON ayıraç sırası, multipart ayıraç/fallback/partial-parse davranışı, Postgres için özgün regex pattern saklama, Go ASCII shorthand/boundary kullanımları, `\Q...\E` literal blokları ve handler hata kodlarının `Unknown` davranışı eşitlendi; kalan regex syntax, hata mesajı, reload ve persistence denetimi bekliyor |
| 17 | `proxy` | `src/modular_proxy.rs`, `src/proxy.rs` | Telemetry farkları kapatıldı; tüm HTTP/streaming aşamaları bekliyor |
| 18 | `rest-api` | `src/rest_api.rs` | Bekliyor: route, auth, timeout ve response wire uyumu |
| 19 | `admin` | `src/admin_provider.rs` | Dependency metadata eşitlendi; challenge Prometheus histogram bucket label’ları Go formatına hizalandı; her endpoint için parity denetimi bekliyor |
| 20 | `server-auth` | `src/server_auth.rs` | RPC varsayılanları eşitlendi; config ve auth edge-case denetimi bekliyor |
| 21 | `audit` | `src/audit.rs` | Requirement açıklaması eşitlendi; event lifecycle denetimi bekliyor |
| 22 | `ip-share` | `src/ip_share/` | Bekliyor; `src/ip_share/rpc.rs` üzerinde korunması gereken kullanıcı değişikliği var |

## Tamamlanma ölçütleri

- Her modülün Go config alanları, varsayılanları, doğrulaması, RPC/HTTP sözleşmesi, hata/fallback davranışı ve lifecycle’ı karşılaştırılıp farklar kapatılmış olmalı.
- Redis ve PostgreSQL wire sözleşmeleri, atomik işlemleri, tabloları, indeksleri, migration sırası ve hata davranışı Go ile eşleşmeli.
- Proxy için IP çözümleme, kontrol sırası, telemetry, header/body streaming, WebSocket, timeout ve response inspection davranışları karşılaştırılmalı.
- Modül manifestleri, dependency/capability açıklamaları, build çıktıları, config şablonları ve dağıtım dosyaları aynı özellik setini sunmalı.
- Uçtan uca davranış Go referansıyla doğrulanmalı; yalnızca başarılı derleme eşitlik kanıtı sayılmaz.

## Sonraki işler

1. `sdk` ve modül runtime wire/lifecycle uyumunu baştan sona denetle.
2. `challenge` → `challenge-agear` → `maintenance` sırasıyla state, Redis ve cancellation farklarını kapat.
3. `postgres` RPC/şema/migration denetimini yap; ardından `reputation` ve diğer depolama tüketicilerini tekrar doğrula.
4. `rule-engine`, `proxy`, `rest-api` ve `admin` uçtan uca sözleşmelerini karşılaştır.
5. Kalan modülleri ve deployment/build çıktısını denetle; bütün maddeler kanıtlandıktan sonra eşitlik hedefini tamamla.

## Çalışma notları

- Commitler tek davranış değişikliği veya tek dar metadata düzeltmesi etrafında tutuluyor.
- Önceki kullanıcı değişiklikleri özellikle `src/ip_share/rpc.rs` dosyasında ayrı tutulmalı ve bu migration commitlerine eklenmemeli.
- Derleme ve Clippy yerel statik kanıt sağlar; davranış eşitliği için yeterli değildir.
