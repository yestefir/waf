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
Siteye `rules_overlay_dir` verilirse o site ek kurallar yükler. Overlay
dosyaları `disable: [kural-adı]` ile kural kapatabilir. Yinelenen kural adı ve
`disable` içindeki bilinmeyen ad geçersizdir. Overlay yolları da ayar
dosyasına görelidir. Her iki kaynak da belirtilmezse YAML kural denetimi
devre dışıdır.

`rule_reload_interval_seconds` varsayılan olarak 30 saniyedir ve sıfırla
kapatılır. Değişen dosyalar tüm siteler için doğrulanır ve yeni set tek
adımda devreye alınır. Geçersiz güncellemede son geçerli set kullanılmaya
devam eder. Bir istek ve yanıtı aynı kural sürümüyle değerlendirilir.

## İstek işleme

- URL, başlık, gövde ve eşzamanlı istek limitleri upstream'den önce
  uygulanır. Gövde sınırları normal, `Next-Action`, multipart ve parça
  yükleme sırasıyla seçilir. Bir site gövde ve eşzamanlılık ayarlarını
  geçersiz kılabilir. Uzunluğu beyan edilmemiş gövdeler 413 alır.
- `trusted_proxies` içindeki eşler için `X-Forwarded-For` sağdan sola
  çözülür. `cloudflare_proxies` içindeki doğrudan eşlerde geçerli tek
  `CF-Connecting-IP` önceliklidir. Güvenilir ara proxy bu başlığı ancak
  güvenilmeyen istemci adresi zincirden bulunamazsa aktarabilir. Bu eşler,
  istemciden gelen forwarding başlıklarını temizleyip yeniden üretmelidir.
  IP izin listesi istek denetiminden ve hız sınırından muaftır.
  IP listeleri adres ve CIDR kabul eder. IPv6 hız kovaları /64 başına tutulur.
  Upstream'e iletilen IP başlıkları bu çözümden üretilir.
- Siteye `allowed_paths: ['^/apps/', '^/status$']` eklenirse yalnızca bu
  desenlerle eşleşen kanonik yollar upstream'e ulaşır. Diğer yollar 404 alır.
  Desenler başlangıçta doğrulanır. Sağlık ve hazır olma uçları bu listeden
  bağımsız çalışır.
- HTTP/1.1 WebSocket tünelleri açık kaldığı sürece site kotasında bir yer
  tutar. `ws_upstream` ayarlanırsa socket rotaları ve normal HTTP polling
  istekleri bu upstream'e gider. `ws_routes` varsayılan `/socket.io` rotasını
  değiştirir. Eşleşme yol segmenti sınırında yapılır, isteğe bağlı
  `strip_prefix` uygulanır ve query korunur.
- `mode: block` varsayılandır. `mode: monitor` kural, IP filtresi ve hız
  kotası eşleşmelerini günlüğe kaydeder ve akışı sürdürür. Trafik limitleri,
  kapalı rotalar ve başarısız Redis kararları iki modda da uygulanır.
- Sürüm 1 YAML kuralları User-Agent, path, query, başlıklar ve metin
  gövdelerine uygulanır. JSON dizgileri ayrıştırılır. `rules` haritasında bir
  kategori `false` ile kapatılabilir. `exclusions` yolu regex ile seçer ve
  isteğe bağlı kural, kategori, HTTP metodu ve hedefle kapsamı daraltır.
  Metot veya hedefle daraltılmış istisnalar yanıt sızıntısı kurallarına
  uygulanmaz. JSON, XML ve URL kodlu formlar `request_inspection_bytes`
  bütçesi içinde tamamen denetlenir. Bütçeyi aşan yapılandırılmış gövdeler
  413, denetlenebilir sıkıştırılmış gövdeler 415 alır.
- Küçük multipart gövdeleri upstream’e iletilmeden önce denetlenir. Büyük
  multipart yüklemelerinde alan adları, dosya adları ve metin alanları örtüşen
  pencerelerle taranır. Dosya baytları değişmeden akar. Büyük düz metin
  gövdeleri de pencerelerle taranır. Upstream erken yanıt verirse WAF, denetim
  bitene kadar yanıtı istemciye iletmez. Büyük bir yükleme sonradan reddedilirse
  upstream yüklemenin bir kısmını almış olabilir.
- Next.js denetimi iç middleware başlıklarını, geliştirme uçlarını,
  GET/HEAD gövdelerini, action boyutunu ve görsel uçlarındaki özel ağ
  hedeflerini kontrol eder. Görsel hedef denetimi URL’deki ana makineye
  bakar ve DNS sorgusu yapmaz. Bu kontroller `nextjs` kategorisine bağlıdır.
- `paths.shielded` ile seçilen yollar çapraz site isteğini, güvenilmeyen
  referer’ı ve Origin veya Referer içermeyen POST’u denetler.
  `trusted_domains`, aynı alanın alt alanları arasında referer kabulüne
  izin verir. Tarayıcı clearance gereksinimi challenge aşamasına bağlıdır.
- Metin, JSON ve XML yanıtlarının en fazla `response_inspection_bytes` baytı
  istemciye gönderilmeden önce taranır. Eşleşme, upstream gövde ve başlıkları
  yerine genel bir 500 yanıtı üretir. `min_status` her kural için korunur.
  SSE, NDJSON, sıkıştırılmış ve ikili yanıtlar akış olarak aktarılır.
  `paths.no_inspect` eşleşen yolların yanıt gövdesi taramasını kapatır.
  Varsayılan yollar `/_next/static/` ve `/_next/image` önekleridir.
  WAF upstream'den sıkıştırılmamış yanıt ister.

## Giriş TLS’i

`tls.enabled` açıkken bütün dinleyiciler HTTPS sunar. PEM sertifika zinciri
ve özel anahtar için `tls.cert_file` ile `tls.key_file` ayarlanır.
Göreli yollar yapılandırma dosyasının dizininden çözülür. `--check` sertifika
ve anahtarın yüklenebildiğini ve eşleştiğini doğrular. WAF HTTP/2 ve HTTP/1.1
duyurur. WebSocket tüneli HTTP/1.1 Upgrade kullanır.

## Bağlantı havuzu ve zaman aşımları

Bir WAF sürecindeki siteler ve dinleyiciler aynı upstream bağlantı havuzunu
kullanır. `upstream_pool.max_idle_conns` boş bağlantı bütçesini yapılandırılmış
upstream origin’leri arasında eşit böler. `max_idle_conns_per_host` origin
başına ayrıca üst sınır koyar. `max_in_flight_per_origin` etkinse HTTP istekleri
ve WebSocket tünelleri origin başına bu kotayı paylaşır. Kota doluyken 503
döner. Bu ayar HTTP/2 dahil eşzamanlı işlemleri sayar. Go’nun
`max_conns_per_host` ayarı TCP bağlantılarını sayar.

- `dial_timeout_seconds` bağlantı kurma süresidir. `idle_conn_seconds`
  havuzdaki boş bağlantının ömrüdür. `idle_conn_seconds` verilmezse
  `timeouts.idle_seconds` kullanılır.
- `response_header_seconds` normal isteklerin yanıt başlığı bütçesidir.
  Multipart, parça yükleme ve Go’da tanınan POST yükleme uçları
  `timeouts.upload_seconds` kullanır. Bütçe, gövdenin son baytları HTTP
  taşıyıcısına verildiğinde başlar. Yükleme seçimi gövde boyutu sınırlarını
  değiştirmez. `response_header_seconds` verilmezse `timeouts.upstream_seconds`
  kullanılır. Bu son ayar yanıt denetimi için ön ek okuma bütçesini de belirler.
- `read_header_seconds` HTTP/1.1 başlığının tamamlanmasını sınırlar.
  HTTP/1.1’de sonraki isteği beklerken `idle_seconds` ile etkin başlık
  süresinin küçüğü uygulanır. HTTP/2 başlık boyutuyla sınırlandırılır.
  `read_seconds` istemci gövdesinin taşıyıcıya aktarılması için süre verir.
  Akış kesildiğinde upstream, beyan edilen uzunluğun bir kısmını almış olabilir.
- `write_seconds` ilerleme göstermeyen istemci soketi yazmalarını keser.
  Ağda yazılacak veri yokken SSE veya WebSocket için toplam ömür sayacı çalışmaz.

`read_seconds`, `write_seconds`, `response_header_seconds`,
`max_in_flight_per_origin` ve `upload_seconds` için sıfır ilgili sınırı
devre dışı bırakır.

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
veya zaman aşımına uğrarsa varsayılan `on_failure: unavailable` ile Redis
kotasına tabi istekler ve hazır olma denetimi 503 alır. `on_failure: local`
ayarlanırsa replika kendi kotasıyla trafiğe devam eder ve hazır olma denetimi
200 döndürür. Bağlantı döndüğünde ortak kota yeniden kullanılır. Zaman
aşımından önce gönderilmiş bir karar Redis’te daha sonra uygulanmış olabilir.
Redis ayarı olmadan hız kotası süreç başına tutulur. Eşzamanlı istek sınırı her
modda replika başına uygulanır.

Redis için tek bir yazılabilir uç nokta kullanılır. Redis Cluster yönlendirmesi
ve Sentinel keşfi bu sürümün kapsamında değil. Redis'in kota kayıtlarını
süreleri dolmadan tahliye etmesi ilgili kovayı sıfırlar.
`--check` Redis adresini ağ bağlantısı açmadan doğrular.

### Hız profilleri ve banlar

`rate_limit.profiles` sıralıdır. İlk eşleşen profil kendi kotasını uygular.
`path` bir regex’tir. `methods`, `header` ve `navigation_only` isteğe
bağlı ek koşullardır. Hiçbir profil eşleşmezse varsayılan profil kullanılır.
Eşleşmemiş GET/HEAD istekleri `skip_paths` ile seçilirse, varsayılanın dört
katı hız ve burst sağlayan yerel statik kotaya girer.

```yaml
rate_limit:
  ban_seconds: 5
  max_ban_seconds: 300
  escalation_window_seconds: 3600
  profiles:
    - name: navigation
      path: '^/app/'
      methods: [GET]
      navigation_only: true
      requests_per_second: 20
      burst: 40
      ban_seconds: 5
```

Aynı pencere içinde yeni ihlaller ban süresini üst sınıra kadar iki katına
çıkarır. Aktif ban sırasındaki tekrarlar süreyi veya seviyeyi artırmaz.
`max_ban_seconds` belirtilmezse temel ban sabit kalır. Yerel ve Redis kotaları
429 yanıtında `Retry-After` verir. Günlükler eşleşen profil ve ban seviyesini
gösterir.

### Yönetim API’si

`data_api.enabled` açıkken WAF ayrı bir yönetim dinleyicisi açar. Varsayılan
adres `127.0.0.1:9090` olur. Aşağıdaki yönetim uçları için
`Authorization: Bearer <token>` veya eski `X-WAF-Token` başlığı gerekir.
`GET /healthz` yönetim sürecinin sağlık kontrolüdür. Yönetim dinleyicisi
HTTP kullanır.

```yaml
data_api:
  enabled: true
  listen: "127.0.0.1:9090"
  token: "${WAF_DATA_TOKEN}"
```

- `GET /api/rate-limit` profil, backend, fallback, Redis hata sayısı ve
  aktif ban bilgilerini verir. `active_bans` bu sürecin gördüğü ve süresi
  dolmamış banları içerir. `site` alanı ayrı site kotalarını ayırt eder.
- `GET /api/events` ve `GET /api/history` en yeni eşleşmeleri verir.
  `site`, `category`, `severity`, `ip` ve `ray` ile filtrelenir.
  Sayfalama için `before_id` ve `limit` kullanılır. PostgreSQL kapalıyken
  sorgular süreç belleğindeki son 1000 olayla çalışır.
- `GET /api/stats` istek ve olay sayaçlarını, kural yükleme durumunu
  ve hız sınırı özetini verir. `GET /metrics` Prometheus biçiminde
  sayaç ve göstergeleri verir.
- `GET /api/top-ips` PostgreSQL’de engelleme veya challenge olaylarıyla
  ilişkili IP’leri listeler. `hours` pencereyi, `limit` sonuç sayısını belirler.
- `GET /api/rules` kategori ayarlarını verir. `GET /api/rules/status`
  etkin ve yerel dosyalardaki kural özeti, geçmiş derinliği ve kalıcı
  sürüm bilgisini verir.
- `GET /readyz` yönetim dinleyicisinde token gerektirmeden kural, kota
  ve depolama durumunu verir. PostgreSQL kesintisi `database: degraded`
  olarak görünür. Proxy trafiği ve yerel JSONL kaydı devam eder.

`log.file` ayarlandığında olaylar JSONL olarak eklenir. Göreli dosya yolu
yapılandırma dosyasının dizinine göre çözülür. Olay adreslerindeki sorgu
değerleri maskelenir. Engelleme yanıtındaki `X-WAF-Ray` ile ilgili olay
bulunabilir.

### Kalıcı olay geçmişi

PostgreSQL kullanıldığında yönetim sorguları ve sayaçlar replikalar
arasında paylaşılır ve süreç yeniden başlatıldığında korunur.

```yaml
postgres:
  url: "${WAF_DB_URL}"
  retention_days: 90
  purge_interval_minutes: 60
```

`postgres.url` boş bırakıldığında WAF bellekte çalışır. `--check` adresi
bağlantı açmadan doğrular. İlk bağlantıda Rust, Go’nun olay tablolarını
kullanır veya boş veritabanında oluşturur. Migrasyonları kendi
`waf_rust_migrations` tablosunda izler ve Go ile aynı migrasyon kilidini
kullanır. İlk uygulama için tablo ve trigger oluşturma yetkisi gerekir.
Saklama süresi dolan olaylar başlangıçta ve ardından periyodik olarak
temizlenir.

PostgreSQL bağlıyken replikalar etkin kural sürümünü ortak tablodan
izler. Boş veritabanı yerel kurallarla başlatılır. Yeni bir kural
dosyası değişikliği, doğrulama ve veritabanı işlemi tamamlandığında
yayımlanır. Aynı sürüm üzerinden eşzamanlı değişikliklerde ilk
başarılı yayın etkin kalır. Başlatma sırasında veritabanına erişim
kurulamazsa yerel setle başlanır. Çalışma sırasında kesintide son
doğrulanmış etkin set kullanılır.

Temel kural snapshot’ları Go’nun JSON biçiminde saklanır. Rust
site eklerinin etkin kuralları aynı sürüme bağlanır. Geçmiş etkin
snapshot ve en çok beş önceki snapshot’ı tutar. PostgreSQL’de Go
tarafından yazılan etkin sürümler Rust tarafından da okunabilir.

Olaylar en çok 200 kayıtlık gruplar halinde veya saniyelik döngüde
yazılır. Yönetim uçları kaydı veritabanı işlemi tamamlandığında görür.
Bağlantı kesilirse `/api/events`, `/api/stats` ve `/metrics` 503,
`/api/history` 500 döner. Kuyruk taşması ve yazma hataları süreklilik
sağlandıktan sonra PostgreSQL sayaçlarından izlenebilir.

### IP itibarı ve ban yönetimi

`reputation.enabled` PostgreSQL ile birlikte açılır. Token korumalı
`GET /api/bans` etkin IP banlarını listeler. `POST /api/bans` JSON
gövdesinde `ip`, isteğe bağlı `reason` ve `hours` alır. Sıfır saat kalıcı
ban oluşturur. `DELETE /api/bans?ip=...` banı kaldırır.

İstekler ban önbelleğini kullanır. Aynı replikadaki başarılı yönetim
yazımları hemen uygulanır. Diğer replikalar
`reputation.refresh_interval_seconds` aralığında güncellenir.
PostgreSQL kesintisinde bilinen banlar süreleri dolana kadar uygulanır.
İzin listesindeki IP’ler bu politikadan muaftır. Monitor modunda
eşleşmeler kaydedilir ve trafik devam eder.

Otomatik ban, yapılandırılan zaman penceresinde eşiğe ulaşan ve en az
iki farklı kuralla engellenmiş IP’leri değerlendirir. Kota, limit ve
reputation engelleri gibi Go’nun hariç tuttuğu olaylar sayılmaz.
Otomatik ban taraması etkin manuel banları korur.

### Redis durum deposu

```yaml
redis:
  url: "${WAF_REDIS_URL}"
  namespace: "waf:module:"
  timeout_ms: 2000
```

`waf::redis_state::Store` Go deposuyla aynı anahtar önekini ve değer
biçimini kullanır. Sözleşme okuma, yazma, silme, sayaç artırma ve
karşılaştırmalı yazmayı kapsar. Yazma süresi 1 ms ile 30 gün arasındadır.
Sayaç artırma önceki son kullanma süresini korur. Karşılaştırmalı yazma,
eksik anahtarı boş değere sahip anahtardan ayırır.

`redis.url` boşsa `/readyz` depoyu `disabled` gösterir. Bağlantı
kesildiğinde `checks.redis` değeri `degraded` olur. Hız sınırı
`rate_limit.redis` ile ayrı yapılandırılır. Durum deposuna Rust bileşenleri
kütüphane üzerinden erişir. Go modül RPC taşıması yol haritasının 9. aşamasındadır.

Kapatma sinyali bütün dinleyicilerde yeni istek kabulünü durdurur. Devam eden
isteklere `timeouts.shutdown_seconds` kadar süre tanınır.

`WAF_TEST_REDIS_URL` yazılabilir bir test Redis'ini gösterdiğinde ortak kota
testi `cargo test --locked redis_replicas_share_one_burst -- --ignored`
komutuyla çalıştırılabilir. Test benzersiz bir namespace kullanır.
`cargo test --locked --lib redis_state_is_shared_atomic_and_keeps_counter_expiration -- --ignored`
durum deposunun atomik güncelleme ve süre davranışını sınar.

## Go → Rust yol haritası

Referans, `../waf-old` üretim giriş noktası ve bağımsız modül sözleşmeleridir.
Her aşama hem Go'daki davranış örnekleriyle hem de gerçek Rust istek veya
yönetim uçlarıyla doğrulanır. Karşılaştırma, durum kodunu, başlık ve gövde
şeklini, upstream'e ulaşan trafiği, yan etkileri ve bağımlılık kesintilerini
kapsar. Bilinçli davranış farkları ilgili aşamada belgelenir.

| Sıra | Kapsam ve kabul ölçütü | Durum |
| --- | --- | --- |
| 1 | **İstemci IP’si.** Güvenilir proxy ve Cloudflare önceliği, birden çok forwarding alanı, hatalı zincir, IPv6 ve eşin güven sınırı. IP filtresi, kota ve upstream aynı adresi kullanır. | Tamamlandı |
| 2 | **Proxy uyumluluğu.** Siteye özel `allowed_paths`, WebSocket route/upstream ve prefix davranışı, giriş TLS’i, bağlantı havuzu, okuma/yazma ve yükleme zaman aşımı. Kabulde SSE/WebSocket ve yükleme akışlarıyla eşzamanlılık sınırı korunur. | Uygulandı. Havuz, HTTP/1.1 boşta bekleme ve yazma davranışı farkları yukarıda belgeli. |
| 3 | **Rota, kural ve gövde politikaları.** Private/shielded/static/no-inspect sınıfları, monitor/block, kategori ve hedef istisnaları, Next.js, site kural ekleri, geçersiz değişiklikte önceki seti koruyan canlı yenileme, JSON ve multipart akış denetimi. Kabulde erken upstream yanıtı, gövde sınırında bölünen metin ve büyük dosya belleği sınanır. | Monitor/block, istisnalar, no-inspect, site kural ekleri, canlı yenileme, Next.js, shield başlık denetimi ve gövde denetimi uygulandı. Private/static kullanım yerleri ve shield clearance bekliyor. |
| 4 | **Hız sınırı uyumluluğu.** Path/metot/başlık profilleri, statik okuma kotası, kademeli ban ve ban görünümü. Redis ve bellek kotaları ile belgelenen kesinti politikası iki replikada doğrulanır. | Profiller, statik kota, ban artışı, isteğe bağlı yerel fallback ve yetkili aktif ban görünümü uygulandı. |
| 5 | **Olaylar ve kalıcı durum.** Olay/audit şeması, PostgreSQL migrasyonları, saklama ve geçmiş sorguları, Redis durum sözleşmeleri, readiness ve Prometheus. Kabulde gerçek veritabanı, yeniden başlatma ve iki replika üzerinde olay görünürlüğü doğrulanır. | Olaylar, JSONL, PostgreSQL geçmişi ve saklama, paylaşılan sayaçlar, kalıcı kural sürümü, Redis durum deposu, bağımlılık readiness’i ve Prometheus uygulandı. |
| 6 | **Güven ve ziyaretçi kimliği.** IP itibarı ve otomatik/manuel ban, paylaşılan IP listeleri, doğrulanmış crawler, GeoIP, imzalı istemci beyanı ve doğrulama callback’i. Kabulde sahte kimlik reddi ve kesinti sonrası tutarlılık doğrulanır. | PostgreSQL tabanlı otomatik ve manuel banlar ile yönetim uçları uygulandı. Paylaşılan listeler, crawler, GeoIP ve imzalı kimlik bekliyor. |
| 7 | **Bakım, challenge ve adaptif savunma.** Harici sayfalar, bakım erişim akışı, proof/clearance, Redis nonce ve güven durumu, kalıcı ziyaretçi geçmişi. Kabulde tekrar kullanımın reddi, replika değişimi ve yetkisiz/izinli oturum davranışı sınanır. | Bekliyor |
| 8 | **Yönetim ve eski ayarlar.** Yetkili REST uçlarının yol, durum kodu, JSON ve yetkilendirme uyumu. Eski ayarların dönüştürülmesi, bilinmeyen anahtarların raporlanması ve Go API tüketicileriyle sözleşme testleri. | Bekliyor |
| 9 | **Bağımsız modüller ve dağıtım.** SDK/RPC sözleşmeleri, keşif, bağımlılık ve süreç gözetimi, Docker ve çoklu replika dağıtımı. Son kabulde temiz kurulum, Go/Rust trafik karşılaştırması, yük ölçümü, kademeli geçiş ve geri dönüş provası. | Bekliyor |

Mevcut farklar arasında tekrarlanan `CF-Connecting-IP` alanının yok sayılması,
kısıtlı sitelerde hatalı yüzde kodlamasının 404 alması ve multipart sınırlarında
CRLF zorunluluğu var. Eski Go ayarları için doğrudan YAML uyumluluğu 8. aşamadadır.
