# WAF Rust

Rust WAF, HTTP isteklerini site ve host bazında yönlendirirken saldırı trafiği,
kötüye kullanım ve kaynak tüketimine karşı genel koruma sağlar. Ayrı `waf-old`
Go checkout'u eski davranışları anlamak için tarihsel bir referanstır.

```powershell
Copy-Item waf.yml.example waf.yml
cargo run --locked -- --check waf.yml
cargo run --locked --release -- waf.yml
```

## Docker ile iki replica

`deploy/compose.yaml`, iki WAF replica'sını aynı Redis kota deposu ve
PostgreSQL'e bağlar; Nginx istekleri replica'lara dağıtır. Örneği hazırlayıp
başlatın:

```powershell
Copy-Item deploy/.env.example deploy/.env
Copy-Item deploy/waf.yml.example deploy/waf.yml
docker compose --env-file deploy/.env -f deploy/compose.yaml config
docker compose --env-file deploy/.env -f deploy/compose.yaml up -d --build --scale waf=2
```

`deploy/.env` içindeki PostgreSQL parolasını yalnızca harf ve rakamlardan
oluşturun; parola bağlantı URL'sine doğrudan eklenir. Güvenli bir değer üretmek
için `python -c "import secrets; print(secrets.token_hex(32))"` komutunu
kullanabilirsiniz. `WAF_UPSTREAM`,
konteyner içinden erişilebilir uygulamayı göstermelidir. Nginx örneği HTTP
geliştirme kurulumu içindir ve varsayılan olarak yalnızca localhost'tan
erişilir. `WAF_BIND_ADDRESS` ile dinleme adresini değiştirebilirsiniz. Üretimde
bu ingress'e TLS ekleyin veya Nginx'i
TLS sonlandıran ingress ile değiştirin; WAF'ın `trusted_proxies` listesi ve
forwarding başlıkları doğrudan WAF'a bağlanan proxy zincirini yansıtmalıdır.
TLS, örnek Nginx'in önünde sonlandırılırsa `nginx.conf` dış proxy'nin
doğruladığı protokol bilgisini güvenli biçimde taşıyacak şekilde ayrıca
düzenlenmelidir. Redis ve PostgreSQL volume'ları tekil örneklerdir; bu Compose
dosyası WAF replica ölçeklemesini gösterir, veritabanı yüksek erişilebilirliğini
sağlamaz. Nginx, Docker DNS'teki WAF replica adreslerini 10 saniyede bir
yeniler. Challenge'ı açacaksanız sayfa varlıklarını
`deploy/pages/challenge/` altına koyun ve `.env` içinde en az 32 baytlık
`WAF_CHALLENGE_SECRET` belirleyin; klasör replica'lara salt okunur bağlanır.

`--check` yapılandırmayı ve kural dosyalarını dinleyici açmadan doğrular.
`GET /__waf/health` WAF sürecinin çalıştığını, `GET /__waf/ready`
ise etkin koruma RPC'lerinin, bakım durumunun ve hız sınırı kararlarının
kullanılabilir olduğunu gösterir; yerel itibar koruması etkinse PostgreSQL
sağlığını, challenge etkinse Redis challenge depolamasını da denetler.
Identity strict modda çalışıyorsa GeoIP ve PostgreSQL bağımlılıklarını da
denetler.
`rules_dir` yolu
yapılandırma dosyasına göre çözülür. Örnek ayar, WAF ile gelen
`rules/` dizinini kullanır. Kurallar başlangıçta derlenir. Geçersiz dosya,
yinelenen kural adı veya derlenemeyen regex başlangıcı durdurur.
Siteye `rules_overlay_dir` verilirse o site ek kurallar yükler. Overlay
dosyaları `disable: [kural-adı]` ile kural kapatabilir. Yinelenen kural adı ve
`disable` içindeki bilinmeyen ad geçersizdir. Overlay yolları da ayar
dosyasına görelidir. Varsayılan olarak her site için en az bir etkin request
veya response kuralı gerekir; boş ya da tüm kategorileri kapatılmış bir siteyle
bilinçli çalıştırma için `allow_empty_rules: true` ayarlayın. Bu ayar kapalıyken
reload bir sitenin tüm etkin kurallarını silerse son geçerli set korunur.

`rule_reload_interval_seconds` varsayılan olarak 30 saniyedir ve sıfırla
kapatılır. Değişen dosyalar tüm siteler için doğrulanır ve yeni set tek
adımda devreye alınır. Geçersiz güncellemede son geçerli set kullanılmaya
devam eder. Bir istek ve yanıtı aynı kural sürümüyle değerlendirilir.

## İstek işleme

- URL, başlık, gövde ve eşzamanlı istek limitleri upstream'den önce
  uygulanır. Gövde sınırları normal, `Next-Action`, multipart ve parça
  yükleme sırasıyla seçilir. Bir site gövde ve eşzamanlılık ayarlarını
  geçersiz kılabilir. HTTP/1.1 için yalnızca tek `Transfer-Encoding: chunked`
  kabul edilir; diğer kodlama zincirleri ve trailer alanları 400 alır.
  HTTP/1.1 isteklerinde tek ve geçerli `Host` zorunludur; HTTP/2'de `Host`
  varsa `:authority` ile aynı hedefi göstermelidir. Uzunluğu beyan edilmemiş
  gövdeler 413 alır.
- `trusted_proxies` içindeki eşlerde tekrarlanan `X-Forwarded-For` alanları
  tek zincirde birleştirilip sağdan sola, en fazla 32 atlama için çözülür;
  32 atlama içinde istemci adresi bulunamazsa zincir reddedilir.
  `cloudflare_proxies` içindeki
  doğrudan eşlerde tek ve geçerli bir `CF-Connecting-IP` değeri önceliklidir;
  yinelenen değerler kullanılmaz. Güvenilir ara proxy
  bu başlığı ancak güvenilmeyen istemci adresi zincirden bulunamazsa aktarabilir.
  Proxy ağları IPv4 veya IPv6 adres uzayının tamamını kapsayamaz; böyle bir yapılandırma
  istemcilerin forwarding başlıklarını taklit etmesine yol açabileceğinden reddedilir.
  Bu eşler, istemciden gelen forwarding başlıklarını temizleyip yeniden üretmelidir.
  `X-Forwarded-Proto` da güvenilen eşten tek bir `http` veya `https` değeri
  olarak gelmelidir; yinelenen, liste biçimindeki veya geçersiz değerler 400 alır.
  TLS'i WAF'tan önce sonlandıran proxy bu başlığı dış bağlantının protokolüne göre
  üzerine yazarak üretmelidir.
  IP izin listesi IP itibarı, paylaşılan IP ve crawler kaynak politikalarını,
  hız sınırını ve challenge'ı atlar. İçerik kuralları ile gövde, WebSocket ve
  yanıt incelemesi çalışmaya devam eder.
  IP listeleri adres ve CIDR kabul eder. IPv6 hız kovaları /64 başına tutulur.
  Upstream'e iletilen IP başlıkları bu çözümden üretilir.
- Siteye `allowed_paths: ['^/apps/', '^/status$']` eklenirse yalnızca bu
  desenlerle eşleşen kanonik yollar upstream'e ulaşır. Diğer yollar 404 alır.
  İç içe yüzde kodlamaları ve normalize edildiğinde traversal/ayraç oluşturan
  yollar, nokta veya ASCII boşlukla biten segmentler ve noktalı virgül içeren
  yollar, liste yapılandırılmamış olsa da upstream'e gönderilmez. Sonlu nokta/
  boşluk segmentleri Windows upstream normalizasyonunun path politikasını
  aşmasını önlemek için reddedilir. Desenler
  başlangıçta doğrulanır. Sağlık ve hazır olma uçları bu listeden bağımsız çalışır.
- Her site varsayılan olarak `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`
  ve `OPTIONS` yöntemlerine izin verir. `PROPFIND` gibi uzantı yöntemlerini
  kullanan siteler `allowed_methods` listesine açıkça ekleyebilir. `CONNECT`,
  `TRACE` ve `TRACK` yapılandırılsa bile reddedilir. Monitor kipinde izin dışı
  yöntem kaydedilir ve upstream'e iletilir.
- HTTP/1.1 WebSocket tünelleri açık kaldığı sürece site kotasında bir yer
  tutar. `ws_upstream` ayarlanırsa socket rotaları ve normal HTTP polling
  istekleri bu upstream'e gider. `ws_routes` varsayılan `/socket.io` rotasını
  değiştirir. Eşleşme yol segmenti sınırında yapılır, isteğe bağlı
  `strip_prefix` uygulanır ve query korunur. Tünel HTTP body işlem hattından
  geçmez; text/binary WebSocket mesajları ayrı request/response kural
  denetiminden geçer. Frame ve mesaj boyutları sınırlıdır. Block kipinde eşleşme
  veya denetim hatası bağlantıyı kapatır; monitor kipinde eşleşme kaydedilip
  mesaj aktarılır.
- `mode: block` varsayılandır. `mode: monitor` kural, IP filtresi,
  reputation, paylaşılan IP ve hız kotası eşleşmelerini modüler ve yerel
  çalışma kiplerinde günlüğe kaydeder,
  akışı sürdürür. Trafik limitleri, kapalı rotalar ve başarısız Redis kararları
  iki modda da uygulanır.
- Sürüm 1 YAML kuralları User-Agent, path, query, başlıklar ve metin
  gövdelerine uygulanır. JSON dizgileri ve XML’in yerleşik/sayısal karakter
  başvuruları normalleştirilir. UTF-16/UTF-32 JSON BOM ve byte-order imzalarıyla
  tanınır ve tarama metnine dönüştürülür. İstek taraması geçerli standard ve URL-safe
  Base64 içeriklerini (CR/LF satır bölünmeleri dahil) sınırlı pencerelerle
  çözer; Base64 içeriğindeki yüzde kodlamaları da istek kurallarıyla taranır.
  SSRF kuralları `file:` URI’lerini engeller;
  `gopher`, `dict`, FTP/SFTP/TFTP, LDAP, SMB ve WebSocket URL’lerini özel hedef
  denetimi için normalize eder. PHP `php://filter`/`input`, `phar://` ve `zip://`
  dosya wrapper’ları ile `expect://` komut wrapper’ı da engellenir. DTD ve
  tanınmayan XML entity’leri block kipinde
  reddedilir, monitor kipinde olay kaydedilip aktarılır. `rules` haritasında bir
  kategori `false` ile kapatılabilir. `exclusions` yolu regex ile seçer ve
  isteğe bağlı kural, kategori, HTTP metodu ve hedefle kapsamı daraltır.
  Metot veya hedefle daraltılmış istisnalar yanıt sızıntısı kurallarına
  uygulanmaz. JSON, XML ve URL kodlu formlar `request_inspection_bytes`
  bütçesi içinde tamamen denetlenir. Gzip kodlu gövdeler açılmış veri bütçesi
  içinde taranır ve temizse özgün sıkıştırılmış baytlar upstream'e aktarılır;
  bozuk gzip, deflate, Brotli veya zstd 400, açılmış gövde bütçesini aşan
  içerik 413 alır. Bu kodlamaların dışındakiler 415 alır. Açıcı çalışma belleği
  de süreç genelindeki inspection bellek kotasına dahildir.
  Uygulama XML’i Content-Type yerine rotaya göre ayrıştırıyorsa bu yolları
  `paths.xml_body` altında belirtin. WAF gövdeyi başlıktan bağımsız XML olarak
  denetler; multipart ve ZIP içeriklerini bu rotalarda reddeder. İstek başlığı
  upstream’e değiştirilmeden iletilir.
  Yalnızca multipart kabul eden rotalar `paths.multipart_body` altında
  belirtilebilir. Bu rotalarda WAF, eksik veya multipart olmayan Content-Type
  durumunda standart ilk sınır satırını gövdeden bulup içeriği tam tarar;
  sınır bulunamazsa isteği reddeder. Karma içerik kabul eden rotaları bu listeye
  eklemeyin.
- İncelenen multipart gövdeleri upstream’e iletilmeden önce tamamen
  tamponlanır; alan adları, dosya adları ve metin alanları bu gövde sınırı
  içinde taranır. Bütçeyi aşan multipart gövdeleri 413 alır. Dosya baytları
  taranır ve upstream’e değişmeden aktarılır. Quoted-printable içerik çözülerek
  taranır; JSON ve XML türü belirtilmiş parçalar normalleştirilerek taranır.
  Yinelenen tür başlıkları ve desteklenmeyen parça kodlamaları reddedilir. Büyük düz metin
  gövdeleri de pencerelerle taranır. Akış gövdeleri tarama tamamlanana kadar
  geçici dosyada tutulur; denetim bitmeden upstream'e gönderilmez. Uzun veya sınırsız eşleşme
  genişliği olan kurallar tam gövde taraması gerektirir; gövde inceleme bütçesini
  aşarsa WAF 413 döndürür. Modüler rule-engine span bilgisi yoksa da aynı sınır
  uygulanır. Düz gövde pencereleri, üç aşamalı yüzde çözümlemesinin en fazla
  beş katlık genişlemesini kapsar; daha geniş eşleşmeler tam tarama ister.
  Varsayılan SSRF kuralları private ve metadata URL hedeflerini path, query
  yanında JSON/form gövdelerinde de arar; kısa, oktal/hex IPv4, mapped IPv6
  loopback ve kısaltılmış private IPv4 gösterimlerini de tanır. URL
  userinfo içeren private hedefler, sondaki noktalı localhost/metadata adları
  ve private IPv4'e eşlenmiş IPv6 adresleri de kapsanır. Varsayılan SQL
  enjeksiyonu kuralları path, query ve gövdede çalışır. XSS kuralları HTML
  numeric/named karakter referanslarını tarama kopyasında çözüp gizlenen
  `javascript:` şemalarını da tarar.
  `multipart/*` parçaları iki iç içe MIME seviyesi ve toplam 128 parça sınırıyla
  taranır. Quoted-printable parçalar çözülür; ZIP üyeleri ve `application/zip`
  gövdeleri bellek/açılma sınırlarıyla incelenir. Akış gövdesinde Content-Type
  ZIP demese de baştaki ZIP imzası upstream öncesi kontrol edilir; bütçeye
  sığmayan arşivler reddedilir. En fazla iki arşiv seviyesi desteklenir.
  Şifreli, çakışan veya desteklenmeyen sıkıştırma reddedilir.
- Next.js denetimi iç middleware başlıklarını, geliştirme uçlarını,
  GET/HEAD gövdelerini, action boyutunu ve görsel uçlarındaki özel ağ
  hedeflerini kontrol eder. Uzak görsel URL'leri site ayarındaki
  `nextjs_image_hosts` tam host listesinde olmalıdır; boş liste uzaktaki
  hedefleri kapatır. Yalnız HTTP 80 ve HTTPS 443 portları kabul edilir.
  Görsel hedef alan adları 500 ms sınırla çözülür;
  özel veya çözülemeyen IP döndüren hedefler reddedilir. DNS sonucu Next.js'in
  sonraki sorgusuna sabitlenemediğinden egress kısıtları ve uygulamada
  yönlendirme başına hedef doğrulaması da gerekir.
  Bu kontroller `nextjs` kategorisine bağlıdır.
- `paths.shielded` ile seçilen yollar çapraz site isteğini, güvenilmeyen
  Origin/Referer değerlerini ve ikisi de bulunmayan güvenli olmayan HTTP
  yöntemlerini denetler.
  `trusted_domains`, yalnız listelenen tam alan adından gelen origin/referer
  değerini o alanın altındaki korunan hostlarda kabul eder; kardeş alt alanlar
  güvenilir sayılmaz. Tarayıcı clearance gereksinimi challenge aşamasına bağlıdır.
- Metin, JSON, XML, JavaScript, CSS ve Next.js RSC yanıtlarının tamamı
  `response_inspection_bytes` sınırı
  içinde kalıyorsa istemciye gönderilmeden önce taranır. Sınırı aşan yanıtlar
  `502` ile reddedilir. Eşleşme, upstream gövde ve başlıkları
  yerine genel bir 500 yanıtı üretir. JSON içindeki kaçışlar kural taraması
  öncesinde çözümlenir. Diğer akış dışı yanıt türleri de sınırlı ham içerik
  taramasından geçer. Yanıt gövdelerindeki Base64 içerik de sınırlı çözülerek
  mevcut sızıntı kurallarına uygulanır. `min_status` her kural için korunur.
  SSE ve NDJSON akışları kayıt başına sınır içinde kural motorundan geçirilir.
  Eşleşen kayıt block kipinde istemciye gönderilmeden akış kesilir; monitor
  kipinde olay kaydedilip kayıt aktarılır. `response_inspection_bytes` kayıt
  sınırıdır. Kural eşleşme genişliği bilinmiyorsa block kipinde akış başlamaz;
  monitor kipinde sınırlı örtüşmeyle taranır. Aşırı büyük kayıt akışı keser.
  JSON-seq akışları da kayıt bazında taranır. Multipart mixed akışları block
  kipinde 502 alır; monitor kipinde uyarı kaydedilip aktarılır.
  `paths.no_inspect` ile açıkça istisna verilebilir.
  Yanıt kuralları `targets: [body, headers]` ile başlıkları da tarayabilir;
  varsayılan özel anahtar ve bulut kimlik bilgisi kuralları yanıt başlıklarında
  da eşleşir. Başlık eşleşmesi block kipinde yanıtı gizler, monitor kipinde
  olay kaydeder.
  Yanıt kuralları etkin ve gövdeli upstream yanıtı `206 Partial Content` ise
  block kipinde `502` döner; böylece hassas eşleşmeler Range parçalarına
  bölünerek kaçırılamaz. Monitor kipinde olay kaydedilir ve yanıt taranıp iletilir.
  İncelenebilir türdeki
  yanıtlarda desteklenmeyen kodlama block kipinde 502 alır; monitor kipinde
  olay kaydedilip aktarılır. İkili yanıtlar içerik türünden dolayı taranmaz.
  Varsayılan olarak yanıt taraması yol ile atlanmaz. Reqwest gzip, Brotli,
  zstd ve deflate yanıtlarını çözer; açılmış gövdeyi yukarıdaki sınırda tarar.
  ZIP yanıt üyeleri de sınırlı açma/üye bütçesiyle taranır; block kipinde
  açılamayan arşiv yanıtı istemciye iletilmez.
  Modüler rule-engine yanıt örneği
  sınırı aşılır ve eşleşme genişliği bilinmiyorsa/uzunsa yanıt `502` ile reddedilir.
  Birden fazla `Content-Type` başlığı olan yanıt block kipinde `502` ile
  reddedilir; monitor kipinde olay kaydedilir ve belirsiz tür nedeniyle gövde taranmaz.

## Giriş TLS’i

`tls.enabled` açıkken bütün dinleyiciler HTTPS sunar. PEM sertifika zinciri
ve özel anahtar için `tls.cert_file` ile `tls.key_file` ayarlanır.
Göreli yollar yapılandırma dosyasının dizininden çözülür. `--check` sertifika
ve anahtarın yüklenebildiğini ve eşleştiğini doğrular. WAF HTTP/2 ve HTTP/1.1
duyurur. WebSocket tüneli HTTP/1.1 Upgrade kullanır.

`limits.max_connections` tüm WAF dinleyicilerindeki açık bağlantıların toplamını
sınırlar; varsayılanı 2048'dir. Bütçe dolduğunda dinleyiciler yeni bağlantı
kabul etmez. `limits.max_concurrent_requests` tüm dinleyicilerde çalışan istek
ve yanıtların toplamını sınırlar; kapasite dolduğunda yeni istek 503 ve
`Retry-After` alır.
Gövde ve yanıt incelemeleri süreç genelinde `limits.max_inspection_memory_bytes`
kotası paylaşır; varsayılan 64 MiB'dir ve kapasite dolduğunda tarama 503 alır.
Akış gövdelerini upstream öncesi taramak için kullanılan geçici dosyalar
`limits.max_request_spool_bytes` ortak kotasına bağlıdır; varsayılan 2 GiB'dir.
Kota dolduğunda yeni istek 503 alır; dosyalar istek tamamlanınca silinir.
`timeouts.idle_seconds`, ilk HTTP isteği gelmeden açık kalan HTTP/2
bağlantılarına da uygulanır.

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
  kullanılır. Aynı bütçe yanıt incelemesinde gövdenin tamamını okuma süresini;
  akış yanıtlarında ise sonraki veri/kayıt için bekleme süresini sınırlar.
- `read_header_seconds` HTTP/1.1 başlığının tamamlanmasını sınırlar.
  HTTP/1.1’de sonraki isteği beklerken `idle_seconds` ile etkin başlık
  süresinin küçüğü uygulanır. HTTP/2 başlık boyutuyla sınırlandırılır.
  `read_seconds` normal istemci gövdelerinin taşıyıcıya aktarılma süresini
  sınırlar; ayar verilmezse 60 saniyedir. Yüklemeler `upload_seconds` bütçesini
  kullanır; açıkça ayarlanmış `read_seconds` bu bütçeyi daha da kısaltabilir.
  Akış kesildiğinde upstream, beyan edilen uzunluğun bir kısmını almış olabilir.
- `write_seconds` ilerleme göstermeyen istemci soketi yazmalarını keser;
  varsayılan 60 saniyedir.
  Ağda yazılacak veri yokken SSE veya WebSocket için toplam ömür sayacı çalışmaz.

`read_seconds: 0`, `write_seconds: 0`, `response_header_seconds`,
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
süreleri dolmadan tahliye etmesi ilgili kovayı sıfırlar. Yerel bucket
kapasitesi dolduğunda yalnız süresi geçmiş ve boşta kalmış kayıtlar silinir;
yer açılamazsa yeni anahtar geçici olarak sınırlanır, etkin banlı kayıt korunur.
`--check` Redis adresini ağ bağlantısı açmadan doğrular.

### Hız profilleri ve banlar

`rate_limit.profiles` sıralıdır. İlk eşleşen profil kendi kotasını uygular.
`path` bir regex’tir. `methods`, `header` ve `navigation_only` isteğe
bağlı ek koşullardır. Hiçbir profil eşleşmezse varsayılan profil kullanılır.
`navigation_only`, istemci tarafından değiştirilebilen `Accept` ve
`Sec-Fetch-Dest` başlıklarına göre sınıflandırma yapar; güvenlik sınırı değildir.
Belirli bir yolu korumak için bu koşulları kullanmayan bir yol/metot profili
tanımlayın.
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

Modüler kurulumda aynı profil alanları `modules/rate-limit/config.default.yml`
dosyasında tanımlanır. `profiles` sıralıdır ve `path`, `methods`, `header`,
`navigation_only`, `requests_per_second`, `burst`, `ban_seconds` alanlarını
kullanır. Profil yoksa varsayılan kota uygulanır. GET/HEAD statik yolları
`skip_paths` ile seçildiğinde dört kat kota alır. İstek başlıkları profile
eşleştirmesi için proxy’den rate-limit servisine aktarılır; bu seçim
kimlik doğrulama veya erişim kontrolü yerine geçmez. Redis modülü bağlıysa
`redis_on_failure: unavailable` varsayılanı kota isteğini 503 ile kapatır;
`local` seçeneği yerel kotaya geçer. Redis modülü yoksa yerel kota kullanılır.
Paylaşımlı kota Redis sunucu saati ve atomik token bucket ile tutulur; sabit
pencere geçişlerinde kota iki katına çıkmaz. `ban_seconds` tüm replikalarda
uygulanır ve 429 yanıtındaki `Retry-After` ban ile token dolum süresinin
uzun olanını gösterir. Redis sonucu kota anahtarı başına en son 16 işlemi
saklar; bu aralıktan daha eski bir retry yeniden kota tüketebilir.

### Yönetim API’si

`data_api.enabled` açıkken WAF ayrı bir yönetim dinleyicisi açar. Varsayılan
adres `127.0.0.1:9090` olur. Aşağıdaki yönetim uçları için
`Authorization: Bearer <token>` veya eski `X-WAF-Token` başlığı gerekir.
`GET /healthz` yönetim sürecinin sağlık kontrolüdür. Yönetim dinleyicisi
`tls.enabled` açıksa yapılandırılmış TLS sertifikasını kullanır; loopback
dışına bağlamak için TLS zorunludur.
`data_api.token` en az 32 baytlık bir sır olmalıdır. Tanımlanan `WAF_READ_TOKEN`
ve `WAF_CALLBACK_TOKEN` değerleri de en az 32 bayt ve birbirinden ayrı olmalı;
`data_api.token` ile paylaşılmamalıdır. `data_api.token` okuma ve ban yazma yetkisi
verir. `WAF_READ_TOKEN` yalnızca Bearer ile okuma yetkisi verir. Bakım ve kimlik
callback’leri `WAF_CALLBACK_TOKEN` ile çalışır. `WAF_CHALLENGE_WRITE_TOKEN`
tanımlanmadıysa challenge yazma yetkisi callback tokenına da verilir. Ayrı
challenge tokenı tanımlandığında en az 32 bayt olmalı ve `data_api.token`,
`WAF_READ_TOKEN` ve `WAF_CALLBACK_TOKEN` değerlerinden farklı olmalıdır.
Tanınmayan kimlik bilgisi
`401`, tanınan fakat yetkisiz kimlik bilgisi `403` alır.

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
  sürüm bilgisini verir. `site_rules` her site için yüklenmiş ve etkin request
  ile response kurallarının sayısını ayrı gösterir.
- `GET /api/runtime/status` çalışma modu, etkin kategoriler ve challenge
  ile hız sınırı durumunu döndürür.
- WAF veya proxy modülünün `metrics_listen` endpointi, koruma aşaması
  metriklerine ek olarak yanıt durum sınıfını, yanıt başlığına kadar geçen
  süreyi, etkin istek/
  bağlantıları, yapılandırılmış sınırları ve eşzamanlılık nedeniyle reddedilen
  istekleri sunar. Varsayılan dinleyici `127.0.0.1:9100` adresindedir.
- `GET /api/migrations` uygulanan, bekleyen, checksum’ı değişen ve bu
  sürümün tanımadığı PostgreSQL migrasyonlarını gösterir.
- `GET /readyz` yük dengeleyiciler için token gerektirmeden yalnızca hazır
  durumunu verir; probe sonucu bir saniye cache'lenir. Ayrıntılı kural,
  PostgreSQL, Redis ve kota bilgisi token isteyen `GET /api/readyz` ucundadır.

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
bağlantı açmadan doğrular. İlk bağlantıda Rust, Go’nun ortak tablolarını
kullanır veya boş veritabanında oluşturur. Rust kendi uygulama adımlarını
`waf_rust_migrations` tablosunda izler; Go ile uyumlu üç migration kaydını
`waf_migrations` tablosunda da korur. Migration durum uçları bu Go tablosunu
raporlar. İlk uygulama için tablo ve trigger oluşturma yetkisi gerekir.
Saklama süresi dolan olaylar başlangıçta ve ardından periyodik olarak
temizlenir.

`postgres.migrations_run: false` migration adımlarını çalıştırmaz; bu ayarda
şemanın önceden hazırlanmış olması gerekir. Bekleyen veya drift eden kayıtlar
durum uçlarında ayrıca görünür.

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
Aktif ban kümesi tüm replikalarda toplam 100.000 kayıtla sınırlıdır; dolu
kapasitede mevcut IP banı güncellenebilir, yeni IP reddedilir. Süresi dolan
kayıtlar yenileme ve ban yazımı sırasında en çok 1.000’lik gruplarla silinir.
Veritabanında zaten 100.000’den fazla
aktif ban varsa servis kısmi listeyle başlamaz ve güvenli biçimde açılmaz;
operatör veritabanını inceleyip etkin kayıt sayısını sınırın altına indirmelidir.

### Paylaşılan IP listeleri

`ip_share.mode` ayarı `off`, `monitor` veya `block` olabilir. Etkin
modlarda WAF, `WAF_SERVICE_API_KEY` ile saldırgan ve güvenilir IP
listelerini çeker. İlk eşitleme tam listeyi, sonraki eşitlemeler
cursor üzerinden değişiklikleri alır. Kesintide son başarıyla alınan
liste kullanılır. `block` kipinde son başarılı yenileme, 120 saniyelik
yenileme sınırı ve iki çekme aralığı boyunca geçerlidir; bu eşik aşılırsa
paylaşılan IP denetimi izin listesinde olmayan istekleri engeller ve readiness
başarısız olur.
`monitor` kipinde son liste izleme için kullanılmaya devam eder. Tek yenileme
64 MiB ve liste başına 500.000 IP ile
sınırlıdır; delta değişiklikleri tamamlanınca atomik yayımlanır. Kota aşılırsa
son geçerli liste korunur. Token korumalı `GET /api/ip-share` liste boyutlarını,
eşleşmeleri ve son yenileme durumunu verir. Mod açıkken anahtar yoksa WAF
başlangıçta hata verir; koruma sessizce devre dışı bırakılmaz. `block` kipinde
hem saldırgan hem güvenilir listelerin ilk eşitlemesi tamamlanmadan proxy
trafik kabul etmez; eşitleme başarısızsa başlangıç durur.

Varsayılan servis Go sürümündeki `https://api.yestefir.com` adresidir.
`ip_share.api_url` özel HTTPS servisi veya yerel test için loopback
HTTP adresi kabul eder. `block` için hem WAF hem IP paylaşım modu
engelleme modunda olmalıdır. Güvenilir listede bulunmak WAF
kontrollerini atlatmaz.

`ip_share.push.enabled` açıldığında WAF etkin yerel banları ve olay
geçmişi eşiklerini karşılayan IP’leri servise toplu olarak bildirir.
Bu seçenek PostgreSQL ve `WAF_SERVICE_API_KEY` gerektirir. Aynı proje
anahtarını kullanan replikalar aynı PostgreSQL veritabanını kullanmalıdır.
Bir grup gönderilmeden önce veritabanına yazılır. Yanıt kaybolursa
aynı sıra numarası ve içerikle yeniden gönderilir. `/api/ip-share`
gönderim durumunu da gösterir. `offender_weight: 0` geçmişe dayalı
bildirimleri kapatır. Güvenilir ziyaretçi kanıtı, kalıcı ziyaretçi
geçmişiyle birlikte ele alınacaktır.

### Crawler doğrulaması

`crawler.enabled` açıldığında arama motoru beyanları ters DNS ve
ardından aynı istemci IP’sine dönen ileri DNS ile doğrulanır. DNS
zaman aşımı veya servis hatasında istek diğer WAF kontrollerinden
geçmeye devam eder. Kesin uyuşmazlık `fake_crawler` kategorisine girer.
`monitor` modunda eşleşme denetim kaydına yazılır.

`crawler.allow_ai_crawlers` yalnızca arama amaçlı AI botlarının
genel `GET` ve `HEAD` isteklerine izin verir. `paths.private` ve
`paths.shielded` bu iznin dışındadır. Botun adresi sağlayıcının güncel
yayımlanmış listesi dışında kalıyorsa istek `ai_bots` politikasına
girer. Kaynak yenilemesi tamamlanamazsa önceki adresler korunur.
Kaynaklar doğrudan `200` yanıtı vermelidir; başka URL'lere yönlendirme
izlenmez.
Yayımlanmış bir liste 48 saat boyunca doğrulama için güncel sayılır; daha eski
pozitif veya negatif kayıt tek başına crawler doğrulaması sağlamaz. Challenge
muafiyeti gereken botlar süresi geçmiş liste yerine DNS doğrulaması veya kota
yoluna düşer. Crawler doğrulaması diğer WAF kurallarını etkilemez.

Challenge gereken genel sayfalarda, yayımlanmış adresi doğrulanan sosyal
önizleme botları ve izinli AI arama crawler’ları challenge muafiyeti alır.
Adres doğrulanamıyorsa sosyal önizleme için 20 istek ve saniyede 0,5 yenileme,
AI arama için 60 istek ve saniyede 2 yenileme uygulanır. Kota dolunca bu
muafiyet 30 saniye durur. Kotalar site, bot türü ve istemci adresine göre
tutulur. IPv6 adresleri `/64` üzerinden gruplanır. `redis` yapılandırılırsa
kota replikalar arasında paylaşılır. Kota deposuna ulaşılamadığında kota
muafiyeti bekleyen istek `503` alır. `paths.private`, `paths.shielded` ve
bakım modu, yalnızca bot beyanı veya kota ile geçilemez.

### GeoIP ve imzalı istemci kimliği

`identity.enabled` açıldığında WAF çözümlenmiş istemci IP’sini
`X-WAF-Client` başlığında Go ile uyumlu HMAC-SHA256 imzasıyla
upstream’e iletir. İstemcinin gönderdiği aynı adlı başlık silinir.
İmzalama için `WAF_ASSERTION_SECRET` kullanılır. Bu değer boşsa anahtar
`WAF_CALLBACK_TOKEN` üzerinden Go ile aynı HKDF etiketiyle türetilir.

`geoip.enabled` ve `WAF_SERVICE_API_KEY` ile ülke, şehir, ASN, ağ tipi
ve varsa koordinatlar imzaya eklenir. Bu kullanımda istemci IP’si
GeoIP servisine sorgulanır. Yanıtlar IP’ye göre sınırlı süre ve kapasiteyle
önbelleğe alınır; toplam cache 64 MiB ile, şehir ve organizasyon alanları da
ayrı boyut sınırlarıyla kısıtlanır. Bir kesintide `identity.dependency_errors: omit`
IP’yi bilinmeyen ağ bilgisiyle imzalar. `fail` seçeneği 503 döndürür.
GeoIP servisi hataları bu iki ayara aktarılır. GeoIP kaydı bulunmadığında
servis bunu 404 ile bildirir ve her iki ayarda da bilinmeyen ağ bilgisi imzalanır.

Modüler `ip-filter` servisinde `blocked_countries: ["CN", "RU"]` ülke
engellemesini, `blocked_asns: [13335]` ASN engelini ve `block_hosting: true`
hosting ağı engelini açar. Bu ayarlar varsayılan olarak kapalıdır. IP
allowlist'i GeoIP engellerinden önce uygulanır. Herhangi bir GeoIP politikası
etkinse resolver başlangıçta etkin olmalı; gerekli ülke, ASN veya ağ türü
bilgisi alınamadığında istek 503 ile kapalı reddedilir. `block_hosting` açıkken
`unknown` ağ sınıfı da 503 alır.

PostgreSQL bağlıyken upstream’e iletilen istemcinin ilk görülme zamanı
`waf_known_visitors` tablosundan alınır. `first_seen` ve varsa
`seen_days` imzaya eklenir. Bu kayıt istek sayısını veya güven durumunu
artırmaz. Aynı IP’nin geçmişi replikalar ve yeniden başlatmalar arasında
korunur.

`identity.link_trust_hours` pozitifse uygulama, yönetim dinleyicisinde
`POST /internal/identity/link` ucuna `account_ref`, `new_ip` ve isteğe
bağlı `old_ip` gönderir. Uç, yönetim tokenından ayrı
`WAF_CALLBACK_TOKEN` ile yetkilendirilir. Aktif ban veya yakın tarihli
engel varsa güven verilmez. Karar ve süreli güven kaydı PostgreSQL’de
tutulur. Geçerli güven kaydı, yeni bir risk işareti yoksa tarayıcı
challenge’ından muafiyet sağlar.

### Bakım modu

`maintenance.enabled` açıldığında bakım durumu başlangıçta kapalıdır.
Yönetim dinleyicisindeki `GET /api/maintenance` veri API tokenını,
`PUT /internal/maintenance` ise `WAF_CALLBACK_TOKEN` değerini kullanır.
Güncelleme gövdesi `enabled` ve pozitif `version` içerir. Eski bir
sürümle gelen güncelleme 409 alır.

`maintenance.redis_url` ayarlanırsa replikalar Go ile aynı Redis durum
ve sürüm anahtarlarını kullanır. Diğer replikalar değişikliği yaklaşık
bir saniyede görür. Redis URL'sindeki `dial_timeout`, `read_timeout` ve
`write_timeout` bağlantı ve komut socket sürelerini ayarlar. Redis
kesintisinde son bilinen durum uygulanır.
İlk durum henüz alınamadıysa proxy 503 döndürür.

Giriş ve oturum uçları, statik kaynaklar ile doğrulanmış crawler’ların
genel okumaları bakım kapısından geçebilir. `maintenance.auth_url`
tanımlanırsa oturum çerezi introspection servisine
`WAF_MAINTENANCE_AUTH_TOKEN` ve `WAF_MAINTENANCE_PROXY_TOKEN` ile
doğrulatılır. Uzak endpoint HTTPS olmalıdır; HTTP yalnızca loopback
adreslerinde kabul edilir. Proxy token başlığını `maintenance.proxy_token_header`,
Origin değerini `maintenance.auth_origin` ile ayarlayabilirsin. Servis
doğrudan `200` dönmelidir; yönlendirmeler izlenmez. Geçen
trafik mevcut WAF denetimlerine girer.

HTML için yapılandırma dosyasına göre çözümlenen `maintenance.pages_dir`
dizini Go biçimindeki `index.html`, `login.html` ve `profile.html`
dosyalarını içerir. İsteğe bağlı stil ve betik yer tutucuları dış
dosyalardan doldurulur. API istekleri bakım sürümünü içeren JSON 503 alır.

### Tarayıcı challenge’ı

`challenge.enabled` ve `WAF_CHALLENGE_SECRET` ile Go biçimindeki
tarayıcı doğrulaması açılır. `challenge.pages_dir` eski `index.html`
şablonunu ve varsa stil ve JS kaynaklarını içerir. `pow` veya
`interactive` modu, zorluk ve clearance süresi yapılandırılabilir.
`/__waf/challenge` proof isteğini alır ve başarılı doğrulamada
`__waf_clearance` çerezi verir. Proof ve çerez site, host, şema, istemci
IP’si ve User-Agent’a bağlıdır.

Proof tekrar kullanımını replica'lar arasında engellemek için ortak Redis
durum deposu gerekir. Redis yoksa challenge varsayılan olarak başlatılmaz.
Yalnızca tek süreçli kurulumlarda `allow_local_replay_storage: true` ile
süreç içi replay deposu seçilebilir; bu ayar birden fazla replica'da tokenın
her replica'da bir kez kullanılmasına izin verir. Yapılandırılmış Redis'e
ulaşılamazsa proof reddedilir. PostgreSQL bağlıyken geçerli kimlik güven
kaydı challenge muafiyeti sağlayabilir. Mevcut WAF kuralları ve shield
başlık denetimleri uygulanmaya devam eder.

`always_challenge` açıkken genel GET trafiği doğrulanır. Statik ve
muaf yollar ile public sayfaları okuyan doğrulanmış crawler’lar
challenge sayfası almaz. API yolları `exempt_paths` ile muaf tutulabilir;
`allowed_paths` koruması challenge denetimini devre dışı bırakmaz. Challenge
doğrulama yolu site yol allowlist’inden bağımsız erişilebilir. `monitor` modu
istekleri challenge ile engellemez.

`challenge.sites.<site>` altında `enabled`, `always_challenge` ve
`exempt_paths` siteye özel ayarlanabilir. Belirtilmeyen ayarlar genel
politikadan gelir. `exempt_paths` listesi genel listeyi değiştirir ve
`[]` muafiyet listesini boşaltır. Eski giriş ayarı `sites[].challenge: true`,
siteye özel `always_challenge` belirtilmediğinde sürekli challenge açar.

`GET /api/challenge/sites?site=web&site=api` yapılandırılan ayarı, çalışma
anındaki değişikliği ve geçerli durumu gösterir. `PUT /internal/challenge/sites`
callback veya yapılandırılmış challenge yazma tokenıyla `{"site":"web","enabled":false}`
gibi bir gövde alır. `enabled: null` yapılandırmadaki değere döner. Değişiklikler
Redis ile replikalara yayılır. Tek süreçte Redis yoksa
`challenge.site_overrides_file` üzerinden yeniden başlatmalarda korunur.

`challenge.risk` yakın tarihli engelleri, PostgreSQL’deki aktif banları ve
isteğe bağlı HTTP itibar bilgisini değerlendirir. `unknown`, `suspicious`
ve `malicious` düzeyleri etkileşimli proof ister ve zorluğa sırasıyla
1, 3 ve 5 bit ekler. Riskli proof sonrası clearance süresi
`risky_ttl_seconds` ile sınırlanır. Aktif ban ve `malicious` sınıfı
clearance veya ziyaretçi muafiyetiyle geçişe izin vermez.

`challenge.risk.reputation_url` yapılandırılırsa servise çözümlenen istemci
IP’si `ip` sorgu parametresiyle gönderilir. `WAF_CHALLENGE_REPUTATION_URL`
ve `WAF_CHALLENGE_REPUTATION_TOKEN` eski uygulamayla aynı amaçla kullanılır.
Servis kesintisinde `fail_mode: challenge` istemciyi `unknown` olarak
değerlendirir. `fail_mode: allow` yerel risk sinyallerini kullanmaya devam eder.

`challenge.adaptive.enabled` açıldığında site bazında hareketli trafik
penceresi izlenir. Redis modülü yapılandırılmışsa istek ve engelleme toplamları
ve adaptive gear kararı replikalar arasında ortak tutulur; Redis yoksa her
replika kendi penceresini kullanır. Ortak kipte engellenen farklı istemci sayısı
da sınırlı bir fingerprint kümesiyle paylaşılır. Trafik sakinleştiğinde seviye
`cooldown_seconds` aralığıyla bir kademe düşer. `GET /api/defense` geçerli
seviyeyi, proof zorluğunu ve sayaçları gösterir. Ortak pencere Redis kesilirse
adaptive gear kararı hata verir; istek challenge denetimini tamamlayamadığı için
upstream'e aktarılmaz.

Ziyaretçi muafiyeti temiz istek sayısı, farklı beş dakikalık etkinlik
aralıkları, ilk görülme zamanı ve yakın tarihli engellerle belirlenir.
PostgreSQL açıkken temiz istekler ve engeller toplu kaydedilir. Aynı IP ve
etkinlik aralığı tüm replikalarda bir kez sayılır. PostgreSQL ayarı boşsa
ziyaretçi geçmişi süreç belleğinde tutulur.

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

## Genel koruma yol haritası

Öncelik genel WAF koruması, güvenli hata davranışı, kaynak sınırları,
gözlemlenebilirlik ve gerçek istek akışlarında doğrulamadır. `../waf-old`
yalnızca mevcut yetenekleri ve geriye dönük beklentileri anlamak için
başvurulan tarihsel bir kaynaktır; geliştirme hedefi birebir eşitlik değildir.

| Sıra | Kapsam ve kabul ölçütü | Durum |
| --- | --- | --- |
| 1 | **İstemci IP’si.** Güvenilir proxy ve Cloudflare önceliği, birden çok forwarding alanı, hatalı zincir, IPv6 ve eşin güven sınırı. IP filtresi, kota ve upstream aynı adresi kullanır. | Tamamlandı |
| 2 | **Proxy uyumluluğu.** Siteye özel `allowed_paths`, WebSocket route/upstream ve prefix davranışı, giriş TLS’i, bağlantı havuzu, okuma/yazma ve yükleme zaman aşımı. Kabulde SSE/WebSocket ve yükleme akışlarıyla eşzamanlılık sınırı korunur. | Uygulandı. Havuz, HTTP/1.1 boşta bekleme ve yazma davranışı farkları yukarıda belgeli. |
| 3 | **Rota, kural ve gövde politikaları.** Private/shielded/static/no-inspect sınıfları, monitor/block, kategori ve hedef istisnaları, Next.js, site kural ekleri, geçersiz değişiklikte önceki seti koruyan canlı yenileme, JSON ve multipart akış denetimi. Kabulde erken upstream yanıtı, gövde sınırında bölünen metin ve büyük dosya belleği sınanır. | Monitor/block, istisnalar, no-inspect, site kural ekleri, canlı yenileme, Next.js, shield başlık denetimi, gövde, multipart ve doğrudan yüklenen ZIP taraması, JS/CSS/RSC yanıt taraması, SSE/NDJSON/JSON-seq kayıt taraması uygulandı. Next.js uzak görselleri site bazlı tam host izin listesiyle sınırlandırıldı; XML XInclude denetimi eklendi. Clearance sürekli challenge politikasında shield erişimine bağlandı. Private yollar izinli yol ve SEO erişim kararlarında; static yollar challenge muafiyetinde kullanılıyor. Erken upstream yanıtı, gövde sınırı ve büyük dosya kabulü açık. |
| 4 | **Hız sınırı ve kötüye kullanım koruması.** Path/metot/başlık profilleri, statik okuma kotası, paylaşımlı atomik kota, kademeli ban ve ban görünümü. Redis ve bellek kotaları ile belgelenen kesinti politikası iki replikada doğrulanır. | Monolitik ve modüler servislerde profiller ve statik kota; monolitikte kademeli ban; modüler Redis kotasında atomik token bucket ve iki serviste yapılandırılabilir kesinti politikası uygulandı. İki replika kabul doğrulaması açık. |
| 5 | **Olaylar ve kalıcı durum.** Olay/audit şeması, PostgreSQL migrasyonları, saklama ve geçmiş sorguları, Redis durum sözleşmeleri, readiness ve Prometheus. Kabulde gerçek veritabanı, yeniden başlatma ve iki replika üzerinde olay görünürlüğü doğrulanır. | Olaylar, JSONL, PostgreSQL geçmişi ve saklama, paylaşılan sayaçlar, kalıcı kural sürümü, Redis durum deposu, bağımlılık readiness’i ve Prometheus uygulandı. Modüler PostgreSQL olayları geçici yazma hatalarında yeniden denenir; kalıcı kuyruk/JSONL kayıpları metriklerde görünür. İki replika kabulü açık. |
| 6 | **Güven ve ziyaretçi kimliği.** IP itibarı ve otomatik/manuel ban, paylaşılan IP listeleri, doğrulanmış crawler, GeoIP, imzalı istemci beyanı ve doğrulama callback’i. Kabulde sahte kimlik reddi ve kesinti sonrası tutarlılık doğrulanır. | PostgreSQL banları, paylaşılan listeler, yerel ban/olay geçmişi kanıtı, crawler doğrulaması, GeoIP, modüler ip-filter ülke engeli, imzalı başlık, ilk görülme kaydı, kimlik callback’i ve kimlik veya temiz ziyaretçi geçmişine dayanan challenge muafiyeti eklendi. |
| 7 | **Bakım, challenge ve adaptif savunma.** Harici sayfalar, bakım erişim akışı, proof/clearance, Redis nonce ve güven durumu, kalıcı ziyaretçi geçmişi. Kabulde tekrar kullanımın reddi, replika değişimi ve yetkisiz/izinli oturum davranışı sınanır. | Bakım erişimi, siteye özel politika, proof/clearance, paylaşılan tekrar denetimi, adaptif seviyeler, kalıcı ziyaretçi geçmişi, istemci riskine göre proof seçimi ve paylaşılan crawler kotaları eklendi. |
| 8 | **Yönetim ve eski ayarlar.** Yetkili REST uçlarının yol, durum kodu, JSON ve yetkilendirme uyumu. Eski ayarların dönüştürülmesi, bilinmeyen anahtarların raporlanması ve Go API tüketicileriyle sözleşme testleri. | Yönetim uçları ve yetkiler Go HTTP istemcisiyle sınandı. `--migrate-settings` legacy YAML ve ortam değerlerini dönüştürür, karşılığı olmayan ayarları raporlar. |
| 9 | **Bağımsız modüller ve dağıtım.** SDK/RPC sözleşmeleri, keşif, bağımlılık ve süreç gözetimi, Docker ve çoklu replika dağıtımı. Son kabulde temiz kurulum, Go/Rust trafik karşılaştırması, yük ölçümü, kademeli geçiş ve geri dönüş provası. | Go modüllerinin her biri için Rust’ta bağımsız servis kaynağı var: `proxy`, `maintenance`, `challenge`, `challenge-agear`, `crawler`, `reputation`, `ip-share`, `audit`, `server-auth`, `rest-api`, `postgres`, `events`, `geoip`, `identity`, `admin`, `client-ip`, `ip-filter`, `rate-limit`, `redis`, `request-limits` ve `rule-engine`. Yeni taşınan `events`, `geoip`, `identity` RPC’lerinin metadata’sı Go sözleşmeleriyle eşleşiyor. `rate-limit`, `redis`, `rule-engine`, `client-ip`, `ip-filter` ve `request-limits` için ayrı Rust modül binary’leri bulunuyor. Admin route’ları kayıtlı. Modüler RPC host her bağlantıda en fazla 64 çağrı kabul edip fazlasını hızlıca reddediyor. Modüler proxy identity assertion’ını çağırıyor ve blok olaylarını events/PostgreSQL servislerine aktarıyor. Dockerfile ve iki replica Compose örneği eklendi; CI imaj build’i, Compose ve Nginx yapılandırmasını doğruluyor. SDK paketleme/dağıtımı, canlı PostgreSQL şema/veri uyumu, temiz kurulum, gerçek trafik/yük, çoklu replika runtime davranışı ve geri dönüş provası açık. |

Mevcut farklar arasında kısıtlı sitelerde hatalı yüzde kodlamasının 404 alması
ve multipart sınırlarında CRLF zorunluluğu var.

Gerçek trafik canary'si, bağımlılık kesintisi ve geri dönüş kabul adımları
[üretim kabul kontrol listesinde](docs/production-acceptance.md) yer alıyor.

### Eski `settings.yml` dosyasını dönüştürme

```text
waf --migrate-settings path/to/settings.yml path/to/waf.yml
waf --check path/to/waf.yml
```

Komutu eski WAF’in çalışma dizininden çalıştırın. Dönüştürücü süreç ortamını
ve `WAF_ENV_FILE` veya `.env` dosyasını Go’daki öncelikle okur. Göreli
`rules_dir` kaynak YAML’a, log ve TLS yolları eski çalışma dizinine göre
çözümlenir. Hedef dosya mevcutsa dönüşüm durur.

Tokenlar ve veritabanı bağlantı bilgileri çıktı dosyasına ortam değişkeni
başvurusu olarak yazılır. Rust servisine bu değişkenleri sağlayın.
Go sayfa dizinleri bulunamazsa `WAF_CHALLENGE_PAGES_DIR` ve
`WAF_MAINTENANCE_PAGES_DIR` ile tam dizin yollarını verin. Tanınmayan ve
karşılığı olmayan alanlar değerleri gösterilmeden hata çıktısında listelenir.

### Bağımsız Rust modülleri

`waf::module`, Go SDK ile aynı gRPC metodunda Protobuf `BytesValue` içinde
JSON kullanır. Modüller sayısal loopback adresinde dinler ve süreç tokenını
`WAF_MODULE_TOKEN` üzerinden alır. `--waf-describe` manifesti stdout’a
yazar. Normal başlatmada modül dizini `WAF_MODULE_DIR` ile gelir ve stdout’a
bağlantı bilgileri yazılır. Yapılandırma ve başlatma RPC’leri tamamlanınca
hizmet uçları hazır olur.

`cargo build --release --bin waf-client-ip --bin waf-request-limits --bin waf-ip-filter --bin waf-rate-limit --bin waf-redis --bin waf-rule-engine`
bağımsız modülleri derler. Her yürütülebilir `modules` dizinine Windows’ta
`<modül>.exe`, Linux’ta `<modül>.module` adıyla yerleştirilir. Her modülün
`modules/<modül>/config.default.yml` dosyası yanında dağıtılır. İlk
başlatmada SDK, `config.yml` yoksa şablonu kopyalar.

- `client-ip.resolve` ana proxy ile aynı IP çözümleyiciyi kullanır.
- `request-limits.check` URL, başlık ve bildirilen gövde boyutunu denetler.
  `request-limits.settings` devralınan site ayarlarını döndürür. Proxy,
  modülün verdiği eşzamanlı istek kotasını uygular.
- `ipfilter.inspect` IP ve CIDR listelerini, User-Agent desenlerini ve
  boş User-Agent politikasını değerlendirir. İzin listesinin önceliği vardır.
- `rate-limit` site ve istemci IP’si başına kota uygular. `redis` etkinse
  replikalar arasında atomik token bucket kullanır. Redis çağrısı başarısız
  olduğunda yapılandırılmış kesinti politikası uygulanır ve
  `rate-limit.status` hataları sayar.
- `redis` anahtar okuma, yazma, silme, TTL’li atomik sayaç, koşullu yazma ve
  token bucket kota RPC’lerini sağlar. TCP bağlantısını `WAF_REDIS_URL`
  ortam değişkeninden alır. Aynı kotayı paylaşacak replikalarda Redis adresi,
  namespace ve kota ayarları aynı olmalıdır.
- `rule-engine` istek metadatasını ve sınırlı istek/yanıt gövde örneklerini
  denetler. Modülün `rules_dir` ayarı kendi dizinine göredir.
  `max_inspect_bytes` 32 KiB ile 256 KiB arasında olmalıdır; alt sınır küçük
  gövde pencerelerinin binlerce RPC oluşturmasını önler.
  `rules.reload` yeni dosyaları doğruladıktan sonra etkin kuralları değiştirir.

`cargo build --release --bin waf-core --bin waf` modül gözeticisini ve HTTP
proxy’yi derler. Modüler çalıştırma için `waf` yürütülebilirini modül
dizininin üstüne Windows’ta `waf-modules.exe`, Linux’ta `waf-modules`
adıyla yerleştir. `modules/proxy.module.json` tanımını ve
`modules/proxy/config.default.yml` şablonunu dağıtıma ekle.
`waf --module proxy --waf-describe` proxy manifestini gösterir.

`waf-core -config core.yml -check` yürütülebilirleri ve bağımlılıkları inceler.
`-config-info` seçilen yapılandırma yollarını verir. `-init` eksik
yapılandırmaları harici şablonlardan oluşturur. `enabled`, `disabled` ve
`process` ayarları Go core biçimini kullanır. Üst dizindeki `waf-modules`
yürütülebilirine bağlı `.module.json` tanımları da kabul edilir.

Core, modülleri bağımlılık sırasıyla hazır duruma getirir. Bir modül
çıkarsa veya sağlık denetiminden geçemezse grubu ters sırayla kapatır ve
yapılandırmadaki sınır içinde yeniden başlatır. Örnek `config/core.default.yml`
Rust proxy’yi ve beş zorunlu koruma modülünü seçer. Proxy, gerekli RPC’lerden
biri başarısız olursa isteği upstream’e iletmez. Gövde akışı başladıktan sonra
denetim hata verirse upstream akışı kesilir. `/__waf/ready` bağımlılıkların
hazır olduğunu denetler. İsteğe bağlı `WAF_MODULE_ADMIN_TOKEN`,
`/__waf/modules` durum uç noktasını açar. Paylaşımlı sayaç kullanmak için
`redis` ayrıca etkinleştirilir.

Bağımsız bakım modu için `modules/maintenance.module.json` ile
`modules/maintenance/config.default.yml` dosyalarını dağıtıma ekle ve
`core.yml` içindeki `enabled` listesine `maintenance` ekle. Modül
aynı `waf-modules` yürütülebilirini kullanır. Bakım durumunu Redis ile
paylaşmak için `WAF_REDIS_URL` ayarlanır ve replikalarda aynı `state_key`
ve `version_key` kullanılır. Redis kesilirse modül son bilinen durumu korur.
Başlangıçta durum henüz okunamadıysa proxy `503` döndürür.
`pages_dir` mevcut bakım HTML dosyalarını gösterir; varsayılan `pages`
dizini modül/config dizinine göre çözülür. HTML kaynakları eksikse modül
başlamaz. Yerleşik proxy bakım ayarı ile
bağımsız bakım modülünden biri etkinleştirilir.

Tarayıcı doğrulaması için `modules/challenge.module.json` ile
`modules/challenge/config.default.yml` dosyalarını dağıtıma ekle ve
`core.yml` içindeki `enabled` listesine `challenge` ekle.
`pages_dir` ile mevcut challenge sayfasını göster ve en az 32 baytlık
`WAF_CHALLENGE_SECRET` ayarla. Redis modülü etkin olduğunda Rust challenge
replikaları nonce, risk, yetkilendirilmiş adresler ve site ayarlarını paylaşır.
`challenge-agear` etkin olduğunda challenge modülü karar ve gözlemleri onunla
RPC üzerinden paylaşır. Doğrulama çerezinin süresi `ttl_seconds` ile belirlenir.
Go ve Rust challenge servisleri farklı doğrulama tokenı biçimleri kullanır.

Rust uyarlamalı zorluk denetleyicisi için `modules/challenge-agear.module.json`
tanımını ve `modules/challenge-agear/config.default.yml` şablonunu dağıtıma ekle.
`core.yml` içindeki `enabled` listesine `challenge-agear` eklemek yeterlidir.
`postgres` etkin olduğunda modül, ziyaretçi geçmişini arka planda sayfalar
halinde yükler ve değişiklikleri replikalar arasında eşitler. PostgreSQL
bağlantısı yoksa kararlar bellekteki gözlemlerle sürer. Sonucu belirsiz bir
veritabanı yazımı tekrarlandığında yalnızca zaman damgaları ve etkinlik
aralığı bilgisi yeniden gönderilir. Bu, temiz istek sayacını çift artıştan
korur.

Modüler bot doğrulaması için `modules/crawler.module.json` ile
`modules/crawler/config.default.yml` dosyalarını dağıtıma ekle ve
`core.yml` içinde `crawler` modülünü etkinleştir. Proxy’nin `bots` bölümü
sahte crawler, AI crawler ve scraper politikasını seçer. DNS doğrulamasının
sonuçsuz kalması, engelleme kararından ayrı değerlendirilir. Doğrulama RPC’si
hata verirse proxy `503` döndürür. `crawler_timeout` varsayılan olarak en
az iki saniyedir. Özel DNS zaman aşımı ayarlanırsa proxy bütçesini buna göre
ayarla. Bakım ve challenge istisnaları herkese açık `GET` ve `HEAD`
istekleriyle sınırlıdır.

Modüler IP itibarı için `modules/reputation.module.json` ve
`modules/reputation/config.default.yml` dosyalarını dağıt ve `core.yml`
içinde `reputation` ile `postgres` modüllerini etkinleştir. Proxy ban
durumunu kural denetiminden önce sorgular. Bu sorgu başarısız olursa
`503` döndürür. Yerel Data API etkinse `/api/bans` aynı modül üzerinden
listeleme, ekleme ve kaldırma yapar. Otomatik ban taraması, PostgreSQL’de
eşik sayısına ulaşan ve en az iki farklı kuralla engellenmiş IP’leri kullanır.

Modüler IP paylaşımı için `modules/ip-share.module.json` ile
`modules/ip-share/config.default.yml` dosyalarını dağıt. `ip-share`
modülünde `WAF_SERVICE_API_KEY` tanımlandığında proxy, reputation
denetiminin ardından paylaşılan saldırgan listesini sorgular. `monitor`
yalnızca sayacı artırır, `block` 403 yanıtı verir. RPC erişilemezse istek
devam eder. Modül, PostgreSQL ve reputation servislerinden ban, olay ve
ziyaretçi verilerini isteğe bağlı alır ve raporları sıralı, kalıcı gruplar
halinde gönderir. `/api/ip-share` modül durumunu gösterir.
