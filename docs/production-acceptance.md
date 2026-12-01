# Üretim Kabul ve Kademeli Geçiş

Bu kontrol listesi kod/CI sonuçlarını canlı ortam kabulünden ayırır. Üretim trafiği ve servis bağımlılıkları bu depoda temsil edilmediği için aşağıdaki adımlar gerçek ortamda tamamlanmadan WAF üretime hazır sayılmaz.

## Kabul öncesi kayıt

Canary başlamadan önce aşağıdakileri servis sahibiyle belirleyip kaydedin:

- Temsili rotalar, yöntemler, içerik türleri ve anonimleştirilmiş istek/yanıt örnekleri.
- Beklenen normal trafik, tepe trafik ve eşzamanlı bağlantı profili.
- Go WAF veya mevcut koruma için başlangıç ölçümleri: 4xx/5xx, p50/p95/p99 gecikme, throughput, upstream hata oranı ve kural bazında block/monitor sayıları.
- Kabul edilebilir gecikme ve hata artışı eşikleri; yanlış pozitif için sıfır toleranslı kritik akışlar.
- Önceki imaj etiketi, yapılandırma yedeği ve çalışan geri dönüş yolu.

Eşikler site sahibi tarafından ölçümden önce belirlenir; ölçüm sonrasında başarılı görünmesi için değiştirilmez.

## Aşamalar

1. **Staging:** Üretimle aynı TLS sonlandırma, proxy zinciri, kurallar, Redis/PostgreSQL şeması ve DNS koşullarını kurun. Temiz kurulum ve migration'ı yedeklenmiş bir kopyada doğrulayın.
2. **Trafik gölgeleme:** Anonimleştirilmiş gerçek örnekleri ve sentetik saldırı vakalarını mevcut koruma ile Rust WAF'a karşı çalıştırın. Rust kararlarını önce monitor modunda inceleyin; hassas veri içeren ham kayıtları tutmayın.
3. **Canary:** Harici yük dengeleyicide düşük ve ölçülebilir bir trafik dilimini Rust WAF'a yönlendirin. `deploy/compose.yaml` içindeki yerel Nginx örneği ağırlıklı canary sağlamaz; bunu üretimde varmış gibi kabul etmeyin. Ayrı staging hostu veya mevcut edge/load balancer kuralını kullanın.
4. **Yük ve dayanıklılık:** Normal ve tepe profillerinde latency, hata, kapasite reddi ve upstream davranışını gözleyin. Test ortamında Redis, PostgreSQL ve DNS erişimini ayrı ayrı kesip readiness, istek kararı, alarm ve toparlanmayı kaydedin.
5. **Genişletme:** Her trafik artışından sonra önceden belirlenmiş gözlem süresini tamamlayın. Herhangi bir kabul eşiği aşılırsa trafiği artırmayın.

## İzlenecek sinyaller

- WAF ingress: `waf_ingress_responses_total`, `waf_ingress_request_duration_seconds`, `waf_ingress_active_requests`, `waf_ingress_active_connections` ve `waf_ingress_request_admission_rejected_total`.
- Upstream ve edge: 5xx, timeout, bağlantı hatası, gecikme yüzdelikleri ve gerçek kullanıcı işlem başarısı.
- Güvenlik kararı: kural/kategori bazında block ve monitor sayıları; özellikle canary örneklerindeki beklenmeyen block'lar.
- Bağımlılıklar: `/readyz`, kimlik doğrulamalı `/api/readyz`, PostgreSQL/Redis sağlık durumu ve DNS/GeoIP hata oranı.

Metrikler kullanıcı isteğinin son baytına kadar toplam süreyi tek başına kanıtlamaz; uygulama ve edge ölçümleriyle birlikte değerlendirin.

## Geri dönüş

1. Önceden kaydedilmiş eşik aşılırsa canary dilimini mevcut korumaya geri yönlendirin.
2. Önceki imaj etiketi ve ona ait yapılandırmayı birlikte geri yükleyin; yalnızca imajı değiştirip yeni şemayı veya kuralları bırakmayın.
3. WAF'ı atlayan bir yol gerekiyorsa yalnızca önceden tanımlanmış, erişimi kısıtlı acil geçişi kullanın; WAF portunu doğrudan internete açmayın.
4. Olay zamanını, son değişikliği, metrikleri ve örnek request ID'lerini kaydedin. Kök neden ve tekrar kabulü tamamlanana kadar Rust'a trafik vermeyin.

## Mevcut kanıt ve açık kabul

2026-12-01 tarihinde `c2a816d` commit'i yerel Docker 27.5.1 üzerinde dağıtım örneğiyle çalıştırıldı. Geçici image manifest digest'i `sha256:61677a46b147edbbea220f7fe3b193e9cc1eb54292e89d8b7a91c4a3da292979` idi. İki WAF replika, Redis, PostgreSQL ve Nginx sağlıklı başladı; ingress üzerinden normal GET `200` döndü. Alternatif namespace prefix'li XInclude `403`, izinli hostta standart dışı port, URL userinfo ve izin dışı host içeren Next.js görsel hedefleri `403` aldı. Sıradan XML isteği engellenmeden upstream'e ulaştı ve upstream `404` döndürdü. Geçici container'lar, ağ, veri volume'leri ve image kaldırıldı.

`1e59738` readiness değişikliği ayrıca Docker 29.9.2 üzerinde tek WAF, Redis ve PostgreSQL ile gözlendi. `challenge.enabled` ve kimlik doğrulamalı Data API açıkken normal durumda `/api/readyz` `ready=true`, `challenge=ok` ve `rate_limit=ok` döndürdü. Redis durdurulduğunda `ready=false`, `challenge=unavailable`, `rate_limit=unavailable` ve `redis=degraded` oldu; Redis yeniden başlatılınca readiness tekrar hazır duruma geldi. Bu denemede geçici challenge HTML şablonu kullanıldı; container'lar, ağ, volume'ler ve geçici dosyalar temizlendi.

`af97699` için Docker 27.5.1 üzerinde güncel imaj yeniden derlenip geçici upstream, Redis, PostgreSQL, WAF ve Nginx ingress ile çalıştırıldı. HTTP/1.1 `Connection: keep-alive,,close` isteği WAF listener'ından `400` aldı; geçerli GET doğrudan WAF ve Nginx ingress üzerinden `200` aldı. Bozuk başlık ingress'in önünde Nginx tarafından normalleştirildiğinden bu özel kontrol doğrudan WAF listener'ına gönderildi. Test projesinin container, ağ, volume, imaj ve geçici config/env dosyaları temizlendi.

İki replika, Redis ve PostgreSQL kesinti/toparlanması, erişilemeyen DNS resolver altında crawler kararının fail-open olmadan normal WAF denetimlerine devam etmesi ve kontrollü sentetik yük CI'de de doğrulanıyor. Yerel smoke ve CI kanıtları gerçek trafik, tepe yük/latency, üretimdeki bağımlılık kesintisi/gecikmesi, yanlış pozitif kabulü veya üretim geri dönüş provasının yerine geçmez. Kabul eşiklerini ölçümden önce belirleyip sonuçları, imaj digest'ini ve eşiklere göre kararı bu belgeye veya sürüm kayıtlarına ekleyin.
