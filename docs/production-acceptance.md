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

İki replika, Redis ve PostgreSQL kesinti/toparlanması, erişilemeyen DNS resolver altında crawler kararının fail-open olmadan normal WAF denetimlerine devam etmesi ve kontrollü sentetik yük CI'de doğrulanıyor. Bu kanıt gerçek trafik, üretimdeki bağımlılık kesintisi/gecikmesi, yanlış pozitif kabulü veya üretim geri dönüş provasının yerine geçmez. Sonuçları, imaj digest'ini ve kabul eşiklerine göre kararı bu belgeye veya sürüm kayıtlarına ekleyin.
