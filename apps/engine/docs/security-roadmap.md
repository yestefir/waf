# Webxtra WAF Güvenlik ve Üretim Yol Haritası

Webxtra, web uygulamalarını genel saldırılara karşı güvenilir biçimde korumayı hedefler. İşler gerçek güvenlik etkisine, ölçülebilir kanıta ve güvenli geri dönüşe göre önceliklendirilir.

## Açık işler

1. **Canlı trafik ve yanlış pozitif kabulü**
   - Anonimleştirilmiş gerçek istek/yanıt örneklerini monitor kipinde çalıştır.
   - Kritik rotalar için yanlış pozitif toleransını ve gecikme/hata eşiklerini ölçümden önce belirle.
   - Block kararlarını, p50/p95/p99 gecikmeyi, throughput’u ve upstream hatalarını kaydet.

2. **Bağımlılık kesintisi ve çoklu replika**
   - Redis, PostgreSQL, DNS/GeoIP ve modül RPC kesintilerinde readiness’i ve istek kararlarını doğrula.
   - Rate limit, challenge, bakım durumu ve replay korumasının replika geçişlerinde tutarlı kaldığını ölç.
   - Yeniden başlatma, veri migrasyonu ve geri yükleme adımlarını yedek üzerinde dene.

3. **Dağıtım ve operasyon kabulü**
   - Compose ile temiz kurulum, secret saklama, Console açık/kapalı akışı ve yalnız WAF üzerinden erişimi doğrula.
   - Alarm, metrik ve logların olay incelemesine yettiğini kontrol et.
   - Canary ve rollback provasını önceden belirlenmiş eşiklerle tamamla.

4. **Güvenlik kapsamını kanıta göre geliştirme**
   - Canlı örneklerde görülen koruma boşluklarını ve bypass vakalarını sırala.
   - Yeni kuralları önce monitor kipinde değerlendir; block kipine geçişi yanlış pozitif ölçümüne bağla.
   - Bellek, gövde boyutu, eşzamanlılık ve zaman sınırlarının tepe yükte korunmasını doğrula.

## Mevcut kabul durumu

Derleme, CI ve yerel smoke kontrolleri canlı trafik kabulünün yerine geçmez. Üretim kullanımı için trafik örnekleri, eşikler, bağımlılık kesintisi sonuçları ve rollback kanıtı tamamlanmalıdır. Adımlar ve kayıt alanları [üretim kabul kontrol listesinde](production-acceptance.md) tutulur.
