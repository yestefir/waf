# O3 WAF

<p align="center">
  <img src="apps/console/public/brand/o3-orbit.svg" alt="O3 WAF" width="360">
</p>

O3, web uygulamalarını koruyan Rust tabanlı bir WAF projesidir. Motor ve teknik
belgeler [`apps/engine`](apps/engine), Vue/Nuxt yönetim konsolu
[`apps/console`](apps/console) altındadır.

## Logo seçenekleri

O3 Orbit ana logodur. Shield ve Gateway alternatif tasarım konseptleridir.

| Orbit · Ana logo | Shield | Gateway |
| --- | --- | --- |
| <img src="apps/console/public/brand/o3-orbit.svg" alt="O3 Orbit" width="240"> | <img src="apps/console/public/brand/o3-shield.svg" alt="O3 Shield" width="240"> | <img src="apps/console/public/brand/o3-gateway.svg" alt="O3 Gateway" width="240"> |

## Docker Compose ile kurulum

Docker ve Docker Compose kurulu sistemlerde depoyu indirin, ardından platformunuza
uygun tek komutu çalıştırın:

```powershell
.\scripts\up.ps1
```

```sh
./scripts/up.sh
```

İlk çalıştırmada Access Key, Secret Key ve konsol oturum anahtarı güvenli
rastgele değerlerle üretilir ve git dışında tutulan `.env` dosyasına yazılır.
Sonraki çalıştırmalarda aynı anahtarlar kullanılır. Konsola giriş için
`WAF_ACCESS_KEY` ve `WAF_SECRET_KEY` değerlerini `.env` dosyasından alın.

- Konsol: `http://console.localhost:8080` (WAF üzerinden; ayrı port açılmaz)
- WAF HTTP: `http://localhost:8080`
- Backend hedefi: `.env` içindeki `WAF_UPSTREAM_URL` (varsayılan
  `http://host.docker.internal:3000`)

Varsayılan portlar yalnızca loopback üzerinde açılır. WAF yönetim API’si
`127.0.0.1:9090` üzerinde kalır; Compose konsolunu WAF ile aynı network
namespace’inde çalıştırır ve Console host adı üzerinden WAF’a proxy’ler. Console
varsayılan olarak açıktır; kapatmak için `.env` içinde `console_enabled=false`
yapıp kurulum script’ini yeniden çalıştırın. Sunucuya dışarıdan
trafik kabul edecekseniz `.env` içindeki `WAF_BIND` değerini
bilinçli olarak değiştirin ve ağ güvenlik duvarınızı buna göre yapılandırın.

Geliştirme ve çalıştırma talimatları için [engine README'sine](apps/engine/README.md)
bakın. GitHub Actions iş akışları GitHub gereği repo kökündeki `.github/`
dizininde kalır.

## Lisans

WAF, kişisel, eğitim, araştırma ve değerlendirme gibi ticari olmayan
kullanımlar için ücretsizdir. Kurum içi üretim kullanımı, müşterilere hizmet
sunma, ürüne dahil etme ve gelir getiren diğer kullanımlar için önceden yazılı
izin gerekir. Ayrıntılar için [LICENSE](LICENSE) dosyasına bakın. Depodaki
üçüncü taraf bileşenler kendi lisanslarına tabidir. Ticari izin için GitHub'daki
depo sahibiyle iletişime geçin. Bu ticari kullanım kısıtı nedeniyle proje OSI
tanımına göre açık kaynak lisanslı değildir.
