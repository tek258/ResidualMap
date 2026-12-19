# Canlı sömürü gösterimi (#140)

Hocanın final sunumu geri bildirimi (madde 1): seçilen bir zafiyet lab'da gerçekten sömürülsün, sonra savunma açıkken aynı saldırının engellendiği gösterilsin.

- **Betik:** `defense/canli-somuru.py` (yalnızca standart kütüphane)
- **API:** `app/server/somuru.py` (betiği `app/pipeline/canli_somuru.py` üzerinden `--json` ile çağırır); uç noktalar aşağıda.
- **Ekran:** Savunma sekmesi, "Canlı sömürü gösterimi" bölümü (`app/web/src/bilesenler/CanliSomuru.tsx`)
- **Zafiyet:** V001, giriş formunda SQL enjeksiyonu (Juice Shop eğitim challenge'ı "Login Admin")
- **Savunma:** sanal yama SY-7 (kural 10160, e-posta alanında tek tırnak) ve CRS 942100 (`inventory/control_mapping.csv`, V001 satırı)

## Akış

| Faz | WAF modu | Saldırı (`' OR 1=1--`) | Kontrol (yanlış şifre) | IDS (sid 9000004) |
|---|---|---|---|---|
| 1. Savunmasız | `DetectionOnly` (gözlem) | 200, admin token (`admin@juice-sh.op`, rol `admin`) | 401 | ön ve arka bacakta alarm |
| 2. Savunmalı | `On` (engelleme) | 403 | 401 | yalnızca ön bacakta alarm |

Kontrol isteği iki modda da 401 alıyor: WAF normal girişi engellemiyor. Savunmalı modda arka bacakta (WAF → Juice Shop, 172.30.2.0/24) alarm olmaması saldırının uygulamaya hiç ulaşmadığını ikinci bir kaynaktan gösteriyor.

## WAF modu nasıl değişiyor

WAF konteyneri yeniden oluşturulmuyor ve yeniden başlatılmıyor. Konteynerin içinde, imajın `MODSEC_RULE_ENGINE` ortam değişkeninden ürettiği ayar dosyasındaki (`/etc/modsecurity.d/*override*`) `SecRuleEngine` satırı değiştiriliyor, ardından `nginx -t && nginx -s reload` çalışıyor.

**Neden:** Suricata, WAF'ın ağ arayüzlerini dinlemek için `network_mode: service:waf` ile WAF konteynerinin ağını paylaşıyor. WAF konteyneri `docker compose up` ile yeniden oluşturulsaydı Suricata'nın ağı kopardı ve IDS alarmları kesilirdi. `reload` ağa dokunmuyor. Betik bunu Suricata'nın başlama zamanını gösterimden önce ve sonra karşılaştırarak denetliyor.

**Güvenlik ağı:**
- Betik hangi noktada durursa dursun (hata, Ctrl+C) `finally` bloğunda WAF'ı `On`'a geri alıyor ve geri alındığını dosyadan okuyarak doğruluyor.
- Geri alınamazsa çıkış kodu 2 oluyor, API sonucunda `waf_geri_alinamadi: true` geliyor (ön yüz kırmızı uyarı göstermeli). Elle düzeltme: `docker restart waf-nginx` (ayar compose'daki `On`'dan yeniden üretilir), ardından `docker restart lab-suricata`.
- Giriş uç noktası hız sınırındaysa (429, `test-waf.sh`'tan sonraki ~2 dk) betik WAF moduna hiç dokunmadan duruyor.
- Hedef yalnızca `http://localhost` / `127.0.0.1` olabiliyor; başka adres reddediliyor. Mod değişimi yalnızca bu lab profiline özgü, compose dosyasına ya da üretim ayarına yansımıyor.

## Çalıştırma

```powershell
cd defense
docker compose --profile siem up -d
python canli-somuru.py --kayit      # çıktı: inventory/raw/after_controls/canli-somuru.log
bash test-waf.sh                    # Git Bash: 0 beklenmeyen sonuç (WAF On'a dönmüş olmalı)
```

Çıkış kodu: 0 hepsi beklenen sonuçta, 1 bir kontrol tutmadı, 2 WAF engelleme moduna geri alınamadı.

## API (ön yüz için)

| Uç nokta | Ne yapar |
|---|---|
| `GET /api/savunma/somuru` | `{zafiyet, sonuc, calisma}`. `sonuc` son gösterim (hiç yapılmadıysa `null`; `runs/_genel/canli_somuru.json`'dan, sunucu yeniden başlasa da kalır). `calisma` süren ya da son iş (`/api/isler` biçimi) |
| `POST /api/savunma/somuru/calistir` | Gösterimi arka planda başlatır (~15 sn), `{mesaj, is: "canli-somuru"}`. Lab kapalıysa, gösterim ya da savunma testi zaten sürüyorsa **409** ve `detail`'de neden |
| `GET /api/isler/canli-somuru` | İlerleme. `durum`: `calisiyor` / `bitti` / `hata`; bitince `sonuc` alanında aynı sonuç |

Gösterim ile savunma testi (`POST /api/savunma/calistir`) aynı anda çalışmaz; ikisi de lab'a istek gönderiyor ve gösterim WAF modunu değiştiriyor. Savunma testinden sonra giriş uç noktası ~2 dk 429 aldığı için gösterim testten **önce** çalıştırılmalı; aksi halde `ok: false` ve bunu söyleyen bir `mesaj` döner (WAF'a dokunulmaz).

`sonuc` alanları:

| Alan | Anlamı |
|---|---|
| `ok`, `mesaj`, `zaman`, `sure_sn` | Genel sonuç ve bir cümlelik özet |
| `fazlar[]` | İki kart: `id` (`savunmasiz` / `savunmali`), `ad`, `alt`, `waf_modu`, `saldiri_http`, `kontrol_http`, `sonuc` (`admin oturumu alındı` / `engellendi` / `HTTP …`), `oturum` (`{email, rol, token_kisa}` ya da `null`), `ids` (`{on, arka}` alarm sayısı ya da `null`) |
| `kontroller[]` | `{ad, durum, detay}`; `durum`: `ok` / `hata` / `uyari` (uyarı: IDS alarm sayıları gibi zorunlu olmayan kontroller) |
| `waf_geri_alinamadi` | `true` ise WAF gözlem modunda kalmış olabilir: kırmızı uyarı ve `docker restart waf-nginx` önerisi |
| `ilk_waf_modu`, `son_waf_modu`, `hedef` | Bilgi |
| `cikti` | Betiğin metin çıktısı (ayrıntı paneli için) |

Testler: `python -m pytest app/server/test_api.py` (gösterim testleri lab gerektirmez, betik taklit edilir).

## Kabul ölçütleri (#140)

| Ölçüt | Nasıl doğrulanıyor |
|---|---|
| Savunma kapalıyken saldırı başarılı (admin token/oturum kanıtı) | Kontrol "Savunmasız: saldırı admin oturumu aldı": HTTP 200, token çözülünce rol `admin` |
| Savunma açıkken aynı saldırı engelleniyor (403) | Kontrol "Savunmalı: aynı saldırı engellendi" |
| Demo sonunda WAF engelleme modunda (`On`) | Kontrol "WAF sonunda engelleme modunda" (dosyadan okunur) |
| Suricata demo boyunca ve sonrasında çalışıyor | Kontrol "Suricata kesintisiz çalıştı" (başlama zamanı değişmedi) ve iki fazda da IDS alarmı |
| `defense/test-waf.sh` 0 beklenmeyen sonuç | Gösterimden sonra testi çalıştır (Savunma sekmesi "Testi çalıştır" ya da `bash test-waf.sh`) |
| Sunumda canlı çalıştırma ya da yedek kayıt/ekran görüntüsü | Savunma sekmesi, "Sömürüyü çalıştır"; yedek olarak `python defense/canli-somuru.py --kayit` çıktısı ve ekran kaydı |
