# Duyarlılık Analizi (Sensitivity Analysis)

Bu rapor, ResidualMap risk modelinde mühendislik tahmini olarak atanan iki katsayı grubunun (`residual_risk.py` kontrol etkinlik değerleri ve `find_paths.py` erişilebilirlik çarpanları) değiştirilmesi durumunda **sıralama** ve **önlem seçimi** kararlarının ne kadar kararlı kaldığını ölçer.

Üreten betik: `python ai/duyarlilik_analizi.py`

---

## 1. Zafiyet Düzeyi Kontrol Etkinliği Duyarlılığı (`residual_risk.py`)

`docs/olcum-metodolojisi.md` Bölüm 7 uyarınca etki değerleri (`0.9 / 0.5 / 0.2`) **±0.1** ve `gerekce` güven çarpanı (`0.7`) **0.5 / 0.9** yapılarak test edildi:

| Senaryo | Toplam Risk Düşüşü | Genel İlk-10 Değişim | Aktif Kontrollülerde Sıra Değişen | En Büyük `risk_after` Farkı |
|---|---|---|---|---|
| Baz (0.9 / 0.5 / 0.2, gerekçe=0.7) | %32.03 | 0/10 | 0/16 | 0.00 (V001) |
| Etki −0.1 (0.8 / 0.4 / 0.1) | %28.38 | 0/10 | 7/16 | +1.11 (V015) |
| Etki +0.1 (0.99 / 0.6 / 0.3) | %35.07 | 0/10 | 3/16 | -0.95 (V015) |
| Güven çarpanı gerekçe = 0.5 | %31.91 | 0/10 | 0/16 | +0.28 (V004) |
| Güven çarpanı gerekçe = 0.9 | %32.15 | 0/10 | 0/16 | -0.28 (V004) |

**Yorum:** En riskli 10 zafiyetin tamamı kontrol etkinliği `0` olan (kütüphane/yama bekleyen) kayıtlardan oluştuğu için etki veya güven çarpanı oynatıldığında **Genel İlk-10 listesi 0/10 değişimle tamamen sabit kalmaktadır**. Toplam artık risk düşüşü `%28.38`–`%35.07` bandında dar bir aralıkta hareket eder.

---

## 2. Saldırı Yolu Erişilebilirlik Çarpanı Duyarlılığı (`find_paths.py`)

PR `#145` ile eklenen `ERISILEBILIRLIK_CARPANI` (`1.00 / 0.60 / 0.25 / 0.10`) değerleri ±%25, sert ayrım ve çarpansız (`1.00`) senaryolarla karşılaştırıldı:

| Senaryo | Çarpanlar | Yol Riski (Önce) | Yol Riski (Sonra) | Spearman ρ (Önce) | Spearman ρ (Sonra) | Açık İlk-5 Örtüşme | Açık İlk-10 Örtüşme |
|---|---|---|---|---|---|---|---|
| Baz (mevcut) | `1.00 / 0.60 / 0.25 / 0.10` | 186.29 | 101.44 | 1.0000 | 1.0000 | 5/5 | 10/10 |
| Daraltılmış (−%25) | `1.00 / 0.45 / 0.19 / 0.08` | 176.29 | 92.88 | 0.9174 | 0.9810 | 2/5 | 10/10 |
| Genişletilmiş (+%25) | `1.00 / 0.75 / 0.31 / 0.13` | 196.36 | 110.07 | 0.9780 | 0.9986 | 5/5 | 10/10 |
| Sert ayrım | `1.00 / 0.50 / 0.20 / 0.05` | 178.96 | 95.08 | 0.9312 | 0.9788 | 2/5 | 10/10 |
| Çarpansız (tümü 1.00) | `1.00 / 1.00 / 1.00 / 1.00` | 242.23 | 153.55 | 0.5048 | 0.8604 | 4/5 | 5/10 |

## 3. Önlem Planı Kararlılığı (`onlem_secimi.py` — Kesin Optimizasyon)

Erişilebilirlik çarpanları değiştiğinde sınırlı efor bütçelerinde (`8 sa`, `16 sa`, `24 sa`) seçilen en iyi önlem kümesinin baz planla örtüşmesi:

| Senaryo | 8 sa Planı (Örtüşme) | 16 sa Planı (Örtüşme) | 24 sa Planı (Örtüşme) |
|---|---|---|---|
| Baz (mevcut) | `Y04, Y09, K02, K04, K05` (birebir aynı, −%20.3) | `Y02, Y04, Y09, K01, K02, K04, K05` (birebir aynı, −%31.3) | `Y02, Y03, Y04, Y05, Y09, Y10, K01, K02, K04, K05` (birebir aynı, −%39.8) |
| Daraltılmış (−%25) | `K01, K02, K04, K05` (3/5, −%21.4) | `Y02, Y04, Y09, K01, K02, K04, K05` (birebir aynı, −%32.0) | `Y01, Y02, Y04, Y09, K01, K02, K04, K05` (7/10, −%41.0) |
| Genişletilmiş (+%25) | `Y04, Y09, K02, K04, K05` (birebir aynı, −%19.5) | `Y03, Y04, Y05, Y09, K01, K02, K04` (5/7, −%30.7) | `Y02, Y03, Y04, Y05, Y09, Y10, K01, K02, K04, K05` (birebir aynı, −%40.4) |
| Sert ayrım | `Y04, Y09, K02, K04, K05` (birebir aynı, −%21.0) | `Y02, Y04, Y09, K01, K02, K04, K05` (birebir aynı, −%31.9) | `Y01, Y02, Y04, Y09, K01, K02, K04, K05` (7/10, −%40.8) |
| Çarpansız (tümü 1.00) | `Y04, Y10, K02, K04` (3/5, −%19.8) | `Y04, Y05, Y06, Y07, Y10, K02, K04` (3/7, −%33.5) | `Y02, Y04, Y05, Y06, Y07, Y10, K01, K02, K04` (7/10, −%43.4) |

## 4. Sonuç ve Akademik Değerlendirme

- **Sıralama kararlılığı:** Erişilebilirlik çarpanları ±%25 veya sert ayrım senaryosunda değiştirildiğinde savunma sonrası saldırı yolu sıralamasının Spearman korelasyonu en düşük **ρ = 0.9788** seviyesinde kalmaktadır.
- **Karar kararlılığı:** 16 saatlik standart iyileştirme bütçesinde gerçekçi 3 senaryonun **2/3** tanesinde önerilen önlem kümesi baz planla birebir aynıdır.
- **Çarpansız (`1.00`) karşılaştırması:** Çarpanlar tamamen kaldırıldığında (`PR #145` öncesi durum) yalnızca kurulum/dolaylı bağımlılıkların riski şiştiği için toplam yol riski ve bazı önlem sıralamaları kayar; bu da statik erişilebilirlik ağırlıklandırmasının model üzerindeki anlamlı ayırt edici etkisini doğrular.
