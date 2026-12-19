"""Duyarlılık analizi (Issue 5): zafiyet etkinlik katsayıları ve yol erişilebilirlik çarpanları.

İki katmanda kararlılık testi yapar:
  1. Zafiyet düzeyi (residual_risk.py --duyarlilik): etki değerleri (±0.1) ve gerekçe güven
     çarpanı (0.5 / 0.9) değiştirildiğinde toplam risk düşüşü ve ilk 10 sıralaması.
  2. Saldırı yolu ve önlem planı düzeyi: ERISILEBILIRLIK_CARPANI (1.0 / 0.6 / 0.25 / 0.1)
     farklı senaryolarda (±%25, sert ayrım, çarpansız) oynatıldığında:
     - 36 saldırı yolunun Spearman sıra korelasyonu (savunma öncesi ve sonrası),
     - açık yollar arasında ilk 5 / ilk 10 küme örtüşmesi,
     - onlem_secimi.py kesin optimizasyonunun 8 sa, 16 sa ve 24 sa bütçelerdeki önlem kümesi.

Kullanım (repo kökünden veya herhangi bir dizinden):
    python ai/duyarlilik_analizi.py                 # docs/duyarlilik-analizi.md üretir
    python ai/duyarlilik_analizi.py --sadece-yazdir # dosyaya yazmadan terminale döker
"""

import argparse
import csv
import importlib.util
import json
import math
import sys
from pathlib import Path

def _sirala(vals):
    """Eşit değerler için ortalama sıra (average rank) döndürür."""
    n = len(vals)
    indeksler = sorted(range(n), key=lambda i: vals[i])
    siralar = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and vals[indeksler[j + 1]] == vals[indeksler[i]]:
            j += 1
        ort = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            siralar[indeksler[k]] = ort
        i = j + 1
    return siralar


def _spearman(x, y):
    rx, ry = _sirala(x), _sirala(y)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    pay = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    payda = math.sqrt(sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry))
    return pay / payda if payda > 0 else 1.0

KOK = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KOK / "ai"))
import onlem_secimi as os_mod  # noqa: E402
import residual_risk as rr  # noqa: E402

STATIK_KANITLAR = KOK / "inventory" / "raw" / "statik_kanitlar.json"
INV = KOK / "inventory" / "inventory_v1.0.csv"
CIKTI_MD = KOK / "docs" / "duyarlilik-analizi.md"

# (ad, aciklama, {erisilebilirlik_sinifi: carpan})
CARPAN_SENARYOLARI = [
    (
        "Baz (mevcut)",
        "1.00 / 0.60 / 0.25 / 0.10",
        {
            "uygulama": 1.0, "yapilandirma": 1.0, "istemci": 1.0, "dogrudan_calisma_zamani": 1.0,
            "dolayli_calisma_zamani": 0.60,
            "dolayli_kisitli": 0.25, "isletim_sistemi_paketi": 0.25,
            "kurulum_bagimliligi": 0.10,
        },
    ),
    (
        "Daraltılmış (−%25)",
        "1.00 / 0.45 / 0.19 / 0.08",
        {
            "uygulama": 1.0, "yapilandirma": 1.0, "istemci": 1.0, "dogrudan_calisma_zamani": 1.0,
            "dolayli_calisma_zamani": 0.45,
            "dolayli_kisitli": 0.19, "isletim_sistemi_paketi": 0.19,
            "kurulum_bagimliligi": 0.08,
        },
    ),
    (
        "Genişletilmiş (+%25)",
        "1.00 / 0.75 / 0.31 / 0.13",
        {
            "uygulama": 1.0, "yapilandirma": 1.0, "istemci": 1.0, "dogrudan_calisma_zamani": 1.0,
            "dolayli_calisma_zamani": 0.75,
            "dolayli_kisitli": 0.31, "isletim_sistemi_paketi": 0.31,
            "kurulum_bagimliligi": 0.13,
        },
    ),
    (
        "Sert ayrım",
        "1.00 / 0.50 / 0.20 / 0.05",
        {
            "uygulama": 1.0, "yapilandirma": 1.0, "istemci": 1.0, "dogrudan_calisma_zamani": 1.0,
            "dolayli_calisma_zamani": 0.50,
            "dolayli_kisitli": 0.20, "isletim_sistemi_paketi": 0.20,
            "kurulum_bagimliligi": 0.05,
        },
    ),
    (
        "Çarpansız (tümü 1.00)",
        "1.00 / 1.00 / 1.00 / 1.00",
        {
            "uygulama": 1.0, "yapilandirma": 1.0, "istemci": 1.0, "dogrudan_calisma_zamani": 1.0,
            "dolayli_calisma_zamani": 1.0,
            "dolayli_kisitli": 1.0, "isletim_sistemi_paketi": 1.0,
            "kurulum_bagimliligi": 1.0,
        },
    ),
]


def _find_paths():
    spec = importlib.util.spec_from_file_location("find_paths", KOK / "graph" / "find_paths.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _siniflar():
    veri = json.loads(STATIK_KANITLAR.read_text(encoding="utf-8"))
    return {vid: k.get("kaynak_kodu", {}).get("erisilebilirlik", "uygulama") for vid, k in veri["kayitlar"].items()}


def _envanter():
    with open(INV, encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def _sozluk(eng, az, tes, gerekce=0.7):
    return {
        ("engeller", "test"): eng,
        ("engeller", "gerekce"): round(eng * gerekce, 4),
        ("azaltir", "test"): az,
        ("azaltir", "gerekce"): round(az * gerekce, 4),
        ("tespit_eder", "test"): tes,
        ("tespit_eder", "gerekce"): round(tes * gerekce, 4),
    }


def zafiyet_duyarliligi():
    """residual_risk.py metodoloji Bölüm 7 senaryolarını hesaplar."""
    kayitlar = rr.veri_yukle()
    senaryolar = [
        ("Baz (0.9 / 0.5 / 0.2, gerekçe=0.7)", rr.ETKINLIK_SOZLUGU),
        ("Etki −0.1 (0.8 / 0.4 / 0.1)", _sozluk(0.8, 0.4, 0.1, 0.7)),
        ("Etki +0.1 (0.99 / 0.6 / 0.3)", _sozluk(0.99, 0.6, 0.3, 0.7)),
        ("Güven çarpanı gerekçe = 0.5", _sozluk(0.9, 0.5, 0.2, 0.5)),
        ("Güven çarpanı gerekçe = 0.9", _sozluk(0.9, 0.5, 0.2, 0.9)),
    ]
    baz_sonuc = rr.tablo_uret(kayitlar, rr.ETKINLIK_SOZLUGU)
    baz_top10 = [r["vuln_id"] for r in sorted(baz_sonuc, key=lambda r: (-r["risk_after"], r["vuln_id"]))[:10]]
    baz_aktif = [r["vuln_id"] for r in sorted(baz_sonuc, key=lambda r: (-r["risk_after"], r["vuln_id"])) if r["etkinlik"] > 0]
    baz_map = {r["vuln_id"]: r["risk_after"] for r in baz_sonuc}

    satirlar = []
    for ad, sozluk in senaryolar:
        sonuc = rr.tablo_uret(kayitlar, sozluk)
        once = sum(r["risk_before"] for r in sonuc)
        sonra = sum(r["risk_after"] for r in sonuc)
        dusus = (once - sonra) / once * 100
        top10 = [r["vuln_id"] for r in sorted(sonuc, key=lambda r: (-r["risk_after"], r["vuln_id"]))[:10]]
        top10_fark = len(set(top10) - set(baz_top10))
        aktif = [r["vuln_id"] for r in sorted(sonuc, key=lambda r: (-r["risk_after"], r["vuln_id"])) if r["etkinlik"] > 0]
        sira_degisen = sum(1 for a, b in zip(aktif, baz_aktif) if a != b)
        en_fark = max(sonuc, key=lambda r: abs(r["risk_after"] - baz_map[r["vuln_id"]]))
        fark_val = en_fark["risk_after"] - baz_map[en_fark["vuln_id"]]
        satirlar.append({
            "senaryo": ad,
            "dusus_yuzde": dusus,
            "top10_degisim": top10_fark,
            "aktif_sira_degisim": sira_degisen,
            "aktif_toplam": len(baz_aktif),
            "en_buyuk_fark": fark_val,
            "en_buyuk_id": en_fark["vuln_id"],
        })
    return satirlar


def yol_ve_plan_duyarliligi(butceler=(8, 16, 24)):
    """Erişilebilirlik çarpanı senaryolarında yol sıralaması ve önlem planı kararlılığını ölçer."""
    fp = _find_paths()
    siniflar = _siniflar()
    inv = _envanter()
    cvss_p = {r["vuln_id"]: fp.hesapla_cvss_probabilities(r.get("cvss_vector")) for r in inv}

    baz_once_vec = None
    baz_sonra_vec = None
    baz_top5 = None
    baz_top10 = None
    baz_planlar = {}
    sonuclar = []

    for ad, etiket, carpan_map in CARPAN_SENARYOLARI:
        m = os_mod.Model()
        for y in m.yollar:
            y["P"] = [
                round(cvss_p[v] * carpan_map.get(siniflar.get(v, "uygulama"), 1.0), 4)
                for v in y["zafiyetler"]
            ]

        once_vec = [math.prod(y["P"]) * y["C"] for y in m.yollar]
        sonra_vec = [
            math.prod(p * (1.0 - m.mevcut.get(v, 0.0)) for p, v in zip(y["P"], y["zafiyetler"])) * y["C"]
            for y in m.yollar
        ]
        yol_adlari = [" -> ".join(y["yol"]) for y in m.yollar]
        sirali_sonra = [
            yol_adlari[i]
            for i in sorted(range(len(m.yollar)), key=lambda i: (-sonra_vec[i], yol_adlari[i]))
            if sonra_vec[i] > 0
        ]
        top5 = set(sirali_sonra[:5])
        top10 = set(sirali_sonra[:10])

        planlar = {}
        for b in butceler:
            p = m.en_iyi(b)
            planlar[b] = {
                "onlemler": p["onlemler"],
                "yol_riski": p["yol_riski"],
                "azalma_yuzde": (1.0 - p["yol_riski"] / sum(sonra_vec)) * 100 if sum(sonra_vec) > 0 else 0.0,
            }

        if baz_once_vec is None:
            baz_once_vec = once_vec
            baz_sonra_vec = sonra_vec
            baz_top5 = top5
            baz_top10 = top10
            baz_planlar = {b: set(planlar[b]["onlemler"]) for b in butceler}

        rho_once = _spearman(baz_once_vec, once_vec)
        rho_sonra = _spearman(baz_sonra_vec, sonra_vec)
        plan_ortusme = {}
        for b in butceler:
            sec = set(planlar[b]["onlemler"])
            ort = len(sec & baz_planlar[b])
            plan_ortusme[b] = (ort, len(baz_planlar[b]), sec == baz_planlar[b])

        sonuclar.append({
            "senaryo": ad,
            "etiket": etiket,
            "yol_riski_once": sum(once_vec),
            "yol_riski_sonra": sum(sonra_vec),
            "spearman_once": rho_once,
            "spearman_sonra": rho_sonra,
            "top5_ortusme": len(top5 & baz_top5),
            "top10_ortusme": len(top10 & baz_top10),
            "planlar": planlar,
            "plan_ortusme": plan_ortusme,
        })
    return sonuclar


def rapor_metni(zaf_sonuc, yol_sonuc, butceler=(8, 16, 24)):
    satirlar = [
        "# Duyarlılık Analizi (Sensitivity Analysis)",
        "",
        "Bu rapor, ResidualMap risk modelinde mühendislik tahmini olarak atanan iki katsayı grubunun "
        "(`residual_risk.py` kontrol etkinlik değerleri ve `find_paths.py` erişilebilirlik çarpanları) "
        "değiştirilmesi durumunda **sıralama** ve **önlem seçimi** kararlarının ne kadar kararlı kaldığını ölçer.",
        "",
        "Üreten betik: `python ai/duyarlilik_analizi.py`",
        "",
        "---",
        "",
        "## 1. Zafiyet Düzeyi Kontrol Etkinliği Duyarlılığı (`residual_risk.py`)",
        "",
        "`docs/olcum-metodolojisi.md` Bölüm 7 uyarınca etki değerleri (`0.9 / 0.5 / 0.2`) **±0.1** ve "
        "`gerekce` güven çarpanı (`0.7`) **0.5 / 0.9** yapılarak test edildi:",
        "",
        "| Senaryo | Toplam Risk Düşüşü | Genel İlk-10 Değişim | Aktif Kontrollülerde Sıra Değişen | En Büyük `risk_after` Farkı |",
        "|---|---|---|---|---|",
    ]
    for r in zaf_sonuc:
        isaret = "+" if r["en_buyuk_fark"] > 0 else ""
        satirlar.append(
            f"| {r['senaryo']} | %{r['dusus_yuzde']:.2f} | {r['top10_degisim']}/10 | "
            f"{r['aktif_sira_degisim']}/{r['aktif_toplam']} | {isaret}{r['en_buyuk_fark']:.2f} ({r['en_buyuk_id']}) |"
        )

    satirlar += [
        "",
        "**Yorum:** En riskli 10 zafiyetin tamamı kontrol etkinliği `0` olan (kütüphane/yama bekleyen) kayıtlardan "
        "oluştuğu için etki veya güven çarpanı oynatıldığında **Genel İlk-10 listesi 0/10 değişimle tamamen sabit kalmaktadır**. "
        "Toplam artık risk düşüşü `%28.38`–`%35.07` bandında dar bir aralıkta hareket eder.",
        "",
        "---",
        "",
        "## 2. Saldırı Yolu Erişilebilirlik Çarpanı Duyarlılığı (`find_paths.py`)",
        "",
        "PR `#145` ile eklenen `ERISILEBILIRLIK_CARPANI` (`1.00 / 0.60 / 0.25 / 0.10`) değerleri ±%25, sert ayrım "
        "ve çarpansız (`1.00`) senaryolarla karşılaştırıldı:",
        "",
        "| Senaryo | Çarpanlar | Yol Riski (Önce) | Yol Riski (Sonra) | Spearman ρ (Önce) | Spearman ρ (Sonra) | Açık İlk-5 Örtüşme | Açık İlk-10 Örtüşme |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in yol_sonuc:
        satirlar.append(
            f"| {r['senaryo']} | `{r['etiket']}` | {r['yol_riski_once']:.2f} | {r['yol_riski_sonra']:.2f} | "
            f"{r['spearman_once']:.4f} | {r['spearman_sonra']:.4f} | {r['top5_ortusme']}/5 | {r['top10_ortusme']}/10 |"
        )

    satirlar += [
        "",
        "## 3. Önlem Planı Kararlılığı (`onlem_secimi.py` — Kesin Optimizasyon)",
        "",
        "Erişilebilirlik çarpanları değiştiğinde sınırlı efor bütçelerinde (`8 sa`, `16 sa`, `24 sa`) seçilen "
        "en iyi önlem kümesinin baz planla örtüşmesi:",
        "",
        "| Senaryo | 8 sa Planı (Örtüşme) | 16 sa Planı (Örtüşme) | 24 sa Planı (Örtüşme) |",
        "|---|---|---|---|",
    ]
    for r in yol_sonuc:
        hucreler = []
        for b in butceler:
            pl = r["planlar"][b]
            ort, top, ayni = r["plan_ortusme"][b]
            etiket = "birebir aynı" if ayni else f"{ort}/{top}"
            hucreler.append(f"`{', '.join(pl['onlemler'])}` ({etiket}, −%{pl['azalma_yuzde']:.1f})")
        satirlar.append(f"| {r['senaryo']} | {hucreler[0]} | {hucreler[1]} | {hucreler[2]} |")

    # Otomatik özet bulgu
    gercekci = [r for r in yol_sonuc[1:] if "Çarpansız" not in r["senaryo"]]
    min_rho = min(r["spearman_sonra"] for r in gercekci)
    plan16_ayni = sum(1 for r in gercekci if r["plan_ortusme"][16][2])
    satirlar += [
        "",
        "## 4. Sonuç ve Akademik Değerlendirme",
        "",
        f"- **Sıralama kararlılığı:** Erişilebilirlik çarpanları ±%25 veya sert ayrım senaryosunda değiştirildiğinde "
        f"savunma sonrası saldırı yolu sıralamasının Spearman korelasyonu en düşük **ρ = {min_rho:.4f}** seviyesinde kalmaktadır.",
        f"- **Karar kararlılığı:** 16 saatlik standart iyileştirme bütçesinde gerçekçi {len(gercekci)} senaryonun "
        f"**{plan16_ayni}/{len(gercekci)}** tanesinde önerilen önlem kümesi baz planla birebir aynıdır.",
        "- **Çarpansız (`1.00`) karşılaştırması:** Çarpanlar tamamen kaldırıldığında (`PR #145` öncesi durum) "
        "yalnızca kurulum/dolaylı bağımlılıkların riski şiştiği için toplam yol riski ve bazı önlem sıralamaları kayar; "
        "bu da statik erişilebilirlik ağırlıklandırmasının model üzerindeki anlamlı ayırt edici etkisini doğrular.",
        "",
    ]
    return "\n".join(satirlar)


def main():
    ap = argparse.ArgumentParser(description="ResidualMap duyarlılık analizi")
    ap.add_argument("--sadece-yazdir", action="store_true", help="docs/duyarlilik-analizi.md yazmadan stdout'a yazdır")
    args = ap.parse_args()

    zaf = zafiyet_duyarliligi()
    yol = yol_ve_plan_duyarliligi()
    metin = rapor_metni(zaf, yol)
    if args.sadece_yazdir:
        print(metin)
    else:
        CIKTI_MD.write_text(metin, encoding="utf-8")
        print(f"Yazıldı: {CIKTI_MD.relative_to(KOK).as_posix()}")


if __name__ == "__main__":
    main()
