"""Önlem planı: 2 senaryolu karşılaştırma + SİPER-AI bakım süresi ve hizmet sürekliliği kısıtları.

1. Uyguladığımız savunma mimarisi (koda dokunmadan):
   WAF, sanal yamalar, IDS, IAM ve ağ segmentasyonunun kontrolsüz başlangıç durumuna göre
   kapattığı yol ve zafiyet riski, her savunma katmanının tekil katkısı.
2. Koda müdahale edilseydi (uygulama kodu + bağımlılık/yapılandırma güncellemeleri):
   Mevcut dış savunmanın üzerine katalogdaki kaynak kodu düzeltmeleri (K01-K04) ve bağımlılık /
   yapılandırma önlemleri (Y01-Y10, K05 ve yeni taramalardaki otomatik yamalar) eklendiğinde,
   bakım süresi bütçesi (8 / 16 / 24 saat / Tümü) ve hizmet sürekliliği (kesintisiz) kısıtları
   altında kalan yol riskini en çok azaltan en iyi önlem bileşimi.
"""

import csv
import itertools
import sys
from functools import lru_cache

from config import REPO_ROOT

from .etiketler import KESINTI, KONTROL_ADI, ONLEM_TURU, zorluk

GUVEN = "gerekce"                          # plan aşaması: etkinlik gerekçeye dayalı
GUVEN_TEST = "test"                        # uygulanıp testle doğrulandığında beklenen etki
KESIN_SINIR = 16
BUTCELER = [8, 16, 24, None]               # saat cinsinden bakım süresi kısıtları (None = sınırsız / tümü)
MAPPING_YOLU = REPO_ROOT / "inventory" / "control_mapping.csv"
KONTROL_SUTUNLARI = ("sanal_yama", "waf", "iam", "ids", "segmentasyon")
KONTROL_ACIKLAMA = {
    "sanal_yama": "ModSecurity zafiyete özel kurallar (SY-1..SY-7)",
    "waf": "OWASP CRS genel kuralları, Nginx güvenlik başlıkları ve hız sınırı",
    "iam": "Keycloak + oauth2-proxy kimlik doğrulama ve rol denetimi (/ftp, /metrics)",
    "ids": "Suricata ET Open + yerel imzalar (tespit ve alarm)",
    "segmentasyon": "İki katmanlı Docker ağı (backend internal: true, dış çıkış kapalı)",
}


def _risk(k, secim, onbellek):
    anahtar = frozenset(secim)
    if anahtar not in onbellek:
        onbellek[anahtar] = k.m.senaryo(list(secim), GUVEN)["yol_riski"]
    return onbellek[anahtar]


@lru_cache(maxsize=8)
def _butun_bilesimler(k):
    ids = [o["onlem_id"] for o in k.yol_onlemleri]
    efor = {o["onlem_id"]: float(o["efor_saat"]) for o in k.yol_onlemleri}
    return {
        frozenset(alt): (k.m.senaryo(list(alt), GUVEN)["yol_riski"], sum(efor[i] for i in alt))
        for n in range(len(ids) + 1)
        for alt in itertools.combinations(ids, n)
    }


def _sirala(k, secim, onbellek):
    """Kalanlar içinden her adımda yol riskini en çok düşüren önlemi seçerek sıralar."""
    kalan, sira = list(secim), []
    efor = {o["onlem_id"]: float(o["efor_saat"]) for o in k.m.katalog}
    while kalan:
        en_iyi = min(kalan, key=lambda i: (_risk(k, sira + [i], onbellek), efor[i], i))
        sira.append(en_iyi)
        kalan.remove(en_iyi)
    return sira


def _acgozlu_butce(k, adaylar, butce, onbellek):
    """Aday sayısı KESIN_SINIR üstündeyken bütçe içinde saat başına en çok risk düşüren alt küme."""
    if butce is None:
        return list(adaylar)
    efor = {o["onlem_id"]: float(o["efor_saat"]) for o in k.m.katalog}
    secim, harcanan = [], 0.0
    risk = _risk(k, [], onbellek)
    kalan = list(adaylar)
    while kalan:
        sigabilen = [i for i in kalan if harcanan + efor[i] <= butce + 1e-9]
        if not sigabilen:
            break
        en_iyi = max(
            sigabilen,
            key=lambda i: ((risk - _risk(k, secim + [i], onbellek)) / max(efor[i], 0.5), -efor[i], i),
        )
        yeni = _risk(k, secim + [en_iyi], onbellek)
        if yeni >= risk - 1e-12:
            break
        secim.append(en_iyi)
        harcanan += efor[en_iyi]
        kalan.remove(en_iyi)
        risk = yeni
    return secim


def _savunma_katmanlari(k):
    """Uygulanan her savunma katmanının tekil (marjinal) yol ve zafiyet riski katkısı."""
    ai_dir = str(REPO_ROOT / "ai")
    if ai_dir not in sys.path:
        sys.path.insert(0, ai_dir)
    import residual_risk as rr

    m = k.m
    taban = m.degerlendir(m.mevcut)
    if not MAPPING_YOLU.exists():
        return []
    with open(MAPPING_YOLU, encoding="utf-8-sig") as f:
        esleme = {r["vuln_id"]: r for r in csv.DictReader(f)}

    katmanlar = []
    for sutun in KONTROL_SUTUNLARI:
        etkilenen = []
        yokken = dict(m.mevcut)
        for vid in m.risk_before:
            row = esleme.get(vid)
            if not row:
                continue
            etki = (row.get(sutun) or "").strip()
            if etki and etki not in rr.ETKISIZ_DEGERLER:
                etkilenen.append(vid)
                diger = {c: row.get(c, "etkisiz") for c in KONTROL_SUTUNLARI if c != sutun}
                diger["yama"] = row.get("yama", "uygulanmadi")
                yokken[vid] = rr.toplam_etkinlik_hesapla(diger, row.get("dayanak", "varsayim"), vuln_id=vid)[0]
        if not etkilenen:
            continue
        sens = m.degerlendir(yokken)
        katmanlar.append({
            "id": sutun,
            "ad": KONTROL_ADI.get(sutun, sutun),
            "aciklama": KONTROL_ACIKLAMA.get(sutun, ""),
            "yol_katki": round(max(0.0, sens["yol_riski"] - taban["yol_riski"]), 2),
            "zafiyet_katki": round(max(0.0, sens["zafiyet_riski"] - taban["zafiyet_riski"]), 2),
            "zafiyet_sayisi": len(etkilenen),
            "zafiyetler": sorted(etkilenen),
        })
    katmanlar.sort(key=lambda x: (-x["yol_katki"], -x["zafiyet_katki"], x["ad"]))
    return katmanlar


def _senaryo_detay(k, secim, butce, T0, T, taban, onbellek):
    m = k.m
    efor = {o["onlem_id"]: float(o["efor_saat"]) for o in m.katalog}
    tur_map = {o["onlem_id"]: o["tur"] for o in m.katalog}
    sira = _sirala(k, secim, onbellek)
    adimlar = []
    for i in range(1, len(sira) + 1):
        s = m.senaryo(sira[:i], GUVEN)
        adimlar.append({
            "onlem": sira[i - 1],
            "yol_riski": round(s["yol_riski"], 2),
            "acik": s["yol_durum"].get("acik", 0),
            "zayifladi": s["yol_durum"].get("zayifladi", 0),
            "kesildi": s["yol_durum"].get("kesildi", 0),
        })

    son_gerekce = m.senaryo(sira, GUVEN)
    son_test = m.senaryo(sira, GUVEN_TEST)

    kod_idler = [i for i in sira if tur_map.get(i) == "kod"]
    bag_idler = [i for i in sira if tur_map.get(i) != "kod"]

    def _grup_ozeti(gid, ad, alt, idler):
        sg = m.senaryo(idler, GUVEN)
        st = m.senaryo(idler, GUVEN_TEST)
        return {
            "id": gid,
            "ad": ad,
            "alt": alt,
            "onlemler": idler,
            "efor_saat": sum(efor[i] for i in idler),
            "yol_riski_dusus": round(max(0.0, T - sg["yol_riski"]), 2),
            "test_yol_riski_dusus": round(max(0.0, T - st["yol_riski"]), 2),
            "test_kesilen_yol": max(0, st["yol_durum"].get("kesildi", 0) - taban["yol_durum"].get("kesildi", 0)),
        }

    gruplar = [
        _grup_ozeti(
            "kod",
            "Uygulama kaynak kodu düzeltmeleri",
            "WAF ve ağ katmanının ayırt edemediği iş mantığı (IDOR), istemci tarafı DOM XSS, gömülü kimlik ve sıfırlama akışı düzeltmeleri",
            kod_idler,
        ),
        _grup_ozeti(
            "bagimlilik",
            "Bağımlılık, taban imaj ve yapılandırma güncellemeleri",
            "package.json / taban imaj paket yükseltmeleri ve parola politikası yapılandırması",
            bag_idler,
        ),
    ]

    return {
        "butce_saat": butce,
        "efor_saat": sum(efor[i] for i in sira),
        "onlem_sayisi": len(sira),
        "yol_riski": round(son_gerekce["yol_riski"], 2),
        "zafiyet_riski": round(son_gerekce["zafiyet_riski"], 2),
        "azalma_yuzde": round((1 - son_gerekce["yol_riski"] / T) * 100, 1) if T else 0.0,
        "toplam_azalma_yuzde": round((1 - son_gerekce["yol_riski"] / T0) * 100, 1) if T0 else 0.0,
        "acik": son_gerekce["yol_durum"].get("acik", 0),
        "zayifladi": son_gerekce["yol_durum"].get("zayifladi", 0),
        "kesildi": son_gerekce["yol_durum"].get("kesildi", 0),
        "test_sonrasi": {
            "yol_riski": round(son_test["yol_riski"], 2),
            "zafiyet_riski": round(son_test["zafiyet_riski"], 2),
            "azalma_yuzde": round((1 - son_test["yol_riski"] / T) * 100, 1) if T else 0.0,
            "toplam_azalma_yuzde": round((1 - son_test["yol_riski"] / T0) * 100, 1) if T0 else 0.0,
            "acik": son_test["yol_durum"].get("acik", 0),
            "zayifladi": son_test["yol_durum"].get("zayifladi", 0),
            "kesildi": son_test["yol_durum"].get("kesildi", 0),
        },
        "gruplar": gruplar,
        "adimlar": adimlar,
    }


@lru_cache(maxsize=16)
def planlar(k, kesintisiz=False):
    """İki senaryolu önlem planı + bakım süresi (8/16/24/Tümü) ve hizmet sürekliliği optimizasyonu."""
    m = k.m
    sifir = m.degerlendir({})
    taban = m.degerlendir(m.mevcut)
    T0 = sifir["yol_riski"]
    T = taban["yol_riski"]
    Z0 = sifir["zafiyet_riski"]
    Z = taban["zafiyet_riski"]

    savunma = {
        "id": "savunma",
        "ad": "Uyguladığımız savunma mimarisi",
        "alt": "Koda dokunmadan · WAF, sanal yamalar, IDS, IAM ve ağ segmentasyonu",
        "yol_riski": round(T, 2),
        "zafiyet_riski": round(Z, 2),
        "azalma_yuzde": round((1 - T / T0) * 100, 1) if T0 else 0.0,
        "zafiyet_azalma_yuzde": round((1 - Z / Z0) * 100, 1) if Z0 else 0.0,
        "acik": taban["yol_durum"].get("acik", 0),
        "zayifladi": taban["yol_durum"].get("zayifladi", 0),
        "kesildi": taban["yol_durum"].get("kesildi", 0),
        "katmanlar": _savunma_katmanlari(k),
    }

    adaylar = [o["onlem_id"] for o in k.yol_onlemleri if not kesintisiz or o["kesinti"] != "var"]
    kesin = len(k.yol_onlemleri) <= KESIN_SINIR
    onbellek = {}
    if kesin:
        bilesim = {a: v for a, v in _butun_bilesimler(k).items() if a <= set(adaylar)}
        onbellek.update({a: v[0] for a, v in bilesim.items()})

    butce_planlari = []
    for b in BUTCELER:
        if kesin:
            if b is None:
                secim = list(adaylar)
            else:
                uyan = [(round(v[0], 6), v[1], sorted(a)) for a, v in bilesim.items() if v[1] <= b + 1e-9]
                secim = min(uyan)[2] if uyan else []
        else:
            secim = _acgozlu_butce(k, adaylar, b, onbellek)
        butce_planlari.append(_senaryo_detay(k, secim, b, T0, T, taban, onbellek))

    tam = butce_planlari[-1]
    kod = {
        "id": "kod",
        "ad": "Koda müdahale edilseydi",
        "alt": "Kaynak kodu düzeltmeleri + bağımlılık ve yapılandırma güncellemeleri",
        "yontem": "kesin" if kesin else "açgözlü",
        **tam,
        "butceler": butce_planlari,
    }

    return {
        "baslangic": {
            "yol_riski": round(T0, 2),
            "zafiyet_riski": round(Z0, 2),
            "toplam_yol": len(m.yollar),
            "acik": sifir["yol_durum"].get("acik", 0),
            "zayifladi": sifir["yol_durum"].get("zayifladi", 0),
            "kesildi": sifir["yol_durum"].get("kesildi", 0),
        },
        "taban_yol_riski": round(T, 2),
        "taban_acik": taban["yol_durum"].get("acik", 0),
        "savunma": savunma,
        "kod": kod,
    }


@lru_cache(maxsize=8)
def katalog(k):
    m = k.m
    taban = m.degerlendir(m.mevcut)
    sonuc = {}
    for o in m.katalog:
        tek = m.senaryo([o["onlem_id"]], GUVEN)
        sonuc[o["onlem_id"]] = {
            "id": o["onlem_id"], "ad": o["ad"], "tur": ONLEM_TURU.get(o["tur"], o["tur"]),
            "tur_kodu": o["tur"],
            "efor_saat": float(o["efor_saat"]), "zorluk": zorluk(float(o["efor_saat"])),
            "kesinti": o["kesinti"], "kesinti_ad": KESINTI.get(o["kesinti"], o["kesinti"]),
            "zafiyetler": list(o["hedefler"]), "gerekce": o.get("gerekce", ""), "otomatik": bool(o.get("oto")),
            "tek_basina_dusus": round(taban["yol_riski"] - tek["yol_riski"], 2),
            "tek_basina_zayiflatan": tek["yol_durum"].get("zayifladi", 0) - taban["yol_durum"].get("zayifladi", 0),
        }
    return sonuc


def plan_sonrasi_etkinlik(k):
    """Grafikteki "Koda dokunulsaydı" görünümü: tüm yazılım/kod önlemleri eklendiğindeki etkinlikler."""
    kod = planlar(k, False)["kod"]
    secim = [a["onlem"] for a in kod["adimlar"]]
    return k.m.senaryo(secim, GUVEN)["etkinlik"], secim
