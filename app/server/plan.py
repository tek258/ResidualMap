"""Önlem planı: "kalan riski %X azalt" hedefine en az eforla ulaşan önlemler ve uygulama sırası.

Hesap ekibin motorundan gelir (ai/onlem_secimi.py, Model.senaryo); burada yalnızca soru tersine
çevrilir: bütçe yerine hedef verilir. Yol riskini etkileyen önlem sayısı KESIN_SINIR'a kadarsa bütün
alt kümeler denenir (15 önlem: 32 768 bileşim, ~2 sn) ve hedefe ulaşanlar içinden toplam eforu en az
olan seçilir; daha fazlaysa (yeni taramada otomatik paket yükseltmeleri eklenince) açgözlü seçim
yapılır: her adımda efor başına en çok risk düşüren önlem eklenir, hedefe ulaşılınca durulur.
Uygulama sırası her iki durumda da açgözlüdür: kalanlar içinden yol riskini en çok düşüren önce gelir.
"""

import itertools
from functools import lru_cache

from .etiketler import KESINTI, ONLEM_TURU, zorluk

HEDEFLER = [10, 20, 30, 40, 50, None]      # None: ulaşılabilecek en düşük risk
GUVEN = "gerekce"                          # plan aşaması: etkinlik gerekçeye dayalı
KESIN_SINIR = 16


def _risk(k, secim, onbellek):
    anahtar = frozenset(secim)
    if anahtar not in onbellek:
        onbellek[anahtar] = k.m.senaryo(list(secim), GUVEN)["yol_riski"]
    return onbellek[anahtar]


@lru_cache(maxsize=8)
def _butun_bilesimler(k):
    ids = [o["onlem_id"] for o in k.yol_onlemleri]
    efor = {o["onlem_id"]: float(o["efor_saat"]) for o in k.yol_onlemleri}
    return {frozenset(alt): (k.m.senaryo(list(alt), GUVEN)["yol_riski"], sum(efor[i] for i in alt))
            for n in range(len(ids) + 1) for alt in itertools.combinations(ids, n)}


def _sirala(k, secim, onbellek):
    kalan, sira = list(secim), []
    efor = {o["onlem_id"]: float(o["efor_saat"]) for o in k.m.katalog}
    while kalan:
        en_iyi = min(kalan, key=lambda i: (_risk(k, sira + [i], onbellek), efor[i], i))
        sira.append(en_iyi)
        kalan.remove(en_iyi)
    return sira


def _acgozlu(k, adaylar, sinir, onbellek):
    efor = {o["onlem_id"]: float(o["efor_saat"]) for o in k.m.katalog}
    secim, risk = [], _risk(k, [], onbellek)
    kalan = list(adaylar)
    while risk > sinir + 1e-9 and kalan:
        en_iyi = max(kalan, key=lambda i: ((risk - _risk(k, secim + [i], onbellek)) / max(efor[i], 0.5), -efor[i]))
        if _risk(k, secim + [en_iyi], onbellek) >= risk - 1e-12:
            break
        secim.append(en_iyi)
        kalan.remove(en_iyi)
        risk = _risk(k, secim, onbellek)
    return secim if risk <= sinir + 1e-9 else None


@lru_cache(maxsize=16)
def planlar(k, kesintisiz=False):
    m = k.m
    kesinti = {o["onlem_id"]: o["kesinti"] for o in m.katalog}
    efor = {o["onlem_id"]: float(o["efor_saat"]) for o in m.katalog}
    taban = m.degerlendir(m.mevcut)
    T = taban["yol_riski"]
    adaylar = [o["onlem_id"] for o in k.yol_onlemleri if not kesintisiz or o["kesinti"] != "var"]
    onbellek = {}
    kesin = len(k.yol_onlemleri) <= KESIN_SINIR
    if kesin:
        bilesim = {a: v for a, v in _butun_bilesimler(k).items() if a <= set(adaylar)}
        onbellek.update({a: v[0] for a, v in bilesim.items()})
        en_az = min(v[0] for v in bilesim.values())
    else:
        en_az = _risk(k, adaylar, onbellek)

    sonuc = []
    for h in HEDEFLER:
        sinir = en_az if h is None else T * (1 - h / 100)
        if kesin:
            uyan = [(v[1], v[0], sorted(a)) for a, v in bilesim.items() if v[0] <= sinir + 1e-9]
            secim = min(uyan)[2] if uyan else None
        else:
            secim = adaylar if h is None else _acgozlu(k, adaylar, sinir, onbellek)
        if secim is None or (h is not None and T <= 0):
            sonuc.append({"hedef": h, "ulasilabilir": False})
            continue
        adimlar = []
        sira = _sirala(k, secim, onbellek)
        for i in range(1, len(sira) + 1):
            s = m.senaryo(sira[:i], GUVEN)
            adimlar.append({"onlem": sira[i - 1], "yol_riski": round(s["yol_riski"], 2),
                            "acik": s["yol_durum"].get("acik", 0), "zayifladi": s["yol_durum"].get("zayifladi", 0),
                            "kesildi": s["yol_durum"].get("kesildi", 0)})
        risk = _risk(k, secim, onbellek)
        sonuc.append({"hedef": h, "ulasilabilir": bool(adimlar) or h is None, "efor_saat": sum(efor[i] for i in secim),
                      "yol_riski": round(risk, 2), "azalma_yuzde": round((1 - risk / T) * 100) if T else 0,
                      "adimlar": adimlar})
    return {"taban_yol_riski": round(T, 2), "taban_acik": taban["yol_durum"].get("acik", 0),
            "en_fazla_yuzde": round((1 - en_az / T) * 100) if T else 0, "yontem": "kesin" if kesin else "açgözlü",
            "planlar": sonuc}


@lru_cache(maxsize=8)
def katalog(k):
    m = k.m
    taban = m.degerlendir(m.mevcut)
    sonuc = {}
    for o in m.katalog:
        tek = m.senaryo([o["onlem_id"]], GUVEN)
        sonuc[o["onlem_id"]] = {
            "id": o["onlem_id"], "ad": o["ad"], "tur": ONLEM_TURU.get(o["tur"], o["tur"]),
            "efor_saat": float(o["efor_saat"]), "zorluk": zorluk(float(o["efor_saat"])),
            "kesinti": o["kesinti"], "kesinti_ad": KESINTI.get(o["kesinti"], o["kesinti"]),
            "zafiyetler": list(o["hedefler"]), "gerekce": o.get("gerekce", ""), "otomatik": bool(o.get("oto")),
            "tek_basina_dusus": round(taban["yol_riski"] - tek["yol_riski"], 2),
            "tek_basina_zayiflatan": tek["yol_durum"].get("zayifladi", 0) - taban["yol_durum"].get("zayifladi", 0),
        }
    return sonuc


def plan_sonrasi_etkinlik(k, hedef=30):
    """Grafikteki "plan sonrası" görünümü: seçilen hedefin planı uygulanınca zafiyet etkinlikleri.
    Hedef ulaşılamıyorsa ulaşılabilecek en düşük riskin planı kullanılır."""
    pl = planlar(k, False)["planlar"]
    p = next((x for x in pl if x["hedef"] == hedef and x["ulasilabilir"]), None) \
        or next((x for x in pl if x["hedef"] is None), None)
    secim = [a["onlem"] for a in p["adimlar"]] if p else []
    return k.m.senaryo(secim, GUVEN)["etkinlik"], secim
