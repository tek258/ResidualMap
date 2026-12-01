"""Önlem planı: "kalan riski %X azalt" hedefine en az eforla ulaşan önlemler ve uygulama sırası.

Hesap ekibin motorundan gelir (ai/onlem_secimi.py, Model.senaryo); burada yalnızca soru tersine
çevrilir. Bütçe yerine hedef verilir; bütün önlem alt kümeleri denenir (15 önlem, 32 768 bileşim,
~2 sn, sonuç önbellekte tutulur) ve hedefe ulaşanlar içinden toplam eforu en az olan seçilir.
Sıra açgözlüdür: her adımda kalanlar içinden yol riskini en çok düşüren önlem gelir.
"""

import itertools
from functools import lru_cache

from .etiketler import KESINTI, ONLEM_TURU, zorluk

HEDEFLER = [10, 20, 30, 40, 50, None]      # None: ulaşılabilecek en düşük risk
GUVEN = "gerekce"                          # plan aşaması: etkinlik gerekçeye dayalı


@lru_cache(maxsize=1)
def _butun_bilesimler():
    from .referans import model
    m = model()
    ids = [o["onlem_id"] for o in m.katalog]
    efor = {o["onlem_id"]: float(o["efor_saat"]) for o in m.katalog}
    sonuc = {}
    for n in range(len(ids) + 1):
        for alt in itertools.combinations(ids, n):
            sonuc[alt] = (m.senaryo(list(alt), GUVEN)["yol_riski"], sum(efor[i] for i in alt))
    return ids, efor, sonuc


@lru_cache(maxsize=2)
def planlar(kesintisiz=False):
    from .referans import model
    m = model()
    ids, efor, bilesim = _butun_bilesimler()
    kesinti = {o["onlem_id"]: o["kesinti"] for o in m.katalog}
    taban = m.degerlendir(m.mevcut)
    T = taban["yol_riski"]
    aday = {a: v for a, v in bilesim.items() if not kesintisiz or all(kesinti[i] != "var" for i in a)}
    en_az = min(v[0] for v in aday.values())

    sonuc = []
    for h in HEDEFLER:
        sinir = en_az if h is None else T * (1 - h / 100)
        uyan = [(v[1], v[0], a) for a, v in aday.items() if v[0] <= sinir + 1e-9]
        if not uyan:
            sonuc.append({"hedef": h, "ulasilabilir": False})
            continue
        top_efor, risk, secim = min(uyan)
        # Uygulama sırası
        kalan, sira, adimlar = list(secim), [], []
        while kalan:
            en_iyi = min(kalan, key=lambda i: (bilesim[tuple(sorted(sira + [i], key=ids.index))][0], efor[i]))
            sira.append(en_iyi)
            kalan.remove(en_iyi)
            s = m.senaryo(sira, GUVEN)
            adimlar.append({"onlem": en_iyi, "yol_riski": round(s["yol_riski"], 2),
                            "acik": s["yol_durum"].get("acik", 0), "zayifladi": s["yol_durum"].get("zayifladi", 0),
                            "kesildi": s["yol_durum"].get("kesildi", 0)})
        sonuc.append({"hedef": h, "ulasilabilir": True, "efor_saat": top_efor, "yol_riski": round(risk, 2),
                      "azalma_yuzde": round((1 - risk / T) * 100), "adimlar": adimlar})
    return {"taban_yol_riski": round(T, 2), "taban_acik": taban["yol_durum"].get("acik", 0),
            "en_fazla_yuzde": round((1 - en_az / T) * 100), "planlar": sonuc}


def katalog():
    from .referans import model
    m = model()
    taban = m.degerlendir(m.mevcut)
    sonuc = {}
    for o in m.katalog:
        tek = m.senaryo([o["onlem_id"]], GUVEN)
        sonuc[o["onlem_id"]] = {
            "id": o["onlem_id"], "ad": o["ad"], "tur": ONLEM_TURU.get(o["tur"], o["tur"]),
            "efor_saat": float(o["efor_saat"]), "zorluk": zorluk(float(o["efor_saat"])),
            "kesinti": o["kesinti"], "kesinti_ad": KESINTI.get(o["kesinti"], o["kesinti"]),
            "zafiyetler": o["hedefler"], "gerekce": o.get("gerekce", ""),
            "tek_basina_dusus": round(taban["yol_riski"] - tek["yol_riski"], 2),
            "tek_basina_zayiflatan": tek["yol_durum"].get("zayifladi", 0) - taban["yol_durum"].get("zayifladi", 0),
        }
    return sonuc


def plan_sonrasi_etkinlik(hedef=30):
    """Grafikteki "plan sonrası" görünümü için: seçilen hedefin planı uygulanınca zafiyet etkinlikleri."""
    from .referans import model
    p = next((x for x in planlar(False)["planlar"] if x["hedef"] == hedef and x["ulasilabilir"]), None)
    secim = [a["onlem"] for a in p["adimlar"]] if p else []
    return model().senaryo(secim, GUVEN)["etkinlik"], secim
