"""Ekran verileri: genel bakış, saldırı yolları, grafik yerleşimi, zafiyetler.

Her fonksiyon bir analizin verisiyle (kaynak.Kaynak) çalışır: referans analiz ya da bir çalıştırma.
Sayılar ekibin motorundan (ai/onlem_secimi.py) gelir; burada yalnızca ekran için düzenlenir.
"""

from functools import lru_cache

from . import aciklama
from .etiketler import (GIRIS_ADI, GIRIS_SIRASI, HEDEF_ADI, HEDEF_SIRASI, KAYNAK_ADI, KONTROL_ADI,
                        gorunen_ad)

DURUMLAR = ("acik", "zayifladi", "kesildi")
MODLAR = ("once", "bugun", "plan")


def _etkinlikler(k):
    from .plan import plan_sonrasi_etkinlik
    plan_etk, _ = plan_sonrasi_etkinlik(k, 30)
    return {"once": {}, "bugun": k.etkinlik, "plan": plan_etk}


def _kontroller(k, v):
    return [KONTROL_ADI.get(x.split(":")[0], x.split(":")[0])
            for x in (k.kontrol.get(v) or "").split(", ") if ":" in x]


def _ad(k, v):
    return gorunen_ad(k.envanter[v]["name"]) if v in k.envanter else v


def _yuvarla(x):
    return None if x is None else round(x, 2)


# --- Saldırı yolları ---

@lru_cache(maxsize=8)
def yollar(k):
    etk = _etkinlikler(k)
    sonuc = []
    for i, p in enumerate(k.ham_yollar):
        zaf = [n for n in p["path"] if n.startswith("V")]
        sonuc.append({
            "id": i,
            "giris": GIRIS_ADI.get(p["path"][0].replace("node_entry_", ""), p["path"][0]),
            "hedef": HEDEF_ADI.get(p["target"], p["target"]),
            "zafiyetler": [{"id": v, "ad": _ad(k, v)} for v in zaf],
            "risk_once": _yuvarla(k.yol_riski(p["path"], {})),
            "risk_bugun": _yuvarla(k.yol_riski(p["path"], k.etkinlik)),
            "durum": {m: k.durum(etk[m], zaf) for m in MODLAR},
            "kontroller": sorted({c for v in zaf for c in _kontroller(k, v)}),
        })
    return sonuc


# --- Genel bakış ---

@lru_cache(maxsize=8)
def ozet(k):
    from .plan import katalog, planlar
    m = k.m
    taban = m.degerlendir(m.mevcut)
    y = yollar(k)
    durum = {d: sum(1 for p in y if p["durum"]["bugun"] == d) for d in DURUMLAR}
    once = sum(m.risk_before.values())
    sonra = sum(rb * (1 - k.etkinlik.get(v, 0.0)) for v, rb in m.risk_before.items())
    kesik = [p for p in y if p["durum"]["bugun"] == "kesildi"]
    kesik_test = bool(kesik) and all(
        any(k.dayanak.get(z["id"]) == "test" and k.etkinlik.get(z["id"], 0) >= k.esik for z in p["zafiyetler"])
        for p in kesik)
    hedefler = sorted(({"ad": HEDEF_ADI.get(h, h), "risk": round(b["risk"], 1), "acik": b["acik"],
                        "zayifladi": b["zayifladi"], "kesildi": b["kesildi"]} for h, b in taban["hedef"].items()),
                      key=lambda x: -x["risk"])
    onlemler = sorted(katalog(k).values(), key=lambda o: -o["tek_basina_dusus"])[:3]
    acik_yollar = sorted((p for p in y if p["durum"]["bugun"] == "acik"),
                         key=lambda p: (-(p["risk_bugun"] or 0), p["id"]))
    secilen, gorulen = [], set()        # mümkünse farklı varlıklara giden en riskli açık yollar
    for p in acik_yollar:
        if p["hedef"] not in gorulen or len(secilen) >= 2:
            secilen.append(p)
            gorulen.add(p["hedef"])
        if len(secilen) == 3:
            break
    pl = planlar(k, False)
    # Katalogdaki bütün önlemler alınınca (en kapsamlı plan) zafiyetlerin durumu
    en = next((p for p in pl["planlar"] if p["hedef"] is None and p["ulasilabilir"]), None)
    en_secim = [a["onlem"] for a in en["adimlar"]] if en else []
    en_etk = m.senaryo(en_secim, "gerekce")["etkinlik"] if en else k.etkinlik
    en_durum = [k.durum(en_etk, [v]) for v in k.envanter]
    en_fazla = {"onlem": len(en_secim), "yol_riski": round(en["yol_riski"], 1) if en else round(taban["yol_riski"], 1),
                "acik": en_durum.count("acik"), "zayifladi": en_durum.count("zayifladi"),
                "kesildi": en_durum.count("kesildi"),
                "tam_kapanmayan": en_durum.count("acik") + en_durum.count("zayifladi")}
    p30 = next((p for p in pl["planlar"] if p["hedef"] == 30 and p["ulasilabilir"]), None) \
        or next((p for p in pl["planlar"] if p["hedef"] is None and p["ulasilabilir"]), None)
    kaynaklar = {_kaynak_adi(r) for r in k.envanter.values()}
    return {
        "zafiyet": len(k.envanter), "yol": len(y), "varlik": len(taban["hedef"]),
        "kaynak_sayisi": len(kaynaklar - {"Diğer"}) or 1,
        "durum": durum,
        "zafiyet_riski": {"once": round(once, 1), "sonra": round(sonra, 1),
                          "azalma_yuzde": round((1 - sonra / once) * 100) if once else 0},
        "yol_riski": round(taban["yol_riski"], 1),
        "kesilenler_testle": kesik_test,
        "plan30": p30 and {"hedef": p30["hedef"], "onlem": len(p30["adimlar"]), "yol_riski": round(p30["yol_riski"], 1),
                           "azalma_yuzde": p30["azalma_yuzde"]},
        "hedefler": hedefler,
        "onlemler": onlemler,
        "acik_yollar": secilen,
        "risksiz_yol": getattr(m, "risksiz_yol", 0),
        "en_fazla": en_fazla,
        "acik_bagimlilik": sum(1 for p in y if p["durum"]["bugun"] == "acik" and p["giris"] == GIRIS_ADI["dependency"]),
    }


# --- Grafik ---

SATIR, UST = 30, 16
SUTUN_X = {"g": 0, "v": 190, "c": 460, "h": 640}
SUTUN_W = {"g": 140, "v": 240, "c": 150, "h": 160}


@lru_cache(maxsize=8)
def grafik(k):
    """Katmanlı yerleşim: giriş → zafiyet → zincir → kritik varlık. Konumlar burada hesaplanır,
    ön yüz yalnızca çizer."""
    ham = k.ham_yollar
    y = yollar(k)
    etk = _etkinlikler(k)
    ilk, zincir = {}, set()
    for p in ham:
        zaf = [n for n in p["path"] if n.startswith("V")]
        if len(zaf) > 1:
            zincir.update(zaf[1:])
        g = p["path"][0].replace("node_entry_", "")
        ilk.setdefault(zaf[0], (HEDEF_SIRASI.index(p["target"]) if p["target"] in HEDEF_SIRASI else 9,
                                GIRIS_SIRASI.index(g) if g in GIRIS_SIRASI else 9))
    zincir -= set(ilk)
    sira = sorted(ilk, key=lambda v: (ilk[v], v))
    konum = {v: ("v", UST + i * SATIR) for i, v in enumerate(sira)}
    for v in sorted(zincir):
        onceki = next(p["path"][p["path"].index(v) - 1] for p in ham if v in p["path"][2:-1])
        konum[v] = ("c", konum.get(onceki, ("v", UST))[1])

    def ortala(dugumler):
        ys = sorted({konum[d][1] for d in dugumler if d in konum})
        return sum(ys) / len(ys) if ys else UST

    for g in {p["path"][0] for p in ham}:
        konum[g] = ("g", ortala([p["path"][1] for p in ham if p["path"][0] == g]))
    for h in {p["target"] for p in ham}:
        konum[h] = ("h", ortala([p["path"][-2] for p in ham if p["target"] == h]))
    for tur in ("g", "h"):        # üst üste binmesin
        son = -1e9
        for d in sorted((d for d, v in konum.items() if v[0] == tur), key=lambda d: konum[d][1]):
            yy = max(konum[d][1], son + 44)
            konum[d] = (tur, yy)
            son = yy

    dugumler = []
    for d, (sutun, yy) in konum.items():
        tur = "giris" if sutun == "g" else "hedef" if sutun == "h" else "zafiyet"
        oge = {"id": d, "tur": tur, "x": SUTUN_X[sutun], "y": round(yy), "w": SUTUN_W[sutun]}
        if tur == "giris":
            oge["ad"] = GIRIS_ADI.get(d.replace("node_entry_", ""), d)
        elif tur == "hedef":
            oge["ad"] = HEDEF_ADI.get(d, d)
        else:
            oge["ad"] = _ad(k, d)
            oge["durum"] = {m: k.durum(etk[m], [d]) for m in MODLAR}
        dugumler.append(oge)

    oncelik = {"acik": 3, "zayifladi": 2, "kesildi": 1}
    kenarlar = {}
    for p, py in zip(ham, y):
        for a, b in zip(p["path"], p["path"][1:]):
            ke = kenarlar.setdefault((a, b), {"durum": {m: "kesildi" for m in MODLAR}, "dugumler": set()})
            for m in MODLAR:
                if oncelik[py["durum"][m]] > oncelik[ke["durum"][m]]:
                    ke["durum"][m] = py["durum"][m]
            ke["dugumler"].update(p["path"])

    def uc(d, taraf):
        sutun, yy = konum[d]
        return SUTUN_X[sutun] + (SUTUN_W[sutun] if taraf == "sag" else 0), yy + 12

    cizgiler = []
    for (a, b), ke in kenarlar.items():
        x1, y1 = uc(a, "sag")
        x2, y2 = uc(b, "sol")
        dx = (x2 - x1) * 0.5
        cizgiler.append({"d": f"M{x1} {y1} C{x1 + dx} {y1} {x2 - dx} {y2} {x2} {y2}", "durum": ke["durum"],
                         "dugumler": sorted(ke["dugumler"])})
    return {"genislik": 800, "yukseklik": (max(d["y"] for d in dugumler) + 40) if dugumler else 100,
            "dugumler": dugumler, "kenarlar": cizgiler,
            "yollar": [{"giris": py["giris"], "hedef": py["hedef"], "zafiyetler": [z["id"] for z in py["zafiyetler"]],
                        "durum": py["durum"], "risk": py["risk_once"],
                        "giris_id": p["path"][0], "hedef_id": p["target"]} for p, py in zip(ham, y)]}


# --- Zafiyetler ---

def _kaynak_adi(r):
    metin = f"{r.get('entry_evidence') or ''} {r.get('notes') or ''}"
    return next((ad for dosya, ad in KAYNAK_ADI.items() if dosya in metin), "Diğer")


ERISIM_ETIKETI = {
    "dogrudan_calisma_zamani": "Doğrudan çalışma zamanında aktif",
    "dolayli_calisma_zamani": "Alt bağımlılıkla çalışma zamanında aktif",
    "dolayli_kisitli": "Alt bağımlılıkta (açıklı fonksiyon çağrılmıyor)",
    "kurulum_bagimliligi": "Yalnızca kurulum / derleme bağımlılığı",
    "isletim_sistemi_paketi": "İşletim sistemi taban paketi (dpkg)",
}


def _temiz_not(not_metni):
    metin = (not_metni or "").strip()
    for onek in ("challenges.json:", "zap_baseline.json:", "trivy.json:"):
        if metin.lower().startswith(onek):
            metin = metin[len(onek):].strip()
            break
    return metin


def _dogrulama_ozeti(k, vid):
    sk = k.statik_kanit.get(vid)
    if not sk:
        return None
    kk = sk.get("kaynak_kodu", {})
    sav = sk.get("savunma", {})
    sonrasi = k.sonrasi.get(vid, {})
    return {
        "tur": kk.get("tur", ""),
        "konum": kk.get("konum", ""),
        "uc_nokta": kk.get("uc_nokta", ""),
        "zincir": kk.get("zincir"),
        "erisilebilirlik": ERISIM_ETIKETI.get(kk.get("erisilebilirlik", "")),
        "kod_aciklama": kk.get("aciklama", ""),
        "savunma_aciklama": sav.get("aciklama", ""),
        "kurallar": sav.get("kurallar", []),
        "kanit_dosyasi": sonrasi.get("kanit_dosyasi") or "inventory/raw/statik_kanitlar.json",
        # Saldırı grafiği girdileri (tools/kanit_dogrula.py): giriş rotası ya da tetikleyen yol, çarpan, hedef
        "giris": kk.get("giris"),
        "tetikleyen_yol": kk.get("tetikleyen_yol"),
        "carpan": sk.get("erisilebilirlik_carpani"),
        "hedef_kaniti": sk.get("hedef_kaniti"),
        "dayanak": k.dayanak.get(vid) or sav.get("dayanak", ""),
        "savunma_testi": _savunma_testi(vid),
    }


def _savunma_testi(vid):
    from . import savunma
    return savunma.zafiyet_testleri().get(vid)


@lru_cache(maxsize=8)
def zafiyetler(k):
    etk = _etkinlikler(k)
    hedefler, yol_sayisi = {}, {}
    for p in k.ham_yollar:
        zaf = [n for n in p["path"] if n.startswith("V")]
        for i, v in enumerate(zaf):
            yol_sayisi[v] = yol_sayisi.get(v, 0) + 1
            hedefler.setdefault(v, {}).setdefault(p["target"], zaf[i + 1] if i + 1 < len(zaf) else None)
    sonuc = []
    for vid, r in k.envanter.items():
        a = k.ai.get(vid, {})
        rr = {"kontroller": k.kontrol.get(vid, ""), "etkinlik": k.etkinlik.get(vid, 0.0), "dayanak": k.dayanak.get(vid)}
        sonuc.append({
            "id": vid, "ad": gorunen_ad(r["name"]), "tam_ad": r["name"], "kaynak": _kaynak_adi(r),
            "cwe": r.get("cwe_id", ""), "cve": r.get("cve_id") or None,
            "cvss": float(r["cvss_score"]) if r.get("cvss_score") else None,
            "ai": k.ai_skoru(vid),
            "ai_sinif": a.get("risk_label_llm") or None,
            "ai_gerekce": a.get("llm_reason") or None,
            "ai_kaynak": a.get("kaynak") or ("hazır sonuç" if a else None),
            "durum": {m: k.durum(etk[m], [vid]) for m in MODLAR},
            "yol": yol_sayisi.get(vid, 0),
            "emin_degil": "[EMIN DEGIL]" in (r.get("notes") or ""),
            "yeni": bool(r.get("hedef_kaynagi")),
            "kanit": r.get("entry_evidence", ""),
            "notlar": _temiz_not(r.get("notes", "")),
            "kontrol_kaniti": k.esleme_kaniti.get(vid, ""),
            "dogrulama": _dogrulama_ozeti(k, vid),
            "nasil": aciklama.nasil(r, k.envanter, k.statik_kanit.get(vid)),
            "kazanim": aciklama.kazanim(r),
            "neden": aciklama.neden(r, hedefler.get(vid, {}), k.envanter),
            "durdur": aciklama.durdurma(rr),
        })
    return sonuc
