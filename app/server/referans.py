"""Referans analiz: ekibin dondurulmuş sonuçlarından ekran verileri.

Okunan dosyalar (hiçbiri değiştirilmez):
  inventory/inventory_v1.0.csv   zafiyetler, giriş noktası, yetkinlikler
  ai/results_v2_llm.csv          AI risk skoru ve modelin gerekçesi
  ai/residual_risk.csv           kontroller, etkinlik, kontrol öncesi/sonrası risk
  graph/paths_after.json         36 saldırı yolu, kontroller sonrası durum
  graph/edges.json               72 kenar
  ai/onlem_secimi.py             ekibin önlem motoru (Model)
"""

import csv
import json
from functools import lru_cache

from config import AI_DIR, FROZEN_INVENTORY, GRAPH_DIR

from . import aciklama
from .etiketler import (GIRIS_ADI, GIRIS_SIRASI, HEDEF_ADI, HEDEF_SIRASI, KAYNAK_ADI, KONTROL_ADI,
                        gorunen_ad)

DURUMLAR = ("acik", "zayifladi", "kesildi")
MODLAR = ("once", "bugun", "plan")


def _csv(yol):
    with open(yol, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


@lru_cache(maxsize=1)
def model():
    from pipeline import calisma_modeli
    return calisma_modeli.motor_modulu().Model()


@lru_cache(maxsize=1)
def _motor_modulu():
    from pipeline import calisma_modeli
    return calisma_modeli.motor_modulu()


@lru_cache(maxsize=1)
def veri():
    envanter = {r["vuln_id"]: r for r in _csv(FROZEN_INVENTORY)}
    ai = {r["vuln_id"]: r for r in _csv(AI_DIR / "results_v2_llm.csv")}
    rr = {r["vuln_id"]: r for r in _csv(AI_DIR / "residual_risk.csv")}
    yollar = json.loads((GRAPH_DIR / "paths_after.json").read_text(encoding="utf-8"))
    return envanter, ai, rr, yollar


def _durum(etkinlik, zafiyetler):
    esik = _motor_modulu().KESILDI_ESIK
    e = [etkinlik.get(v, 0.0) for v in zafiyetler]
    if any(x >= esik for x in e):
        return "kesildi"
    return "zayifladi" if any(x > 0 for x in e) else "acik"


def _etkinlikler():
    from .plan import plan_sonrasi_etkinlik
    plan_etk, _ = plan_sonrasi_etkinlik(30)
    return {"once": {}, "bugun": model().mevcut, "plan": plan_etk}


def _kontroller(rr_satiri):
    return [KONTROL_ADI.get(k.split(":")[0], k.split(":")[0])
            for k in (rr_satiri.get("kontroller") or "").split(", ") if ":" in k]


def _ad(vid):
    envanter, *_ = veri()
    return gorunen_ad(envanter[vid]["name"])


# --- Saldırı yolları ---

@lru_cache(maxsize=1)
def yollar():
    envanter, ai, rr, ham = veri()
    etk = _etkinlikler()
    sonuc = []
    for i, p in enumerate(ham):
        zaf = p["path"][1:-1]
        kontrol = sorted({k for v in zaf for k in _kontroller(rr[v])})
        sonuc.append({
            "id": i,
            "giris": GIRIS_ADI.get(p["path"][0].replace("node_entry_", ""), p["path"][0]),
            "hedef": HEDEF_ADI.get(p["target"], p["target"]),
            "zafiyetler": [{"id": v, "ad": _ad(v)} for v in zaf],
            "risk_once": round(p["path_risk"], 2),
            "risk_bugun": round(p["path_risk_after"], 2),
            "durum": {m: _durum(etk[m], zaf) for m in MODLAR},
            "kontroller": kontrol,
        })
    return sonuc


# --- Genel bakış ---

def ozet():
    from .plan import katalog, planlar
    envanter, ai, rr, ham = veri()
    m = model()
    taban = m.degerlendir(m.mevcut)
    y = yollar()
    durum = {d: sum(1 for p in y if p["durum"]["bugun"] == d) for d in DURUMLAR}
    once = sum(float(r["risk_before"]) for r in rr.values())
    sonra = sum(float(r["risk_after"]) for r in rr.values())
    kesik = [p for p in y if p["durum"]["bugun"] == "kesildi"]
    kesik_test = all(any(rr[z["id"]]["dayanak"] == "test" and float(rr[z["id"]]["etkinlik"]) >= _motor_modulu().KESILDI_ESIK
                         for z in p["zafiyetler"]) for p in kesik)
    hedefler = sorted(({"ad": HEDEF_ADI[h], "risk": round(b["risk"], 1), "acik": b["acik"],
                        "zayifladi": b["zayifladi"], "kesildi": b["kesildi"]} for h, b in taban["hedef"].items()),
                      key=lambda x: -x["risk"])
    kat = katalog()
    onlemler = sorted(kat.values(), key=lambda o: -o["tek_basina_dusus"])[:3]
    acik_yollar = sorted((p for p in y if p["durum"]["bugun"] == "acik"),
                         key=lambda p: (-p["risk_bugun"], p["id"]))
    # Farklı varlıklara giden en riskli açık yollar
    secilen, gorulen = [], set()
    for p in acik_yollar:
        if p["hedef"] not in gorulen or len(secilen) >= 2:
            secilen.append(p)
            gorulen.add(p["hedef"])
        if len(secilen) == 3:
            break
    p30 = next(p for p in planlar(False)["planlar"] if p["hedef"] == 30)
    return {
        "zafiyet": len(envanter), "yol": len(y), "varlik": len(taban["hedef"]),
        "durum": durum,
        "zafiyet_riski": {"once": round(once, 1), "sonra": round(sonra, 1), "azalma_yuzde": round((1 - sonra / once) * 100)},
        "yol_riski": round(taban["yol_riski"], 1),
        "kesilenler_testle": kesik_test,
        "plan30": {"onlem": len(p30["adimlar"]), "yol_riski": round(p30["yol_riski"], 1), "azalma_yuzde": p30["azalma_yuzde"]},
        "hedefler": hedefler,
        "onlemler": onlemler,
        "acik_yollar": secilen,
    }


# --- Grafik ---

SATIR, UST = 30, 16
SUTUN_X = {"g": 0, "v": 190, "c": 460, "h": 640}
SUTUN_W = {"g": 140, "v": 240, "c": 150, "h": 160}


@lru_cache(maxsize=1)
def grafik():
    """Katmanlı yerleşim: giriş → zafiyet → zincir → kritik varlık. Konumlar burada hesaplanır,
    ön yüz yalnızca çizer."""
    envanter, ai, rr, ham = veri()
    y = yollar()
    etk = _etkinlikler()
    ilk, zincir = {}, set()
    for p in ham:
        zaf = p["path"][1:-1]
        if len(zaf) > 1:
            zincir.update(zaf[1:])
        ilk.setdefault(zaf[0], (HEDEF_SIRASI.index(p["target"]),
                                GIRIS_SIRASI.index(p["path"][0].replace("node_entry_", ""))))
    sira = sorted(ilk, key=lambda v: (ilk[v], v))
    konum = {v: ("v", UST + i * SATIR) for i, v in enumerate(sira)}
    for v in zincir:
        onceki = next(p["path"][p["path"].index(v) - 1] for p in ham if v in p["path"][2:-1])
        konum[v] = ("c", konum[onceki][1])

    def ortala(dugumler):
        ys = sorted({konum[d][1] for d in dugumler})
        return sum(ys) / len(ys)

    for g in {p["path"][0] for p in ham}:
        konum[g] = ("g", ortala([p["path"][1] for p in ham if p["path"][0] == g]))
    for h in {p["target"] for p in ham}:
        konum[h] = ("h", ortala([p["path"][-2] for p in ham if p["target"] == h]))
    for tur in ("g", "h"):        # üst üste binmesin
        son = -1e9
        for k in sorted((k for k, v in konum.items() if v[0] == tur), key=lambda k: konum[k][1]):
            yy = max(konum[k][1], son + 44)
            konum[k] = (tur, yy)
            son = yy

    dugumler = []
    for d, (sutun, yy) in konum.items():
        tur = "giris" if sutun == "g" else "hedef" if sutun == "h" else "zafiyet"
        oge = {"id": d, "tur": tur, "x": SUTUN_X[sutun], "y": round(yy), "w": SUTUN_W[sutun]}
        if tur == "giris":
            oge["ad"] = GIRIS_ADI[d.replace("node_entry_", "")]
        elif tur == "hedef":
            oge["ad"] = HEDEF_ADI[d]
        else:
            oge["ad"] = _ad(d)
            oge["durum"] = {m: _durum(etk[m], [d]) for m in MODLAR}
        dugumler.append(oge)

    oncelik = {"acik": 3, "zayifladi": 2, "kesildi": 1}
    kenarlar = {}
    for p, py in zip(ham, y):
        for a, b in zip(p["path"], p["path"][1:]):
            k = kenarlar.setdefault((a, b), {"kaynak": a, "hedef": b, "durum": {m: "kesildi" for m in MODLAR},
                                             "dugumler": set()})
            for m in MODLAR:
                if oncelik[py["durum"][m]] > oncelik[k["durum"][m]]:
                    k["durum"][m] = py["durum"][m]
            k["dugumler"].update(p["path"])

    def uc(d, taraf):
        sutun, yy = konum[d]
        return SUTUN_X[sutun] + (SUTUN_W[sutun] if taraf == "sag" else 0), yy + 12

    cizgiler = []
    for (a, b), k in kenarlar.items():
        x1, y1 = uc(a, "sag")
        x2, y2 = uc(b, "sol")
        dx = (x2 - x1) * 0.5
        cizgiler.append({"d": f"M{x1} {y1} C{x1 + dx} {y1} {x2 - dx} {y2} {x2} {y2}", "durum": k["durum"],
                         "dugumler": sorted(k["dugumler"])})
    return {"genislik": 800, "yukseklik": max(d["y"] for d in dugumler) + 40,
            "dugumler": dugumler, "kenarlar": cizgiler,
            "yollar": [{"giris": p["giris"], "hedef": p["hedef"], "zafiyetler": [z["id"] for z in p["zafiyetler"]],
                        "durum": p["durum"], "risk": p["risk_once"],
                        "giris_id": h["path"][0], "hedef_id": h["target"]} for p, h in zip(y, ham)]}


# --- Zafiyetler ---

@lru_cache(maxsize=1)
def zafiyetler():
    envanter, ai, rr, ham = veri()
    etk = _etkinlikler()
    hedefler, yol_sayisi = {}, {}
    for p in ham:
        zaf = p["path"][1:-1]
        for i, v in enumerate(zaf):
            yol_sayisi[v] = yol_sayisi.get(v, 0) + 1
            sonraki = zaf[i + 1] if i + 1 < len(zaf) else None
            mevcut = hedefler.setdefault(v, {})
            if p["target"] not in mevcut or sonraki is None:
                mevcut.setdefault(p["target"], sonraki)
    sonuc = []
    for vid, r in envanter.items():
        a = ai.get(vid, {})
        kaynak = KAYNAK_ADI.get((r.get("entry_evidence") or "").split(":")[0], "Diğer")
        sonuc.append({
            "id": vid, "ad": gorunen_ad(r["name"]), "tam_ad": r["name"], "kaynak": kaynak,
            "cwe": r["cwe_id"], "cve": r.get("cve_id") or None,
            "cvss": float(r["cvss_score"]) if r.get("cvss_score") else None,
            "ai": float(a["risk_score_llm"]) if a.get("risk_score_llm") else None,
            "ai_sinif": a.get("risk_label_llm") or None,
            "ai_gerekce": a.get("llm_reason") or None,
            "durum": {m: _durum(etk[m], [vid]) for m in MODLAR},
            "yol": yol_sayisi.get(vid, 0),
            "emin_degil": "[EMIN DEGIL]" in (r.get("notes") or ""),
            "kanit": r.get("entry_evidence", ""),
            "nasil": aciklama.nasil(r, envanter),
            "kazanim": aciklama.kazanim(r),
            "neden": aciklama.neden(r, hedefler.get(vid, {}), envanter),
            "durdur": aciklama.durdurma(rr.get(vid, {})),
        })
    return sonuc
