"""Bir analizin verisi: referans analiz (ekibin dondurulmuş sonuçları) ya da runs/<id>/ altındaki bir
çalıştırma. Ekranlar hangisinin açık olduğunu bilmez; hepsi bu sınıfın alanlarını okur.

Referans:   inventory/inventory_v1.0.csv, inventory/control_mapping.csv, inventory/after_controls.csv,
            inventory/raw/statik_kanitlar.json, ai/results_v2_llm.csv, ai/residual_risk.csv,
            graph/paths.json, ekibin önlem motoru (ai/onlem_secimi.py → Model)
Çalıştırma: runs/<id>/inventory.csv, ai_skorlari.csv, graph/paths.json ve aynı motorun çalıştırmaya
            uyarlanmış hali (app/pipeline/calisma_modeli.kur)
"""

import csv
import json
import math
from functools import lru_cache
from pathlib import Path

from config import AI_DIR, FROZEN_INVENTORY, GRAPH_DIR

REFERANS = "referans"
INV_DIR = FROZEN_INVENTORY.parent
STATIK_KANIT_YOLU = INV_DIR / "raw" / "statik_kanitlar.json"


def _csv(yol):
    if not Path(yol).exists():
        return []
    with open(yol, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def _statik_kanit_oku():
    if not STATIK_KANIT_YOLU.exists():
        return {}
    try:
        return json.loads(STATIK_KANIT_YOLU.read_text(encoding="utf-8")).get("kayitlar", {})
    except ValueError:
        return {}


@lru_cache(maxsize=1)
def _motor():
    from pipeline import calisma_modeli
    return calisma_modeli.motor_modulu()


class Kaynak:
    def __init__(self, analiz_id):
        self.id = analiz_id
        self.mod = _motor()
        rr = {r["vuln_id"]: r for r in _csv(AI_DIR / "residual_risk.csv")}
        esleme = {r["vuln_id"]: r for r in _csv(INV_DIR / "control_mapping.csv")}
        sonrasi = {r["vuln_id"]: r for r in _csv(INV_DIR / "after_controls.csv")}
        statik = _statik_kanit_oku()
        if analiz_id == REFERANS:
            self.klasor = None
            self.envanter = {r["vuln_id"]: r for r in _csv(FROZEN_INVENTORY)}
            self.ai = {r["vuln_id"]: r for r in _csv(AI_DIR / "results_v2_llm.csv")}
            self.m = self.mod.Model()
            self.ham_yollar = json.loads((GRAPH_DIR / "paths.json").read_text(encoding="utf-8"))
            self.kontrol = {v: r["kontroller"] for v, r in rr.items()}
            self.yol_onlemleri = self.m.katalog
        else:
            from pipeline import ai_skor, calisma_modeli, runs
            self.klasor = runs.run_dir(analiz_id)
            self.envanter = {r["vuln_id"]: r for r in _csv(self.klasor / "inventory.csv")}
            self.ai = {r["vuln_id"]: r for r in _csv(ai_skor.hazirla(self.klasor))}
            _, self.m = calisma_modeli.kur(self.klasor)
            self.ham_yollar = json.loads((self.klasor / "graph" / "paths.json").read_text(encoding="utf-8"))
            self.kontrol = dict(self.m.kontroller)
            self.yol_onlemleri = self.m.yol_onlemleri
        # Kontrol dayanağı ve doğrulama kanıtları: referans envanterle eşleşen kayıtlarda kullanılır
        self.dayanak = {v: rr[v]["dayanak"] for v in self.kontrol if v in rr}
        self.esleme_kaniti = {v: esleme[v].get("kanit", "") for v in self.envanter if v in esleme}
        self.sonrasi = {v: sonrasi[v] for v in self.envanter if v in sonrasi}
        self.statik_kanit = {v: statik[v] for v in self.envanter if v in statik}
        self.etkinlik = self.m.mevcut
        self._risk_tablosu = {tuple(y["yol"]): y for y in self.m.yollar}

    @property
    def esik(self):
        return self.mod.KESILDI_ESIK

    def durum(self, etkinlik, zafiyetler):
        e = [etkinlik.get(v, 0.0) for v in zafiyetler]
        if any(x >= self.esik for x in e):
            return "kesildi"
        return "zayifladi" if any(x > 0 for x in e) else "acik"

    def yol_riski(self, yol, etkinlik):
        """Yolun riski (motorla aynı formül). CVSS vektörü eksikse None."""
        y = self._risk_tablosu.get(tuple(yol))
        if not y:
            return None
        return y["C"] * math.prod(p * (1 - etkinlik.get(v, 0.0)) for p, v in zip(y["P"], y["zafiyetler"]))

    def ai_skoru(self, v):
        x = self.ai.get(v, {}).get("risk_score_llm")
        return float(x) if x not in (None, "") else None


def _imza(analiz_id):
    """Dosyalar değişince önbellek yenilensin diye değişme zamanları."""
    if analiz_id == REFERANS:
        dosyalar = (
            FROZEN_INVENTORY,
            INV_DIR / "control_mapping.csv",
            INV_DIR / "after_controls.csv",
            STATIK_KANIT_YOLU,
            AI_DIR / "results_v2_llm.csv",
            AI_DIR / "residual_risk.csv",
            GRAPH_DIR / "paths.json",
        )
        return tuple(p.stat().st_mtime_ns if p.exists() else 0 for p in dosyalar)
    from pipeline import runs
    d = runs.run_dir(analiz_id)
    return tuple((d / f).stat().st_mtime_ns if (d / f).exists() else 0
                 for f in ("inventory.csv", "ai_skorlari.csv", "graph/paths.json"))


@lru_cache(maxsize=8)
def _kaynak(analiz_id, imza):
    return Kaynak(analiz_id)


def al(analiz_id=REFERANS):
    """Analizin verisi. Çalıştırmanın grafiği yoksa ValueError."""
    return _kaynak(analiz_id or REFERANS, _imza(analiz_id or REFERANS))
