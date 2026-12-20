"""Arayüz API'sinin ekibin dondurulmuş sonuçlarıyla aynı sayıları verdiğini denetler.

Çalıştırma (repo kök dizininden):  python -m pytest app/server/test_api.py
Bir test bozulursa ya arayüz bir sayıyı yanlış hesaplıyordur ya da ekibin sonuç dosyaları değişmiştir.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest                                    # noqa: E402
from fastapi.testclient import TestClient        # noqa: E402

from server.main import app                      # noqa: E402

c = TestClient(app)


def test_ozet_rapordaki_sayilarla_ayni():
    o = c.get("/api/ozet").json()
    assert (o["zafiyet"], o["yol"], o["varlik"]) == (36, 36, 5)
    assert o["durum"] == {"acik": 19, "zayifladi": 4, "kesildi": 13}
    assert o["zafiyet_riski"]["azalma_yuzde"] == 32          # artık risk 240 → 163
    assert o["yol_riski"] == pytest.approx(101.4, abs=0.05)   # erişilebilirlik çarpanlı yol riski
    assert o["kesilenler_testle"] is True
    # Bütün önlemler alınınca: tamamen açık zafiyet kalmaz, 24'ü yalnızca zayıflar (plan aşaması, 0.63 < 0.9)
    assert o["en_fazla"] == {"onlem": 15, "yol_riski": 44.6, "acik": 0, "zayifladi": 24, "kesildi": 12,
                             "tam_kapanmayan": 24}


def test_grafik_repodaki_grafikle_ayni():
    g = c.get("/api/grafik").json()
    assert len(g["kenarlar"]) == 72                       # graph/edges.json
    assert len(g["yollar"]) == 36
    assert len(g["dugumler"]) == 36 + 5 + 5               # zafiyet + giriş + varlık
    zincir = [d for d in g["dugumler"] if d["id"] == "V025"][0]
    assert zincir["x"] > [d for d in g["dugumler"] if d["id"] == "V002"][0]["x"]   # V002 → V025 zinciri


def test_plan_iki_senaryo():
    p = c.get("/api/plan").json()
    assert p["baslangic"]["yol_riski"] == pytest.approx(186.29, abs=0.05)
    assert p["taban_yol_riski"] == pytest.approx(101.44, abs=0.05)
    # 1. Seçenek: Uyguladığımız savunma mimarisi (koda dokunmadan)
    s = p["savunma"]
    assert s["yol_riski"] == pytest.approx(101.44, abs=0.05)
    assert (s["kesildi"], s["zayifladi"], s["acik"]) == (13, 4, 19)
    assert len(s["katmanlar"]) == 5 and s["katmanlar"][0]["yol_katki"] > 0
    # 2. Seçenek: Koda müdahale edilseydi (kaynak kodu + bağımlılıklar)
    k = p["kod"]
    assert k["onlem_sayisi"] == 15 and len(k["adimlar"]) == 15
    assert k["yol_riski"] == pytest.approx(44.58, abs=0.05)
    assert k["acik"] == 0
    assert k["test_sonrasi"]["yol_riski"] == pytest.approx(20.22, abs=0.05)
    assert k["test_sonrasi"]["kesildi"] == 34
    assert [g["id"] for g in k["gruplar"]] == ["kod", "bagimlilik"]
    assert set(k["gruplar"][0]["onlemler"]) == {"K01", "K02", "K03", "K04"}
    assert len(k["gruplar"][1]["onlemler"]) == 11
    # SİPER-AI kısıtları: 8/16/24/Tümü saat bütçeleri ve kesintisiz hizmet filtresi
    assert [b["butce_saat"] for b in k["butceler"]] == [8, 16, 24, None]
    b16 = k["butceler"][1]
    assert b16["efor_saat"] <= 16 and b16["yol_riski"] == pytest.approx(69.70, abs=0.05)


def test_plan_kesintisiz_kisiti():
    p = c.get("/api/plan?kesintisiz=true").json()
    for bp in p["kod"]["butceler"]:
        if bp["butce_saat"] is not None:
            assert bp["efor_saat"] <= bp["butce_saat"]
        for a in bp["adimlar"]:
            assert p["onlemler"][a["onlem"]]["kesinti"] != "var"


def test_savunma_kayitli_sonuc():
    s = c.get("/api/savunma").json()
    if s["canli_sonuc"]:
        pytest.skip("Bu makinede canlı bir test sonucu var; kayıtlı sonuç gösterilmiyor.")
    assert (s["toplam"], s["engellenen"], s["beklenmeyen"]) == (41, 14, 0)


def test_zafiyet_aciklamalari_dolu():
    for z in c.get("/api/zafiyetler").json():
        assert z["nasil"] and z["kazanim"] and z["durdur"], z["id"]
        assert z["neden"], f"{z['id']} hiçbir varlığa bağlanmamış"


# --- Saldırı grafiği girdilerinin kod kanıtı (tools/kanit_dogrula.py, inventory/raw/statik_kanitlar.json) ---

def _envanter():
    import csv
    kok = Path(__file__).resolve().parents[2]
    with open(kok / "inventory" / "inventory_v1.0.csv", encoding="utf-8") as f:
        return {r["vuln_id"]: r for r in csv.DictReader(f)}


def _kanit():
    import json
    kok = Path(__file__).resolve().parents[2]
    return json.loads((kok / "inventory" / "raw" / "statik_kanitlar.json").read_text(encoding="utf-8"))["kayitlar"]


def test_giris_noktalari_rota_kuralina_uyuyor():
    import importlib.util
    kok = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location("kanit_dogrula", kok / "tools" / "kanit_dogrula.py")
    kd = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(kd)
    inv, kanit = _envanter(), _kanit()
    for vid, k in kanit.items():
        g = k["kaynak_kodu"].get("giris")
        if g:
            assert g["nokta"] == kd.giris_kurali(g["rota"]), vid
            if inv[vid]["requires_capability"] == "none":
                assert inv[vid]["entry_point"] == g["nokta"], vid
            assert (inv[vid]["auth_required"] == "evet") == g["oturum"], vid
        else:
            assert k["kaynak_kodu"]["tetikleyen_yol"], vid
    # Belgedeki düzeltmeler
    assert inv["V011"]["entry_point"] == "login" and inv["V008"]["entry_point"] == "api"
    assert inv["V010"]["auth_required"] == "hayir"


def test_hedefler_kayit_bazli_kanittan_geliyor():
    import json
    kok = Path(__file__).resolve().parents[2]
    inv, kanit = _envanter(), _kanit()
    kenarlar = json.loads((kok / "graph" / "edges.json").read_text(encoding="utf-8"))
    leads = {e["source"]: e for e in kenarlar if e["relation"] == "Leads To"}
    assert set(leads) == set(inv)                         # 36 kaydın hepsi grafikte
    for vid, k in kanit.items():
        hk = k["hedef_kaniti"]
        assert leads[vid]["target"] == hk["hedef"] == inv[vid]["hedef"], vid
        assert leads[vid]["hedef_gerekcesi"] == hk["gerekce"] and hk["cia"], vid
        assert not inv[vid].get("hedef_kaynagi")          # dondurulmuş kayıtlar "yeni" görünmez
    assert inv["V014"]["grants_capability"] == "admin_credentials" and leads["V014"]["target"] == "node_target_admin"
    assert "users.yml:271-274" in kanit["V014"]["hedef_kaniti"]["gerekce"]
    assert leads["V006"]["target"] == "node_target_leak"
    z = {x["id"]: x for x in c.get("/api/zafiyetler").json()}
    assert not z["V006"]["yeni"] and "Ekibin kuralı" not in z["V006"]["neden"][0]["metin"]


def test_erisilebilirlik_carpani_yol_olasiligina_uygulaniyor():
    import json
    import math
    kok = Path(__file__).resolve().parents[2]
    beklenen = {"V029": 0.1, "V024": 0.25, "V031": 0.25, "V032": 0.25, "V035": 0.25, "V036": 0.25,
                "V023": 0.6, "V025": 0.6, "V026": 0.6, "V027": 0.6, "V028": 0.6, "V033": 0.6,
                "V001": 1.0, "V022": 1.0, "V030": 1.0, "V034": 1.0}
    kanit = _kanit()
    for vid, carpan in beklenen.items():
        assert kanit[vid]["erisilebilirlik_carpani"] == carpan, vid
    spec = __import__("importlib.util").util.spec_from_file_location("fp", kok / "graph" / "find_paths.py")
    fp = __import__("importlib.util").util.module_from_spec(spec)
    spec.loader.exec_module(fp)
    inv = _envanter()
    for p in json.loads((kok / "graph" / "paths.json").read_text(encoding="utf-8")):
        zaf = [n for n in p["path"] if n.startswith("V")]
        r = math.prod(fp.etkin_olasilik(inv[v]) for v in zaf) * p["target_criticality"]
        assert p["path_risk"] == pytest.approx(r, abs=1e-3), p["path"]
    v029 = [p for p in json.loads((kok / "graph" / "paths.json").read_text(encoding="utf-8")) if "V029" in p["path"]][0]
    assert v029["path_risk"] < 1.0                        # 7.29 x 0.10: en riskli yolların tepesinde değil


def test_bilinmeyen_api_404():
    assert c.get("/api/yok").status_code == 404


def test_ornek_veriyle_analiz_akisi():
    """Örnek veriyle yeni analiz: kurala göre seçim, grafik, sonuçların o analizden okunması."""
    import shutil
    from pipeline import runs
    rid = c.post("/api/analizler", json={"ornek": True}).json()["id"]
    try:
        ozet = c.get(f"/api/analizler/{rid}/bulgular").json()
        assert ozet["aday"] == 290 and ozet["kural"]["toplam"] == 61
        b = c.post(f"/api/analizler/{rid}/bulgular", json={"secim": "kural"}).json()
        assert (b["kayit"], b["yeni"]) == (61, 46)
        assert b["dagilim"]["belirsiz"] == 4
        g = c.post(f"/api/analizler/{rid}/grafik").json()
        assert g["zafiyet"] == 61 and g["yol"] > 36
        o = c.get(f"/api/ozet?analiz={rid}").json()
        assert o["zafiyet"] == 61 and o["yol"] == g["yol"]
        p = c.get(f"/api/plan?analiz={rid}").json()
        assert p["kod"]["onlem_sayisi"] > 0 and p["kod"]["yol_riski"] < p["taban_yol_riski"]
        assert len(c.get(f"/api/zafiyetler?analiz={rid}").json()) == 61
        # Envanter seçimiyle aynı çalıştırma referans sayılarını verir
        c.post(f"/api/analizler/{rid}/bulgular", json={"secim": "envanter"})
        c.post(f"/api/analizler/{rid}/grafik")
        o = c.get(f"/api/ozet?analiz={rid}").json()
        assert (o["zafiyet"], o["yol"]) == (36, 36)
        assert o["durum"] == {"acik": 19, "zayifladi": 4, "kesildi": 13}
        # Kanıtlı hedef sütunları ve erişilebilirlik çarpanı çalıştırmaya da taşınıyor
        assert o["yol_riski"] == pytest.approx(101.4, abs=0.05)
    finally:
        shutil.rmtree(runs.run_dir(rid), ignore_errors=True)


def test_gecersiz_analiz_kimligi():
    assert c.get("/api/ozet?analiz=../../etc").status_code == 404
    assert c.get("/api/analizler/yok-boyle").status_code in (404, 409)


def test_analiz_baglanti_elle():
    import shutil
    from pipeline import runs
    rid = c.post("/api/analizler", json={"ornek": True}).json()["id"]
    try:
        c.post(f"/api/analizler/{rid}/bulgular", json={"secim": "kural"})
        bag = c.get(f"/api/analizler/{rid}/baglanti").json()
        assert bag["secenekler"]["hedefler"] and bag["yeniler"]
        ilk = next((y for y in bag["yeniler"] if not y["hedef_id"]), bag["yeniler"][0])
        r = c.put(f"/api/analizler/{rid}/baglanti", json={
            "vuln_id": ilk["id"], "hedef": "node_target_leak", "entry_point": "api",
        })
        assert r.status_code == 200
        guncel = next(y for y in r.json()["yeniler"] if y["id"] == ilk["id"])
        assert guncel["hedef_id"] == "node_target_leak"
        assert guncel["entry_point"] == "api"
        assert guncel["kaynak"] == "elle"
        # Geçersiz hedef reddedilmeli
        bad = c.put(f"/api/analizler/{rid}/baglanti", json={"vuln_id": ilk["id"], "hedef": "gecersiz_hedef"})
        assert bad.status_code == 409
    finally:
        shutil.rmtree(runs.run_dir(rid), ignore_errors=True)


def test_modele_giden_prompt_ve_rapor():
    p = c.get("/api/zafiyetler/V035/prompt").json()
    assert "libc6" in p["kanit"] and p["model"] and len(p["prompt"]) > 1000
    r = c.get("/api/analizler/referans/rapor")
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    assert "36/36" in r.text and "101.44" in r.text


# --- Canlı sömürü gösterimi (#140). Lab gerektirmez: betik ve ortam durumu taklit edilir. ---

SOMURU_CIKTISI = {   # defense/canli-somuru.py --json çıktısının biçimi
    "hedef": "http://localhost:8080", "zafiyet": "V001", "zaman": "2026-12-02T21:00:00",
    "ilk_waf_modu": "On", "son_waf_modu": "On", "ok": True, "mesaj": "Zafiyet gerçek, savunma kapatıyor.",
    "savunmasiz": {"kontrol_http": 401, "saldiri_http": 200, "token_var": True, "email": "admin@juice-sh.op",
                   "rol": "admin", "token_kisa": "eyJ…abc", "ids": {"on": 1, "arka": 1, "imzalar": []},
                   "waf_modu": "DetectionOnly"},
    "savunmali": {"kontrol_http": 401, "saldiri_http": 403, "token_var": False, "ids": {"on": 1, "arka": 0, "imzalar": []},
                  "waf_modu": "On"},
    "kontroller": [{"ad": "Savunmalı: aynı saldırı engellendi", "ok": True, "detay": "HTTP 403", "zorunlu": True},
                   {"ad": "IDS iki modda da alarm üretti", "ok": False, "detay": "", "zorunlu": False}],
    "cikti": "…",
}


@pytest.fixture
def sahte_lab(monkeypatch, tmp_path):
    """Lab açık görünür, betik çağrısı taklit edilir, son sonuç geçici klasöre yazılır."""
    import threading
    from pipeline import canli_somuru
    from server import ortam_durum, somuru
    monkeypatch.setattr(somuru, "SON", tmp_path / "canli_somuru.json")
    monkeypatch.setattr(ortam_durum, "durum", lambda yenile=False: {"lab_hazir": True})
    durdur = threading.Event()
    durdur.set()

    def calistir(target, timeout=120):
        assert target["tarayici_url"].startswith("http://localhost")
        durdur.wait(5)
        return canli_somuru.Sonuc(True, SOMURU_CIKTISI["mesaj"], SOMURU_CIKTISI, "…")
    monkeypatch.setattr(canli_somuru, "calistir", calistir)
    return durdur


def _is_bitene_kadar(anahtar, sure=5):
    import time
    bitis = time.time() + sure
    while time.time() < bitis:
        i = c.get(f"/api/isler/{anahtar}").json()
        if i and i["durum"] != "calisiyor":
            return i
        time.sleep(0.05)
    raise AssertionError("iş bitmedi")


def test_somuru_sonucu_yokken(sahte_lab):
    s = c.get("/api/savunma/somuru").json()
    assert s["sonuc"] is None and s["zafiyet"]["id"] == "V001"


def test_somuru_lab_kapaliyken_baslamaz(monkeypatch):
    from server import ortam_durum
    monkeypatch.setattr(ortam_durum, "durum", lambda yenile=False: {"lab_hazir": False})
    r = c.post("/api/savunma/somuru/calistir")
    assert r.status_code == 409 and "Lab" in r.json()["detail"]


def test_somuru_akisi_ve_kilit(sahte_lab):
    from server import somuru
    sahte_lab.clear()                                     # betik "çalışırken" bekletilir
    r = c.post("/api/savunma/somuru/calistir")
    assert r.status_code == 200 and r.json()["is"] == somuru.ANAHTAR
    try:
        # Gösterim sürerken ikisi de başlamaz (gösterim WAF modunu değiştiriyor)
        assert c.post("/api/savunma/somuru/calistir").status_code == 409
        r = c.post("/api/savunma/calistir")
        assert r.status_code == 409 and "sömürü" in r.json()["detail"]
    finally:
        sahte_lab.set()
    i = _is_bitene_kadar(somuru.ANAHTAR)
    assert i["durum"] == "bitti"
    s = c.get("/api/savunma/somuru").json()["sonuc"]
    assert s == i["sonuc"]                                # kaydedilen sonuçla işin sonucu aynı
    a, b = s["fazlar"]
    assert (a["id"], a["saldiri_http"], a["sonuc"]) == ("savunmasiz", 200, "admin oturumu alındı")
    assert a["oturum"]["rol"] == "admin" and a["ids"]["arka"] == 1
    assert (b["id"], b["saldiri_http"], b["sonuc"], b["oturum"]) == ("savunmali", 403, "engellendi", None)
    assert [k["durum"] for k in s["kontroller"]] == ["ok", "uyari"]    # zorunlu olmayan → uyarı
    assert s["ok"] and not s["waf_geri_alinamadi"]


def test_somuru_waf_geri_alinamadiysa_isaretlenir():
    from server import somuru
    s = somuru.duzenle({**SOMURU_CIKTISI, "ok": False, "son_waf_modu": "?"})
    assert s["waf_geri_alinamadi"] and not s["ok"]
    assert somuru.duzenle({**SOMURU_CIKTISI, "savunmali": None})["fazlar"][0]["id"] == "savunmasiz"


def test_zafiyet_dogrulama_kanitlari_eksiksiz():
    liste = c.get("/api/zafiyetler").json()
    assert len(liste) == 36
    for z in liste:
        assert not z["emin_degil"], f"{z['id']} kaydında belirsizlik bayrağı kalmış"
        assert z["kanit"] and z["notlar"] and z["kontrol_kaniti"], z["id"]
        d = z["dogrulama"]
        assert d and d["konum"] and d["uc_nokta"] and d["kod_aciklama"] and d["kanit_dosyasi"], z["id"]
    v001 = next(z for z in liste if z["id"] == "V001")
    assert any("10160" in k for k in v001["dogrulama"]["kurallar"])
    assert v001["dogrulama"]["savunma_testi"] and v001["dogrulama"]["savunma_testi"]["beklenmeyen"] == 0
    v017 = next(z for z in liste if z["id"] == "V017")
    assert v017["dogrulama"]["savunma_testi"] and v017["dogrulama"]["savunma_testi"]["toplam"] >= 1
    v022 = next(z for z in liste if z["id"] == "V022")
    assert "jsonwebtoken" in v022["dogrulama"]["zincir"] and v022["dogrulama"]["erisilebilirlik"]
    assert v022["dogrulama"]["savunma_testi"] is None


def test_savunma_canli_sifirla(monkeypatch, tmp_path):
    from server import savunma                                   # canlı testin kayıt yolu taklit edilir
    monkeypatch.setattr(savunma, "SON_CIKTI", tmp_path / "savunma_son.log")
    (tmp_path / "savunma_son.log").write_text("eski canli kayit\n", encoding="utf-8")
    r = c.delete("/api/savunma/canli")
    assert r.status_code == 200
    assert r.json()["ok"] is True
    assert not (tmp_path / "savunma_son.log").exists()             # sıfırlama kayıt dosyasını kaldırıyor

