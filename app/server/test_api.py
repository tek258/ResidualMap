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
    assert o["yol_riski"] == pytest.approx(154.8, abs=0.05)
    assert o["kesilenler_testle"] is True
    # Bütün önlemler alınınca: tamamen açık zafiyet kalmaz, 24'ü yalnızca zayıflar (plan aşaması, 0.63 < 0.9)
    assert o["en_fazla"] == {"onlem": 15, "yol_riski": 64.3, "acik": 0, "zayifladi": 24, "kesildi": 12,
                             "tam_kapanmayan": 24}


def test_grafik_repodaki_grafikle_ayni():
    g = c.get("/api/grafik").json()
    assert len(g["kenarlar"]) == 72                       # graph/edges.json
    assert len(g["yollar"]) == 36
    assert len(g["dugumler"]) == 36 + 5 + 5               # zafiyet + giriş + varlık
    zincir = [d for d in g["dugumler"] if d["id"] == "V025"][0]
    assert zincir["x"] > [d for d in g["dugumler"] if d["id"] == "V002"][0]["x"]   # V002 → V025 zinciri


def test_plan_hedefleri():
    p = c.get("/api/plan").json()
    assert p["taban_yol_riski"] == pytest.approx(154.85, abs=0.01)
    yuzde30 = p["planlar"][2]
    assert yuzde30["hedef"] == 30 and len(yuzde30["adimlar"]) == 6
    assert yuzde30["yol_riski"] == pytest.approx(108.01, abs=0.01)
    assert p["en_fazla_yuzde"] == 58
    for plan in p["planlar"]:                             # her plan hedefini gerçekten tutturuyor
        if plan["ulasilabilir"] and plan["hedef"]:
            assert plan["yol_riski"] <= p["taban_yol_riski"] * (1 - plan["hedef"] / 100) + 1e-6


def test_kesintisiz_planda_kesinti_gerektiren_onlem_yok():
    p = c.get("/api/plan?kesintisiz=true").json()
    assert p["en_fazla_yuzde"] == 45
    assert not p["planlar"][4]["ulasilabilir"]            # %50 bu modda ulaşılamaz
    for plan in p["planlar"]:
        for a in plan.get("adimlar", []):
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
        assert p["yontem"] == "açgözlü" and p["planlar"][2]["ulasilabilir"]
        assert len(c.get(f"/api/zafiyetler?analiz={rid}").json()) == 61
        # Envanter seçimiyle aynı çalıştırma referans sayılarını verir
        c.post(f"/api/analizler/{rid}/bulgular", json={"secim": "envanter"})
        c.post(f"/api/analizler/{rid}/grafik")
        o = c.get(f"/api/ozet?analiz={rid}").json()
        assert (o["zafiyet"], o["yol"]) == (36, 36)
        assert o["durum"] == {"acik": 19, "zayifladi": 4, "kesildi": 13}
    finally:
        shutil.rmtree(runs.run_dir(rid), ignore_errors=True)


def test_gecersiz_analiz_kimligi():
    assert c.get("/api/ozet?analiz=../../etc").status_code == 404
    assert c.get("/api/analizler/yok-boyle").status_code in (404, 409)


def test_modele_giden_prompt_ve_rapor():
    p = c.get("/api/zafiyetler/V035/prompt").json()
    assert "libc6" in p["kanit"] and p["model"] and len(p["prompt"]) > 1000
    assert c.get("/api/analizler/referans/rapor").status_code == 409    # rapor çalıştırma için
