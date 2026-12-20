"""ResidualMap arayüzü: FastAPI arka ucu ve derlenmiş React ön yüzü.

Çalıştırma (repo kök dizininden):
    pip install -r requirements-app.txt
    python app/server/main.py

Tarayıcıda http://localhost:8000 açılır. Sunucu yalnızca bu bilgisayardan erişilebilir (127.0.0.1).
Ön yüzün kaynağı app/web/ altındadır; derlenmiş hali app/server/static/ içinde gelir, bu yüzden
çalıştırmak için Node gerekmez.
"""

import sys
from pathlib import Path

APP_DIR = Path(__file__).resolve().parents[1]
if str(APP_DIR) not in sys.path:          # config ve pipeline modülleri app/ altında
    sys.path.insert(0, str(APP_DIR))

from fastapi import Body, FastAPI, HTTPException, Query          # noqa: E402
from fastapi.responses import FileResponse, HTMLResponse       # noqa: E402
from fastapi.staticfiles import StaticFiles                    # noqa: E402

from server import akis, isler, kaynak, ortam_durum, plan, referans, savunma, somuru, yapay_zeka   # noqa: E402

STATIC = Path(__file__).resolve().parent / "static"
HOST, PORT = "127.0.0.1", 8000

app = FastAPI(title="ResidualMap", docs_url="/api/belgeler", redoc_url=None)


def _k(analiz):
    """İstenen analizin verisi. Çalıştırma kimliği geçersizse ya da grafiği yoksa anlaşılır hata."""
    try:
        return kaynak.al(analiz or kaynak.REFERANS)
    except (ValueError, FileNotFoundError) as e:
        raise HTTPException(404, f"Bu analizin sonuçları yok: {e}")


def _hata(fonk, *a, **kw):
    try:
        return fonk(*a, **kw)
    except (ValueError, FileNotFoundError) as e:
        raise HTTPException(409, str(e))


# --- Sonuç ekranları (analiz=referans ya da çalıştırma kimliği) ---

@app.get("/api/ozet")
def ozet(analiz: str = kaynak.REFERANS):
    return referans.ozet(_k(analiz))


@app.get("/api/yollar")
def yollar(analiz: str = kaynak.REFERANS):
    return referans.yollar(_k(analiz))


@app.get("/api/grafik")
def grafik(analiz: str = kaynak.REFERANS):
    return referans.grafik(_k(analiz))


@app.get("/api/zafiyetler")
def zafiyetler(analiz: str = kaynak.REFERANS):
    return referans.zafiyetler(_k(analiz))


@app.get("/api/plan")
def plan_hesapla(analiz: str = kaynak.REFERANS, kesintisiz: bool = False):
    k = _k(analiz)
    return {**plan.planlar(k, kesintisiz), "onlemler": plan.katalog(k)}


# --- Savunma testi ---

@app.get("/api/savunma")
def savunma_sonuclari():
    return savunma.sonuclar()


@app.post("/api/savunma/calistir")
def savunma_calistir():
    basladi, mesaj = savunma.baslat()
    if not basladi:
        raise HTTPException(409, mesaj)
    return {"mesaj": mesaj}


@app.delete("/api/savunma/canli")
def savunma_sifirla():
    ok, mesaj = savunma.sifirla()
    if not ok:
        raise HTTPException(409, mesaj)
    return {"ok": True, "mesaj": mesaj}


# --- Canlı sömürü gösterimi (#140, V001) ---

@app.get("/api/savunma/somuru")
def somuru_durumu():
    """Son gösterimin sonucu (yoksa null) ve süren iş."""
    return somuru.durum()


@app.post("/api/savunma/somuru/calistir")
def somuru_calistir():
    """Gösterimi başlatır (~15 sn). İlerleme: GET /api/isler/canli-somuru; bitince sonuç işin
    `sonuc` alanında ve GET /api/savunma/somuru'da."""
    basladi, mesaj = somuru.baslat()
    if not basladi:
        raise HTTPException(409, mesaj)
    return {"mesaj": mesaj, "is": somuru.ANAHTAR}


# --- Ortam ve analizler ---

@app.get("/api/ortam")
def ortam(yenile: bool = Query(False)):
    return ortam_durum.durum(yenile)


@app.get("/api/analizler")
def analizler():
    return ortam_durum.analizler()


@app.post("/api/analizler")
def analiz_baslat(ornek: bool = Body(False, embed=True)):
    return {"id": akis.yeni(ornek)}


@app.get("/api/analizler/{run_id}")
def analiz_durumu(run_id: str):
    return _hata(akis.durum, run_id)


@app.post("/api/analizler/{run_id}/tarama")
def tarama(run_id: str, yontemler: dict = Body(..., embed=True)):
    return _hata(akis.tarama_baslat, run_id, yontemler)


@app.get("/api/analizler/{run_id}/bulgular")
def bulgular(run_id: str):
    return _hata(akis.bulgular_ozet, run_id)


@app.post("/api/analizler/{run_id}/bulgular")
def bulgular_kaydet(run_id: str, secim: str = Body(..., embed=True)):
    return _hata(akis.bulgular_kaydet, run_id, secim)


@app.get("/api/analizler/{run_id}/baglanti")
def baglanti(run_id: str):
    return _hata(akis.baglanti_tablosu, run_id)


@app.put("/api/analizler/{run_id}/baglanti")
def baglanti_elle(
    run_id: str,
    vuln_id: str = Body(...),
    hedef: str = Body(""),
    entry_point: str | None = Body(None),
    requires_capability: str | None = Body(None),
    grants_capability: str | None = Body(None),
):
    return _hata(akis.baglanti_elle_kaydet, run_id, vuln_id, hedef, entry_point, requires_capability, grants_capability)


@app.post("/api/analizler/{run_id}/baglanti-ai")
def baglanti_ai(run_id: str):
    return _hata(akis.baglanti_ai_baslat, run_id)


@app.post("/api/analizler/{run_id}/grafik")
def grafik_uret(run_id: str):
    return _hata(akis.grafik_uret, run_id)


@app.post("/api/analizler/{run_id}/skorla")
def skorla(run_id: str, hepsi: bool = Body(False, embed=True)):
    return _hata(akis.skorla_baslat, run_id, hepsi)


# --- Yerel AI ---

@app.get("/api/zafiyetler/{vid}/prompt")
def zafiyet_prompt(vid: str, analiz: str = kaynak.REFERANS):
    return _hata(yapay_zeka.prompt_bilgisi, _k(analiz), vid)


@app.post("/api/zafiyetler/{vid}/skorla")
def zafiyet_skorla(vid: str, analiz: str = kaynak.REFERANS):
    return _hata(yapay_zeka.canli_skorla, _k(analiz), vid)


@app.get("/api/plan/aciklama")
def plan_aciklamasi(analiz: str = kaynak.REFERANS, kesintisiz: bool = False, butce_sira: int = 3):
    i = isler.bul(yapay_zeka.plan_anahtari(_k(analiz), kesintisiz, butce_sira))
    return i.ozet() if i else None


@app.post("/api/plan/aciklama")
def plan_acikla(analiz: str = Body(kaynak.REFERANS), kesintisiz: bool = Body(False), butce_sira: int = Body(3)):
    return _hata(yapay_zeka.plan_acikla_baslat, _k(analiz), kesintisiz, butce_sira)


@app.get("/api/ai-iz")
def ai_izi(analiz: str = kaynak.REFERANS):
    return yapay_zeka.iz(_k(analiz)) if analiz != kaynak.REFERANS else yapay_zeka.iz(kaynak.al())


@app.get("/api/analizler/{run_id}/rapor")
def rapor(run_id: str):
    html = _hata(yapay_zeka.rapor, _k(run_id))
    return HTMLResponse(html, headers={"Content-Disposition": f'attachment; filename="residualmap-rapor-{run_id}.html"'})


# --- Ortamı başlatma ---

@app.post("/api/ortam/baslat")
def ortam_baslat():
    return ortam_durum.baslat()


@app.post("/api/ortam/durdur")
def ortam_durdur():
    return _hata(ortam_durum.durdur)


@app.get("/api/isler/{anahtar}")
def is_durumu(anahtar: str):
    """İşin durumu; böyle bir iş hiç başlatılmadıysa null (sayfa açılırken sürmekte olan işi sormak için)."""
    i = isler.bul(anahtar)
    return i.ozet() if i else None


@app.post("/api/isler/{anahtar}/iptal")
def is_iptal(anahtar: str):
    i = isler.bul(anahtar)
    if i:
        i.iptal_et()
    return {"ok": bool(i)}


@app.get("/api/{yol:path}")
def bilinmeyen_api(yol: str):
    raise HTTPException(404, f"Böyle bir uç nokta yok: /api/{yol}")


if (STATIC / "assets").exists():
    app.mount("/assets", StaticFiles(directory=STATIC / "assets"), name="assets")


@app.get("/{yol:path}")
def on_yuz(yol: str):
    """Tek sayfalık uygulama: bilinmeyen her adres index.html'e gider, yönlendirmeyi React yapar."""
    dosya = (STATIC / yol).resolve()
    if yol and dosya.is_file() and STATIC.resolve() in dosya.parents:
        return FileResponse(dosya)
    index = STATIC / "index.html"
    if not index.exists():
        raise HTTPException(503, "Ön yüz derlenmemiş: app/web klasöründe `npm install` ve `npm run build`.")
    return FileResponse(index)


def calistir(tarayici_ac=True):
    import threading
    import webbrowser

    import uvicorn
    if tarayici_ac:
        threading.Timer(1.5, lambda: webbrowser.open(f"http://localhost:{PORT}")).start()
    uvicorn.run(app, host=HOST, port=PORT, log_level="warning")


if __name__ == "__main__":
    calistir("--tarayicisiz" not in sys.argv)
