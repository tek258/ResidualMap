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

from fastapi import FastAPI, HTTPException, Query           # noqa: E402
from fastapi.responses import FileResponse                  # noqa: E402
from fastapi.staticfiles import StaticFiles                 # noqa: E402

from server import ortam_durum, plan, referans, savunma     # noqa: E402

STATIC = Path(__file__).resolve().parent / "static"
HOST, PORT = "127.0.0.1", 8000

app = FastAPI(title="ResidualMap", docs_url="/api/belgeler", redoc_url=None)


@app.get("/api/ozet")
def ozet():
    return referans.ozet()


@app.get("/api/yollar")
def yollar():
    return referans.yollar()


@app.get("/api/grafik")
def grafik():
    return referans.grafik()


@app.get("/api/zafiyetler")
def zafiyetler():
    return referans.zafiyetler()


@app.get("/api/savunma")
def savunma_sonuclari():
    return savunma.sonuclar()


@app.post("/api/savunma/calistir")
def savunma_calistir():
    basladi, mesaj = savunma.baslat()
    if not basladi:
        raise HTTPException(409, mesaj)
    return {"mesaj": mesaj}


@app.get("/api/plan")
def plan_hesapla(kesintisiz: bool = False):
    return {**plan.planlar(kesintisiz), "onlemler": plan.katalog()}


@app.get("/api/ortam")
def ortam(yenile: bool = Query(False)):
    return ortam_durum.durum(yenile)


@app.get("/api/analizler")
def analizler():
    return ortam_durum.analizler()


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
