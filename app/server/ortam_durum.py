"""Ortam durumu (Docker, lab, savunma panosu, yerel AI) ve analiz listesi.

Komutlar app/pipeline/ortam.py ve docker_check.py'den gelir; burada yalnızca sonuçları ekran için
toplanır. Docker çağrıları Windows'ta birkaç saniye sürebildiği için sonuç 30 sn önbellekte tutulur.
"""

import time

from config import GRAFANA_PANO, GRAFANA_URL, TARGETS

_ONBELLEK = {"zaman": 0.0, "veri": None}


def durum(yenile=False):
    if not yenile and _ONBELLEK["veri"] and time.time() - _ONBELLEK["zaman"] < 30:
        return _ONBELLEK["veri"]
    from pipeline import ai_skor, docker_check, ortam
    hedef = TARGETS["juice-shop"]

    if not ortam.docker_kurulu():
        docker = (False, "Kurulu değil")
    elif not ortam.docker_hazir():
        docker = (False, "Kapalı")
    else:
        docker = (True, "Çalışıyor")

    if not docker[0]:
        lab = (False, "Docker kapalı")
    else:
        servis = ortam.lab_durumu() or {}
        calisan = sum(1 for d in servis.values() if d == "running")
        beklenen = len(ortam.lab_servisleri()) or len(servis)
        acik = ortam.http_hazir(hedef["tarayici_url"])
        lab = (acik and calisan >= beklenen,
               f"{calisan}/{beklenen} servis" + ("" if acik else ", Juice Shop yanıt vermiyor"))

    pano = docker_check.grafana_durumu(GRAFANA_URL)
    ok, _, model = ai_skor.ollama_durumu()
    if ok:
        ai = (True, model)
    elif ortam.ollama_calisiyor():
        ai = (False, f"{model} yüklü değil")
    else:
        ai = (False, "Kapalı (isteğe bağlı)")

    veri = {
        "bilesenler": [
            {"id": "docker", "ad": "Docker Desktop", "ok": docker[0], "mesaj": docker[1]},
            {"id": "lab", "ad": "Lab: Juice Shop, WAF, IDS, IAM", "ok": lab[0], "mesaj": lab[1]},
            {"id": "pano", "ad": "Savunma panosu", "ok": pano.ok, "mesaj": "Açık" if pano.ok else "Kapalı"},
            {"id": "ai", "ad": "Yerel AI", "ok": ai[0], "mesaj": ai[1]},
        ],
        "lab_hazir": docker[0] and lab[0],
        "ai_hazir": ai[0],
        "pano_url": GRAFANA_PANO,
        "hedef": {"ad": hedef["ad"], "aciklama": hedef["aciklama"], "adres": hedef["tarayici_url"],
                  "imaj": hedef["imaj"]},
    }
    _ONBELLEK.update(zaman=time.time(), veri=veri)
    return veri


def analizler():
    """Referans analiz ve runs/ altındaki çalıştırmalar. "acilabilir": sonuçları sekmelerde gösterilebilir mi."""
    from pipeline import runs
    liste = [{"id": "referans", "ad": "Referans analiz", "aciklama": "Ekibin dondurulmuş envanteri · rapordaki sonuçlar",
              "tarih": None, "zafiyet": 36, "yol": 36, "acilabilir": True}]
    for m in runs.list_runs():
        adimlar = m.get("steps", {})
        g = adimlar.get("grafik", {})
        acilabilir = (runs.run_dir(m["run_id"]) / "graph" / "paths.json").exists() and "grafik" in adimlar
        son = "grafik" if "grafik" in adimlar else "bulgular" if "bulgular" in adimlar else \
              "tarama" if "tarama" in adimlar else "hedef"
        liste.append({
            "id": m["run_id"], "ad": m["run_id"],
            "aciklama": ("Örnek veri" if m.get("ornek_veri") else "Canlı tarama")
                        + ({"grafik": " · tamamlandı", "bulgular": " · grafik bekliyor", "tarama": " · bulgu seçimi bekliyor",
                            "hedef": " · tarama bekliyor"}[son]),
            "tarih": m.get("created"), "zafiyet": g.get("zafiyet"), "yol": g.get("yol"),
            "acilabilir": acilabilir, "son_adim": son,
        })
    return liste


# --- Ortamı başlatma ve durdurma (app/steps/ortam_panel.py'deki sırayla) ---

def baslat():
    """Docker Desktop → lab (savunma panosu dahil) → Ollama + model. Arka plan işi olarak çalışır."""
    from pipeline import ai_skor, docker_check, ortam
    from . import isler
    hedef_url = TARGETS["juice-shop"]["tarayici_url"]

    def _is(is_):
        sonuc = []
        is_.ilerle(0.02, "Docker Desktop")
        if not ortam.docker_kurulu():
            raise RuntimeError("Docker kurulu değil. İlk kurulum için KURULUM.md'ye bakın.")
        if not ortam.docker_hazir():
            s = ortam.docker_desktop_baslat()
            if not s.ok:
                raise RuntimeError(s.mesaj)
            is_.satir("Docker Desktop açılıyor, motorun hazır olması bekleniyor (en fazla 3 dk)…")
            if not ortam._bekle(ortam.docker_hazir, 180, aralik=4):
                raise RuntimeError("Docker 3 dakikada hazır olmadı. Docker Desktop penceresini kontrol edin.")
        sonuc.append([True, "Docker çalışıyor."])
        is_.satir("Docker çalışıyor.")

        is_.ilerle(0.2, "Lab ortamı (ilk seferde imajlar iner)")
        s = ortam.lab_baslat(lambda satir: is_.satir(satir[-200:]))
        if not s.ok:
            raise RuntimeError(s.mesaj)
        is_.ilerle(0.55, "Juice Shop'un yanıt vermesi bekleniyor")
        ok = ortam._bekle(lambda: ortam.http_hazir(hedef_url), 120)
        sonuc.append([ok, "Lab çalışıyor, Juice Shop yanıt veriyor." if ok else "Lab başladı ama Juice Shop 2 dk içinde yanıt vermedi."])

        is_.ilerle(0.7, "Savunma panosu")
        ok = ortam._bekle(lambda: docker_check.grafana_durumu(GRAFANA_URL).ok, 90)
        sonuc.append([ok, "Savunma panosu açık." if ok else "Grafana 90 sn içinde açılmadı; birazdan durumu yenileyin."])

        is_.ilerle(0.8, "Yerel AI (isteğe bağlı)")
        model = ai_skor.model_modulu().MODEL_NAME
        if not ortam.ollama_calisiyor():
            s = ortam.ollama_baslat()
            if not s.ok:
                sonuc.append([None, s.mesaj])
            elif not ortam._bekle(ortam.ollama_calisiyor, 40, aralik=2):
                sonuc.append([None, "Ollama başlatıldı ama yanıt vermedi."])
        if ortam.ollama_calisiyor():
            if not ortam.model_yuklu(model):
                is_.satir(f"{model} indiriliyor (~4.7 GB, yalnızca ilk sefer)…")
                s = ortam.model_indir(model, lambda o, m: is_.ilerle(0.8 + 0.15 * (o or 0), m))
                sonuc.append([True if s.ok else None, s.mesaj])
            if ortam.model_yuklu(model):
                is_.ilerle(0.96, "Model belleğe yükleniyor")
                s = ortam.model_isit(model)
                sonuc.append([True if s.ok else None, s.mesaj])
        for ok, mesaj in sonuc:
            is_.satir(("✓ " if ok else "• " if ok is None else "✗ ") + mesaj)
        _ONBELLEK["veri"] = None
        return sonuc

    return isler.baslat("ortam", "Ortamı başlatma", _is).ozet()


def durdur():
    from pipeline import ortam
    s = ortam.lab_durdur()
    _ONBELLEK["veri"] = None
    if not s.ok:
        raise ValueError(s.mesaj)
    return {"mesaj": s.mesaj + " Docker Desktop ve Ollama açık bırakıldı."}
