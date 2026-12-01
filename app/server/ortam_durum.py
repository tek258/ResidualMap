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
