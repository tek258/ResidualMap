"""Canlı sömürü gösterimi (#140): defense/canli-somuru.py'yi uygulamadan (app/server/somuru.py) çalıştırır.

Betik yeniden yazılmaz, `--json` ile çağrılır. Uygulama adres ya da yük girişi almaz: betik
yalnızca config'deki izinli hedefin tarayıcı adresine (localhost:8080) betikte sabit tanımlı
V001 isteklerini gönderir. WAF'ı kısa süre gözlem moduna alır ve her durumda engelleme moduna
geri döndürür.
"""

import json
import subprocess
import sys
import time
from dataclasses import dataclass, field

from config import REPO_ROOT
from pipeline.surec import PENCERESIZ

BETIK = REPO_ROOT / "defense" / "canli-somuru.py"


@dataclass
class Sonuc:
    ok: bool
    mesaj: str
    veri: dict = field(default_factory=dict)
    cikti: str = ""
    sure: float = 0.0


def hazir_mi():
    """(ok, mesaj)"""
    if not BETIK.exists():
        return False, f"Gösterim betiği bulunamadı: {BETIK.relative_to(REPO_ROOT)}"
    return True, "Hazır."


def calistir(target, timeout=120):
    ok, mesaj = hazir_mi()
    if not ok:
        return Sonuc(False, mesaj)
    from pipeline.ortam import docker_komutu
    t0 = time.time()
    try:
        r = subprocess.run([sys.executable, str(BETIK), target["tarayici_url"], "--json",
                            "--docker", docker_komutu()],
                           cwd=BETIK.parent, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout, **PENCERESIZ)
    except subprocess.TimeoutExpired:
        return Sonuc(False, f"Gösterim {timeout} sn içinde bitmedi. WAF modunu kontrol edin: "
                            "`docker restart waf-nginx` engelleme modunu geri getirir.",
                     sure=time.time() - t0)
    satir = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
    try:
        veri = json.loads(satir)
    except ValueError:
        return Sonuc(False, "Gösterim çıktısı okunamadı.", cikti=r.stdout + r.stderr, sure=time.time() - t0)
    return Sonuc(bool(veri.get("ok")), veri.get("mesaj", ""), veri, veri.get("cikti", ""), time.time() - t0)
