"""Canlı sömürü gösterimi (#140): V001 login SQLi'nin savunmasız ve savunmalı hali.

defense/canli-somuru.py betiği (app/pipeline/canli_somuru.py üzerinden) arka plan işi olarak çalışır:
WAF birkaç saniye gözlem moduna alınır, saldırı admin oturumu alır; WAF engelleme moduna döner, aynı
saldırı 403 alır. Betik yeniden yazılmaz; çıktısı ekran için düzenlenir. Son sonuç runs/_genel/ altına
yazılır, sunucu yeniden başlasa da görünür.

Uç noktalar (main.py):
  GET  /api/savunma/somuru            son sonuç ve süren iş (sayfa açılırken)
  POST /api/savunma/somuru/calistir   gösterimi başlatır; durum: GET /api/isler/canli-somuru
"""

import json
import time

from config import RUNS_DIR, TARGETS

from . import isler

ANAHTAR = "canli-somuru"
SON = RUNS_DIR / "_genel" / "canli_somuru.json"
ZAFIYET = {
    "id": "V001",
    "ad": "Giriş formunda SQL enjeksiyonu",
    "yuk": "' OR 1=1--",
    "alan": "e-posta (POST /rest/user/login, JSON)",
    "savunma": "Sanal yama SY-7 (kural 10160), CRS 942100",
    "challenge": "Login Admin",
}
FAZ_ADLARI = {
    "savunmasiz": ("Savunmasız", "WAF gözlem modunda (DetectionOnly): istek kaydedilir ama engellenmez"),
    "savunmali": ("Savunmalı", "WAF engelleme modunda (On)"),
}


def _faz(anahtar, f):
    ad, alt = FAZ_ADLARI[anahtar]
    oturum = ({"email": f.get("email"), "rol": f.get("rol"), "token_kisa": f.get("token_kisa")}
              if f.get("token_var") else None)
    return {
        "id": anahtar, "ad": ad, "alt": alt, "waf_modu": f.get("waf_modu"),
        "saldiri_http": f.get("saldiri_http"), "kontrol_http": f.get("kontrol_http"),
        "oturum": oturum,
        # Saldırı sonucu tek kelimeyle: admin oturumu alındı / engellendi / başka bir şey
        "sonuc": ("admin oturumu alındı" if oturum and oturum.get("rol") == "admin"
                  else "engellendi" if f.get("saldiri_http") == 403
                  else f"HTTP {f.get('saldiri_http')}"),
        "ids": f.get("ids"),   # {"on", "arka", "imzalar"} ya da eve.json okunamadıysa None
    }


def duzenle(veri, sure_sn=None):
    """Betiğin --json çıktısı → ekran verisi."""
    fazlar = [_faz(k, veri[k]) for k in ("savunmasiz", "savunmali") if veri.get(k)]
    return {
        "ok": bool(veri.get("ok")),
        "mesaj": veri.get("mesaj", ""),
        "zaman": veri.get("zaman"),
        "sure_sn": sure_sn,
        "hedef": veri.get("hedef"),
        "ilk_waf_modu": veri.get("ilk_waf_modu"),
        "son_waf_modu": veri.get("son_waf_modu"),
        # Ön yüz bunu kırmızı uyarı olarak göstermeli: WAF gözlem modunda kalmış olabilir
        "waf_geri_alinamadi": veri.get("son_waf_modu") not in (None, "On"),
        "fazlar": fazlar,
        "kontroller": [{"ad": k["ad"], "detay": k.get("detay", ""),
                        "durum": "ok" if k["ok"] else ("hata" if k.get("zorunlu", True) else "uyari")}
                       for k in veri.get("kontroller", [])],
        "cikti": veri.get("cikti", ""),
    }


def son_sonuc():
    if not SON.exists():
        return None
    try:
        return json.loads(SON.read_text(encoding="utf-8"))
    except ValueError:
        return None


def durum():
    i = isler.bul(ANAHTAR)
    return {"zafiyet": ZAFIYET, "sonuc": son_sonuc(), "calisma": i.ozet() if i else None}


def suruyor_mu():
    return isler.suruyor_mu(ANAHTAR)


def baslat():
    """Gösterimi arka planda başlatır. Dönüş: (başladı mı, mesaj)."""
    from pipeline import canli_somuru

    from . import ortam_durum, savunma
    if suruyor_mu():
        return False, "Gösterim zaten çalışıyor."
    if savunma.suruyor_mu():
        return False, "Savunma testi çalışıyor; bitince tekrar deneyin (test sonrası ~2 dk giriş 429 alır)."
    hazir, neden = canli_somuru.hazir_mi()
    if not hazir:
        return False, neden
    if not ortam_durum.durum(yenile=True)["lab_hazir"]:
        return False, "Lab ortamı çalışmıyor; gösterim canlı hedef gerektirir. Analizler sekmesinden ortamı başlatın."

    def _is(is_):
        is_.ilerle(None, "WAF gözlem moduna alınıyor, saldırı gönderiliyor…")
        t0 = time.time()
        s = canli_somuru.calistir(TARGETS["juice-shop"])
        if not s.veri:   # betik çıktısı okunamadı: iş hata olarak biter, ayrıntı günlükte
            is_.satir(s.cikti)
            raise RuntimeError(s.mesaj)
        sonuc = duzenle(s.veri, round(time.time() - t0, 1))
        SON.parent.mkdir(parents=True, exist_ok=True)
        SON.write_text(json.dumps(sonuc, ensure_ascii=False, indent=1), encoding="utf-8")
        is_.ilerle(1.0, sonuc["mesaj"])
        return sonuc

    isler.baslat(ANAHTAR, "Canlı sömürü gösterimi (V001)", _is)
    return True, "Başladı."
