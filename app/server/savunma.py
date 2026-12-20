"""Savunma testi sonuçları: defense/test-waf.sh çıktısının ekran için gruplanması.

Bir çalıştırmada test yapıldıysa onun çıktısı (runs/<id>/meta.json), yoksa ekibin kayıtlı çıktısı
(inventory/raw/after_controls/test-waf.log) kullanılır. Betik yeniden yazılmaz; yalnızca çıktısı okunur.
"""

import re
from functools import lru_cache

from config import RAW_DIR

KAYIT = RAW_DIR / "after_controls" / "test-waf.log"
KAYIT_NOTU = RAW_DIR / "after_controls" / "README.md"

# Test grubu başlığı → (kategori, başlık, açıklama)
GRUPLAR = {
    "Normal trafik": ("waf", "Normal trafik", "Saldırı olmayan istekler engellenmemeli"),
    "Test payload'ları (kendi lab'ımız)": ("waf", "Genel saldırı imzaları", "OWASP CRS kuralları"),
    "V001": ("yama", "V001 · Giriş formunda SQL enjeksiyonu", "JSON gövdesinde, e-posta alanında"),
    "V002": ("yama", "V002 · Ürün aramasında SQL enjeksiyonu", "Sanal yama SY-6 · meşru tırnaklı arama engellenmemeli"),
    "V003": ("yama", "V003 · Sipariş takibinde XSS", "Yol içinde gönderilen yük"),
    "V005": ("yama", "V005 · Ürün API'sinde kayıtlı XSS", "Açıklama alanında"),
    "V008": ("yama", "V008 · Kayıtta yönetici rolü atama", "Sanal yama SY-2"),
    "V013": ("yama", "V013 · Eski izin listesiyle yönlendirme", "Sanal yama SY-3"),
    "V010": ("yama", "V010 · Dosya yüklemede XXE", "Sanal yama SY-4"),
    "V012": ("yama", "V012 · Profil güncellemede CSRF", "Sanal yama SY-5"),
    "V017, V021": ("baslik", "V017, V021 · Güvenlik başlıkları", "CSP, COOP, COEP, CORP"),
    "V018": ("baslik", "V018 · CORS", "Başka sitelere izin verilmiyor"),
    "V016": ("hata", "V016 · Hata sayfası", "Yığın izi sızmıyor"),
    "V015, V011": ("hiz", "V015, V011 · Hız sınırı", "Deneme yanılma ve parola sıfırlama"),
}
KATEGORILER = [
    ("waf", "WAF", "Bütün isteklere uygulanan genel kurallar"),
    ("yama", "Zafiyete özel sanal yamalar", "Grafikteki zafiyetler için yazılmış kurallar; her birinin yanında bir kontrol isteği var"),
    ("baslik", "Güvenlik başlıkları ve CORS", "Tarayıcı korumaları açık mı?"),
    ("hata", "Hata sayfası", "Hata durumunda iç yapı sızıyor mu?"),
    ("hiz", "Hız sınırı", "Deneme yanılma durduruluyor mu?"),
]


def _sonuc(etiket, sonuc):
    """(tür, kısa sonuç). Tür: saldiri | sinir | kontrol | dogrulama."""
    m = re.match(r"HTTP (\d+)", sonuc)
    kod = m.group(1) if m else None
    kontrol = "kontrol" in etiket.lower()
    if kod == "403" and not kontrol:
        return "saldiri", "403 · engellendi"
    if "tanesi 429" in sonuc:
        n = re.search(r"(\d+) tanesi", sonuc).group(1)
        d = re.search(r"(\d+) denemede", etiket)
        return "sinir", f"{n}/{d.group(1) if d else '?'} deneme sınırlandı"
    if kod == "429":
        return "sinir", "429 · atlatılamadı" if "XFF" in etiket else "429 · sınırlandı"
    if kontrol:
        return "kontrol", f"{kod} · normal yanıt" if kod else "normal yanıt"
    if "yığın izi yok" in sonuc:
        return "dogrulama", f"{kod} · yığın izi yok"
    if "Access-Control-Allow-Origin yok" in sonuc:
        return "dogrulama", "izin başlığı yok"
    if sonuc.startswith(("Content-Security", "Cross-Origin")):
        return "dogrulama", "başlık var"
    if re.match(r"[0-9a-f]{16}", sonuc):
        return "dogrulama", "özet eşleşiyor"
    if kod:
        return "kontrol", f"{kod} · normal yanıt"
    return "dogrulama", "doğrulandı"


def ayristir(metin):
    gruplar, simdiki = [], None
    for satir in metin.splitlines():
        if satir.startswith("== "):
            baslik = satir.strip("= ").strip()
            anahtar = baslik.split(":")[0] if baslik.startswith("V") else baslik
            kat, ad, alt = GRUPLAR.get(anahtar, ("waf", baslik, ""))
            simdiki = {"kategori": kat, "ad": ad, "alt": alt, "testler": []}
            gruplar.append(simdiki)
        elif "->" in satir and simdiki is not None:
            etiket, sonuc = (x.strip() for x in satir.split("->", 1))
            beklenen_disi = not sonuc.rstrip().endswith("OK")
            sonuc = re.sub(r"\s+OK$", "", sonuc).strip()
            tur, kisa = _sonuc(etiket, sonuc)
            etiket = re.sub(r"^V0\d\d\s+", "", etiket).replace("kontrol:", "Kontrol isteği:").strip()
            simdiki["testler"].append({"ad": etiket[:1].upper() + etiket[1:], "tur": tur, "sonuc": kisa,
                                       "beklenmeyen": beklenen_disi})
    return gruplar


@lru_cache(maxsize=1)
def kayitli():
    tarih = ""
    if KAYIT_NOTU.exists():
        m = re.search(r"\*\*Tarih:\*\*\s*(.+?)\s*$", KAYIT_NOTU.read_text(encoding="utf-8"), re.M)
        tarih = m.group(1) if m else ""
    return _ozetle(KAYIT.read_text(encoding="utf-8"),
                   "defense/test-waf.sh, kayıtlı çıktı" + (f" ({tarih})" if tarih else ""))


@lru_cache(maxsize=1)
def zafiyet_testleri():
    """Kayıtlı test-waf.sh gruplarını vuln_id bazında özetler (KanitPaneli bağlantısı için)."""
    veri = kayitli()
    sonuc = {}
    for kat in veri["kategoriler"]:
        for g in kat["gruplar"]:
            vidler = re.findall(r"V\d{3}", g["ad"])
            if not vidler or not g["testler"]:
                continue
            ozet = {
                "grup": g["ad"],
                "toplam": len(g["testler"]),
                "beklenmeyen": sum(1 for t in g["testler"] if t["beklenmeyen"]),
                "ozet": [f"{t['ad']} → {t['sonuc']}" for t in g["testler"]],
                "kaynak": veri["kaynak"],
            }
            for vid in vidler:
                sonuc[vid] = ozet
    return sonuc


# --- Canlı çalıştırma ---
# Test ~30 sn sürer; arka planda çalışır, sayfa durumu sorar. Son canlı çıktı runs/_genel/ altına
# yazılır; sunucu yeniden başlasa da son sonuç görünür.

import threading       # noqa: E402
import time            # noqa: E402

from config import RUNS_DIR, TARGETS      # noqa: E402

SON_CIKTI = RUNS_DIR / "_genel" / "savunma_son.log"
_canli = {"durum": "bos", "baslangic": None, "mesaj": ""}
_kilit = threading.Lock()


def _ozetle(metin, kaynak):
    gruplar = ayristir(metin)
    testler = [t for g in gruplar for t in g["testler"]]
    say = {k: sum(1 for t in testler if t["tur"] == k) for k in ("saldiri", "sinir", "kontrol", "dogrulama")}
    return {
        "kaynak": kaynak, "toplam": len(testler), "engellenen": say["saldiri"], "normal": say["kontrol"],
        "dogrulanan": say["dogrulama"] + say["sinir"],
        "beklenmeyen": sum(1 for t in testler if t["beklenmeyen"]),
        "kategoriler": [{"id": k, "ad": ad, "alt": alt, "gruplar": [g for g in gruplar if g["kategori"] == k]}
                        for k, ad, alt in KATEGORILER],
    }


def sonuclar():
    """Son canlı çalıştırma varsa onun, yoksa kayıtlı çıktının sonucu ve canlı çalıştırmanın durumu."""
    if SON_CIKTI.exists():
        zaman = time.strftime("%d.%m.%Y %H:%M", time.localtime(SON_CIKTI.stat().st_mtime))
        veri = _ozetle(SON_CIKTI.read_text(encoding="utf-8"), f"defense/test-waf.sh, canlı çalıştırma ({zaman})")
        veri["canli_sonuc"] = True
    else:
        veri = {**kayitli(), "canli_sonuc": False}
    return {**veri, "calisma": dict(_canli)}


def suruyor_mu():
    return _canli["durum"] == "calisiyor"


def baslat():
    """Testi arka planda başlatır. Dönüş: (başladı mı, mesaj)."""
    from pipeline import saldiri_testi
    from . import ortam_durum, somuru
    with _kilit:
        if _canli["durum"] == "calisiyor":
            return False, "Test zaten çalışıyor."
        if somuru.suruyor_mu():   # ikisi de lab'a istek gönderir; gösterim WAF modunu değiştirir
            return False, "Canlı sömürü gösterimi çalışıyor; bitince tekrar deneyin."
        hazir, neden = saldiri_testi.hazir_mi()
        if not hazir:
            return False, neden
        if not ortam_durum.durum(yenile=True)["lab_hazir"]:
            return False, "Lab ortamı çalışmıyor; test canlı hedef gerektirir. Analizler sekmesinden ortamı başlatın."
        _canli.update(durum="calisiyor", baslangic=time.time(), mesaj="Test istekleri gönderiliyor…")

    def _is():
        try:
            s = saldiri_testi.calistir(TARGETS["juice-shop"])
            if s.cikti and s.satirlar:
                SON_CIKTI.parent.mkdir(parents=True, exist_ok=True)
                SON_CIKTI.write_text(s.cikti, encoding="utf-8")
            _canli.update(durum="bitti" if s.satirlar else "hata", mesaj=s.mesaj)
        except Exception as e:   # noqa: BLE001 - hata sayfada gösterilir
            _canli.update(durum="hata", mesaj=f"{type(e).__name__}: {e}")

    threading.Thread(target=_is, name="savunma-testi", daemon=True).start()
    return True, "Başladı."


def sifirla():
    """Canlı test sonuçlarını kayıtlı referans çıktıya döndürür. Dönüş: (sıfırlandı mı, mesaj)."""
    with _kilit:
        if _canli["durum"] == "calisiyor":
            return False, "Test çalışırken sıfırlanamaz."
        if SON_CIKTI.exists():
            SON_CIKTI.unlink(missing_ok=True)
        _canli.update(durum="bos", baslangic=None, mesaj="")
        return True, "Kayıtlı referans çıktısına dönüldü."
