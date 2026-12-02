"""Arka plan işleri: tarama, AI skorlama, AI bağlantı önerisi gibi uzun işler ayrı bir iş parçacığında
çalışır; sayfa yalnızca durumu sorar (GET /api/isler/<anahtar>). Sunucu kapanana kadar sürer, tarayıcı
sekmesi kapansa da devam eder. app/steps/isler.py'nin Streamlit'ten bağımsız karşılığı.

İş fonksiyonu ilerlemeyi is_.ilerle() ve is_.satir() ile bildirir, iptal isteğini is_.iptal_mi() ile denetler.
"""

import threading
import time
import traceback

CALISIYOR, BITTI, HATA, IPTAL = "calisiyor", "bitti", "hata", "iptal"


class Is:
    def __init__(self, anahtar, baslik):
        self.anahtar, self.baslik = anahtar, baslik
        self.durum, self.ilerleme, self.mesaj = CALISIYOR, None, "Başlıyor…"
        self.gunluk, self.sonuc, self.hata = [], None, ""
        self.baslangic, self.bitis = time.time(), None
        self._iptal = threading.Event()

    def ilerle(self, oran=None, mesaj=None):
        if oran is not None:
            self.ilerleme = max(0.0, min(1.0, oran))
        if mesaj:
            self.mesaj = mesaj

    def satir(self, metin, en_fazla=300):
        if metin:
            self.gunluk.append(str(metin))
            del self.gunluk[:-en_fazla]

    def iptal_mi(self):
        return self._iptal.is_set()

    def iptal_et(self):
        self._iptal.set()
        self.mesaj = "İptal ediliyor (sıradaki adımdan önce durur)…"

    def ozet(self, gunluk_satir=15):
        return {"anahtar": self.anahtar, "baslik": self.baslik, "durum": self.durum, "ilerleme": self.ilerleme,
                "mesaj": self.mesaj, "sure_sn": round((self.bitis or time.time()) - self.baslangic, 1),
                "gunluk": self.gunluk[-gunluk_satir:], "hata": self.hata,
                "sonuc": self.sonuc if self.durum != CALISIYOR else None}


_isler, _kilit = {}, threading.Lock()


def bul(anahtar):
    return _isler.get(anahtar)


def suruyor_mu(anahtar):
    i = bul(anahtar)
    return bool(i and i.durum == CALISIYOR)


def baslat(anahtar, baslik, fonk):
    """fonk(is_) ayrı iş parçacığında çalışır; dönüş değeri is_.sonuc olur. Aynı anahtarla süren iş
    varsa yenisi başlatılmaz, süren iş döner."""
    with _kilit:
        eski = _isler.get(anahtar)
        if eski and eski.durum == CALISIYOR:
            return eski
        is_ = Is(anahtar, baslik)
        _isler[anahtar] = is_

    def _calis():
        try:
            is_.sonuc = fonk(is_)
            is_.durum = IPTAL if is_.iptal_mi() else BITTI
        except Exception as e:     # noqa: BLE001 - hata sayfaya taşınır
            is_.hata = f"{type(e).__name__}: {e}"
            is_.satir(traceback.format_exc())
            is_.durum = HATA
        finally:
            is_.bitis = time.time()
            if is_.durum != HATA:
                is_.ilerleme = 1.0

    threading.Thread(target=_calis, name=f"is-{anahtar}", daemon=True).start()
    return is_


def aktifler():
    return [i.ozet(0) for i in _isler.values() if i.durum == CALISIYOR]
