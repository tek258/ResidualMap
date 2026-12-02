"""Arayüzde görünen Türkçe adlar ve etiketler. Ekrandaki bir ifadeyi değiştirmek için buraya bakın."""

import re

HEDEF_ADI = {
    "node_target_admin": "Yönetici erişimi",
    "node_target_rce": "Kod çalıştırma",
    "node_target_account_takeover": "Hesap ele geçirme",
    "node_target_leak": "Veri sızıntısı",
    "node_target_dos": "Hizmet kesintisi",
}
HEDEF_SIRASI = ["node_target_admin", "node_target_account_takeover", "node_target_leak",
                "node_target_dos", "node_target_rce"]

GIRIS_ADI = {
    "login": "Giriş formu",
    "search": "Arama kutusu",
    "api": "API",
    "web": "Web arayüzü",
    "dependency": "Bağımlılık",
}
GIRIS_SIRASI = ["login", "search", "web", "api", "dependency"]

KONTROL_ADI = {"waf": "WAF", "sanal_yama": "Sanal yama", "ids": "IDS", "iam": "IAM",
               "segmentasyon": "Segmentasyon"}
ETKI_FIIL = {"engeller": "engelliyor", "azaltir": "azaltıyor", "tespit_eder": "tespit ediyor"}

ONLEM_TURU = {"yama": "Paket yaması", "kod": "Kod düzeltmesi", "yapilandirma": "Yapılandırma"}
KESINTI = {"var": "Kesinti gerekir", "dusuk": "Kısa kesinti", "yok": "Kesintisiz"}

KAYNAK_ADI = {"challenges.json": "Challenge", "zap_baseline.json": "ZAP", "trivy.json": "Trivy"}


def zorluk(efor_saat):
    """Saat yerine gösterilen zorluk etiketi."""
    if efor_saat <= 2:
        return "Kolay"
    if efor_saat <= 4:
        return "Orta"
    return "Zor"


# Envanterdeki adlar ASCII yazılmış; ekranda Türkçe karakterlerle gösterilir.
_DUZELT = {
    "Acikta": "Açıkta", "urun arama": "ürün arama", "login formu": "giriş formu",
    "Ayrintili hata mesaji": "Ayrıntılı hata mesajı", "yonlendirme": "yönlendirme",
    "Acik ": "Açık ", "CSP basligi yok": "CSP başlığı yok", "profil islemi": "profil işlemi",
    "admin kaydi": "admin kaydı", "siparis takip": "sipariş takip",
    "Server basliginda surum bilgisi sizintisi": "Server başlığında sürüm bilgisi",
    "fonksiyonlari": "fonksiyonları", "Zayif": "Zayıf", "parolasi": "parolası",
    "guvenlik": "güvenlik", "sifre": "şifre", "sifirlama": "sıfırlama",
    "basliklari": "başlıkları",
}


def gorunen_ad(ad):
    """Envanter adını ekranda gösterilecek kısa ve Türkçe karakterli hale getirir."""
    ad = re.sub(r"\s*\(.*?\)\s*$", "", ad)
    if len(ad) > 34 and " - " in ad:
        ad = ad.split(" - ")[0]
    for eski, yeni in _DUZELT.items():
        ad = ad.replace(eski, yeni)
    return ad
