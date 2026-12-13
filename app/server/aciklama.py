"""Bir zafiyetin grafikteki yerini sade Türkçe ile açıklar: nasıl ulaşılıyor, saldırgan ne elde
ediyor, neden bu varlığa gidiyor, ne durduruyor.

Kaynaklar: envanterdeki giriş kanıtı ve yetkinlik alanları (docs/yetkinlik-sozlugu.md),
graph/generate_edges.py'deki hedef eşleme kuralı ve ai/residual_risk.csv'deki kontroller.
Hiçbir değer burada hesaplanmaz; yalnızca ekibin verisi cümleye çevrilir.
"""

from .etiketler import ETKI_FIIL, GIRIS_ADI, HEDEF_ADI, KONTROL_ADI

# Challenge ve ZAP kayıtlarında saldırının hangi özellik üzerinden yapıldığı. Ekibin İngilizce/ASCII
# notlarından (entry_evidence) Türkçeleştirildi; yeni kayıtlarda kanıt metni olduğu gibi gösterilir.
OZELLIK = {
    "V001": "yönetici giriş formundaki kullanıcı adı alanı",
    "V002": "ürün aramasındaki arama terimi (doğrudan SQL sorgusuna giriyor)",
    "V003": "sipariş takip sayfasındaki sipariş numarası",
    "V004": "arama kutusu (sonuç sayfada güvenliksiz gösteriliyor)",
    "V005": "ürün API'si (ürün açıklaması kaydedilip sonra gösteriliyor)",
    "V006": "sepet API'si (sepet numarası değiştirilerek)",
    "V007": "sepet API'si (başka kullanıcının sepetine ürün ekleme)",
    "V008": "kullanıcı kayıt isteği (role=admin alanı eklenerek)",
    "V009": "herkese açık /ftp belge dizini",
    "V010": "dosya yükleme özelliği (XML dosyası)",
    "V011": "parolamı unuttum özelliği (güvenlik sorusu)",
    "V012": "profil adı güncelleme isteği (başka siteden tetiklenebiliyor)",
    "V013": "eski izin listesine sahip yönlendirme bağlantısı",
    "V014": "ön yüz koduna gömülü, yönetici rolündeki test hesabı",
    "V015": "yönetici giriş formu (zayıf parola, deneme yanılma)",
    "V016": "uygulamanın hata sayfaları",
    "V017": "bütün sayfalar (CSP başlığı yok)",
    "V018": "bütün yanıtlar (geniş CORS izni)",
    "V019": "sunucu yanıt başlıkları",
    "V020": "main.js içindeki tehlikeli JS çağrıları",
    "V021": "bütün sayfalar (COOP/COEP başlıkları yok)",
}

YETKINLIK = {
    "admin_session": "yönetici oturumu",
    "password_hashes": "parola karmaları",
    "admin_credentials": "yöneticinin düz metin parolası",
    "forged_identity": "sahte kimlik (istenen kullanıcının yerine geçme)",
    "stolen_session": "kurbanın oturumu",
    "trusted_ip": "güvenilir iç IP görünümü",
}

KAZANIM = {
    "admin_session": "Saldırgan yönetici olarak oturum açmış olur.",
    "password_hashes": "Saldırgan veritabanındaki parola karmalarını okuyabilir.",
    "admin_credentials": "Saldırgan, elindeki karmalardan yöneticinin parolasını düz metin olarak çıkarabilir.",
    "forged_identity": "Saldırgan sahte bir token üretip istediği kullanıcının, yönetici dahil, yerine geçebilir.",
    "stolen_session": "Saldırgan kurbanın oturumunu ele geçirebilir.",
    "trusted_ip": "Saldırgan isteğini güvenilir bir iç IP'den geliyormuş gibi gösterebilir.",
}

CWE_ETKISI = {
    "CWE-79": "Kurbanın tarayıcısında saldırganın betiği çalışır.",
    "CWE-639": "Saldırgan başka kullanıcıların kayıtlarını görebilir ya da değiştirebilir.",
    "CWE-548": "Gizli belgeler herkese açık dizinde listelenir.",
    "CWE-611": "Sunucudaki dosyalar XML üzerinden okunabilir.",
    "CWE-640": "Kurbanın parolası güvenlik sorusuyla sıfırlanabilir.",
    "CWE-352": "Kurbanın adına istek gönderilebilir.",
    "CWE-601": "Kullanıcı güvenilir görünen bir bağlantıyla dış siteye yönlendirilir.",
    "CWE-798": "Geçerli bir hesabın kimlik bilgileri herkesin görebileceği kodda duruyor.",
    "CWE-209": "Hata mesajları iç yapı hakkında bilgi verir.",
    "CWE-693": "Tarayıcı korumaları devre dışı kalır; diğer istemci saldırılarını kolaylaştırır.",
    "CWE-264": "Başka sitelerden yapılan istekler yanıtları okuyabilir.",
    "CWE-497": "Sunucu yazılımının sürümü dışarı sızar.",
    "CWE-749": "Tehlikeli fonksiyonlar istemci saldırılarına kapı açar.",
    "CWE-1321": "Nesne prototipi kirletilerek uygulama davranışı değiştirilebilir.",
    "CWE-94": "Şablon üzerinden sunucuda komut çalıştırılabilir.",
    "CWE-331": "Üretilen rastgele değerler tahmin edilebilir.",
    "CWE-22": "Dosya yolu dışına çıkılarak sunucuda dosya yazılabilir ya da okunabilir.",
    "CWE-176": "Unicode hilesiyle arşivden beklenmeyen dosyalar çıkarılabilir.",
    "CWE-400": "Özel hazırlanmış girdiyle işlemci tüketilip hizmet yavaşlatılabilir.",
    "CWE-476": "Hatalı istekle sunucu süreci çökertilebilir.",
    "CWE-248": "Bozuk yüklemeyle sunucu süreci çökertilebilir.",
    "CWE-122": "Bellek taşmasıyla sistemde kod çalıştırılabilir.",
    "CWE-119": "Bellek hatasıyla sistemde kod çalıştırılabilir.",
    "CWE-89": "Saldırgan veritabanına kendi sorgusunu çalıştırtır.",
    "CWE-915": "Saldırgan kendi hesabına yönetici rolü verebilir.",
    "CWE-521": "Yönetici parolası deneme yanılmayla bulunabilir.",
    "CWE-20": "Token doğrulaması atlatılabilir.",
    "CWE-328": "Parola karmaları zayıf ayarlarla üretildiği için kolayca kırılabilir.",
    "CWE-290": "IP tabanlı güven kontrolü kandırılabilir.",
    "CWE-285": "Yetkilendirme kontrolü atlatılabilir.",
}

# graph/generate_edges.py: GRANTS_TARGETS. Kazanım CWE'den önce gelir.
KAZANIM_HEDEFI = {"admin_session", "admin_credentials", "forged_identity", "stolen_session"}


def _kucuk(metin):
    return metin[:1].lower() + metin[1:] if metin else metin


CARPAN_ACIKLAMASI = {
    1.0: "doğrudan çalışma zamanında",
    0.6: "alt bağımlılık üzerinden dolaylı",
    0.25: "açıklı fonksiyon çağrılmıyor ya da işletim sistemi paketi",
    0.1: "yalnızca derleme bağımlılığı",
}


def _rota_ve_carpan(metin, kanit):
    """Statik kanıt varsa giriş rotasını ya da bağımlılığın erişilebilirlik çarpanını ekler."""
    if not kanit:
        return metin
    kk = kanit.get("kaynak_kodu", {})
    g = kk.get("giris")
    if g:
        return f"{metin} Rota: {g['rota']} — {g['kanit']}."
    c = kanit.get("erisilebilirlik_carpani")
    if c is not None and kk.get("tetikleyen_yol"):
        ne = CARPAN_ACIKLAMASI.get(c, "")
        yol = kk["tetikleyen_yol"]
        yol = yol if yol.startswith("Tetikleyen yol yok") else f"Tetikleyen yol: {yol}"
        return (f"{metin} {yol}. Yol olasılığı ×{c:.2f}"
                + (f" ({ne})." if ne else "."))
    return metin


def nasil(r, envanter, kanit=None):
    """Saldırgan bu zafiyete nasıl ulaşıyor? kanit: statik_kanitlar.json kaydı (varsa)."""
    return _rota_ve_carpan(_nasil(r, envanter), kanit)


def _nasil(r, envanter):
    gerek = r.get("requires_capability") or "none"
    if gerek != "none":
        kaynak = [v for v, s in envanter.items() if s.get("grants_capability") == gerek]
        liste = ", ".join(kaynak) or "başka bir zafiyet"
        return (f"Doğrudan bir giriş noktası yok. Bu zafiyeti kullanmak için önce {YETKINLIK.get(gerek, gerek)} "
                f"gerekiyor; bunu {liste} sağlıyor. Bu yüzden grafikte {liste} üzerinden geliyor.")
    giris = r.get("entry_point", "")
    if giris == "dependency":
        ham = r.get("entry_evidence", "").split(": ", 1)[-1]
        paket, _, ayrinti = ham.partition(";")
        paket = paket.strip()
        ayrinti = ayrinti.strip()
        if "derleme alt bagimliligi" in ayrinti:
            # Çalışma zamanında hiçbir istekle çağrılmıyor; oturum cümlesi anlamsız
            return (f"İmajda bu açıklı paket sürümü yalnızca derleme alt bağımlılığı olarak bulunuyor ({paket}); "
                    "çalışma zamanında hiçbir istekle çağrılmıyor.")
        elif "dpkg" in ayrinti or "taban paketi" in ayrinti:
            metin = f"Konteynerin işletim sistemi taban katmanında bu paket sürümü yüklü ({paket})."
        elif "cagrilmiyor" in ayrinti:
            metin = f"İmajın alt bağımlılık ağacında bu sürüm kurulu ({paket}); açıklı fonksiyon doğrudan çağrılmıyor."
        else:
            metin = f"Uygulama bu açıklı kütüphane sürümünü içeriyor ({paket}) ve ilgili modül çalışma zamanında yükleniyor."
    else:
        yer = OZELLIK.get(r["vuln_id"]) or r.get("entry_evidence", "")
        metin = f"{GIRIS_ADI.get(giris, giris)} üzerinden: {yer}."
    if r.get("auth_required") == "hayir":
        metin += " Oturum açmak gerekmiyor."
    else:
        metin += " Sıradan bir hesapla giriş yapmak yetiyor; herkes kayıt olabildiği için bu bir engel değil."
    return metin


def kazanim(r):
    """Saldırgan ne elde ediyor?"""
    return KAZANIM.get(r.get("grants_capability")) or CWE_ETKISI.get(r.get("cwe_id"), "")


def neden(r, hedefler, envanter):
    """Neden bu varlıklara gidiyor? hedefler: {hedef_düğümü: zincirdeki_sonraki_zafiyet_ya_da_None}"""
    sonuc = []
    gr = r.get("grants_capability") or "none"
    for hedef, sonraki in hedefler.items():
        ad = HEDEF_ADI.get(hedef, hedef)
        if sonraki:
            s = envanter[sonraki]
            metin = (f"Zincirle: {r['vuln_id']} ile elde edilen {YETKINLIK.get(gr, gr)}, {sonraki} ile birleşince "
                     f"{YETKINLIK.get(s.get('grants_capability'), '')} elde ediliyor. Bu da {_kucuk(ad)} demek.")
        elif r.get("hedef") == hedef and r.get("hedef_gerekcesi") and not r.get("hedef_kaynagi"):
            # Dondurulmuş envanter: hedef CWE kümesinden değil, kayıt bazlı kod/CIA kanıtından
            metin = r["hedef_gerekcesi"]
        elif gr in KAZANIM_HEDEFI:
            metin = (f"Kazandırdığı şey ({YETKINLIK[gr]}) doğrudan {_kucuk(ad)} anlamına geliyor. "
                     "Ekip kuralında kazanım, zafiyet türünden önce gelir.")
        elif r.get("cwe_id") == "CWE-89":
            metin = ("SQL enjeksiyonu giriş formunda olmadığı için oturum açtırmıyor, yalnızca veri okutuyor. "
                     "Bu yüzden ekip kuralı onu veri sızıntısına bağlıyor.")
        else:
            metin = (f"Ekibin kuralı {r.get('cwe_id')} türündeki zafiyetleri {_kucuk(ad)} hedefine bağlıyor. "
                     f"Bu türün sonucu: {_kucuk(CWE_ETKISI.get(r.get('cwe_id'), ''))}")
        sonuc.append({"hedef": ad, "metin": metin, "zincir": bool(sonraki)})
    return sorted(sonuc, key=lambda x: x["zincir"])


def durdurma(rr):
    """Ne durduruyor? rr: ai/residual_risk.csv satırı."""
    ciftler = [k.split(":") for k in (rr.get("kontroller") or "").split(", ") if ":" in k]
    if not ciftler:
        return "Bugün bu zafiyete karşı çalışan bir kontrol yok; yalnızca yama ya da kod düzeltmesiyle kapanır."
    metin = " · ".join(f"{KONTROL_ADI.get(k, k)} {ETKI_FIIL.get(e, e)}" for k, e in ciftler)
    dayanak = "testle doğrulandı" if rr.get("dayanak") == "test" else "gerekçeye dayalı"
    return f"{metin}. Toplam etkinlik %{round(float(rr['etkinlik']) * 100)} ({dayanak})."
