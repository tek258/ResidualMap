#!/usr/bin/env python3
"""Canlı sömürü gösterimi (#140): V001 login SQLi, savunmasız ve savunmalı hali. Yalnızca kendi lab'ımız.

Ne yapar:
  0. Ön kontrol: WAF ve Suricata konteynerleri çalışıyor mu, WAF şu an hangi modda, giriş
     uç noktası hız sınırında mı (test-waf.sh'tan hemen sonra ~2 dk 429 döner).
  1. Savunmasız: WAF'ı kısa süre gözlem moduna (DetectionOnly) alır. Giriş formunun e-posta
     alanına ' OR 1=1-- gönderilir; şifre bilinmeden admin token'ı alınır. Token çözülüp
     e-posta ve rol gösterilir.
  2. Savunmalı: WAF engelleme moduna (On) döner. Aynı istek 403 alır (SY-7, kural 10160).
  Her iki fazda aynı uç noktaya zararsız bir kontrol isteği (yanlış şifre) gider: 401 beklenir,
  yani WAF normal girişi engellemiyor.

WAF modu nasıl değişir: konteyner yeniden oluşturulmaz. Konteynerin içindeki işlenmiş
ModSecurity ayarında (/etc/modsecurity.d) SecRuleEngine satırı değiştirilir ve
`nginx -s reload` yapılır. Suricata WAF'ın ağını paylaştığı için (network_mode: service:waf)
WAF konteyneri yeniden oluşturulsaydı Suricata'nın ağı kopardı; reload'da kopmaz.
Konteyner yeniden başlarsa ayar compose'daki MODSEC_RULE_ENGINE=On'dan yeniden üretilir.
Betik hangi noktada durursa dursun (hata, Ctrl+C) WAF'ı engelleme moduna geri alır.

IDS kanıtı: Suricata'nın yerel kuralı (sid 9000004, POST gövdesinde 1=1) her iki fazda da
alarm üretir. Alarmın görüldüğü bacak eve.json'daki adreslerden çıkarılır: savunmasız fazda
istek arka bacağa (Juice Shop, 172.30.2.0/24) da geçer, savunmalı fazda yalnızca ön bacakta
kalır.

Yalnızca standart kütüphane. Çıkış kodu: hepsi beklenen sonuçtaysa 0, değilse 1; WAF engelleme
moduna geri alınamadıysa 2.
Kullanım: python canli-somuru.py [http://localhost:8080] [--json] [--kayit [DOSYA]]
"""
import argparse
import base64
import datetime
import ipaddress
import json
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BURASI = Path(__file__).resolve().parent
EVE = BURASI / "suricata" / "logs" / "eve.json"
VARSAYILAN_KAYIT = BURASI.parent / "inventory" / "raw" / "after_controls" / "canli-somuru.log"

WAF_KONTEYNER = "waf-nginx"        # docker-compose.yml: container_name
IDS_KONTEYNER = "lab-suricata"
IZINLI_HOSTLAR = {"localhost", "127.0.0.1"}
ARKA_AG = ipaddress.ip_network("172.30.2.0/24")   # backend: WAF -> Juice Shop bacağı

GIRIS = "/rest/user/login"
SALDIRI = {"email": "' OR 1=1--", "password": "x"}            # Juice Shop eğitim challenge'ı: Login Admin
KONTROL = {"email": "ayse@ornek.com", "password": "yanlis-sifre"}   # test-waf.sh ile aynı
IDS_SID = 9000004                                               # local.rules: POST gövdesinde 1=1
IDS_BEKLEME = 8                                                  # sn, eve.json'a yazılması için

# Konteynerin içinde çalışır. Dosya `cat >` ile yazılır: inode ve sahiplik korunur, böylece
# konteyner yeniden başlayınca imajın giriş betiği ayarı yine üretebilir.
MOD_YAZ = r"""set -e
F=$(grep -rlE '^[[:space:]]*SecRuleEngine[[:space:]]+(On|Off|DetectionOnly)[[:space:]]*$' /etc/modsecurity.d || true)
[ -n "$F" ] || { echo "SecRuleEngine satiri bulunamadi (/etc/modsecurity.d)" >&2; exit 3; }
# Override dosyasi en son yuklenir ve gecerli degeri belirler; varsa yalnizca ona dokunulur
O=$(echo "$F" | grep override || true)
[ -n "$O" ] && F=$O
for f in $F; do
  sed -E 's/^([[:space:]]*SecRuleEngine[[:space:]]+)(On|Off|DetectionOnly)[[:space:]]*$/\1__MOD__/' "$f" > /tmp/rm-modsec.tmp
  cat /tmp/rm-modsec.tmp > "$f"
done
rm -f /tmp/rm-modsec.tmp
"""
MOD_OKU = r"grep -rHE '^[[:space:]]*SecRuleEngine[[:space:]]+' /etc/modsecurity.d || true"
NGINX_YENILE = "nginx -t -q && nginx -s reload"


class LabHatasi(Exception):
    pass


# ----------------------------------------------------------------------------- docker
class Docker:
    def __init__(self, komut):
        self.komut = komut
        self.bayrak = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0

    def calistir(self, args, timeout=30):
        try:
            return subprocess.run([self.komut, *args], capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", timeout=timeout, creationflags=self.bayrak)
        except FileNotFoundError:
            raise LabHatasi(f"Docker komutu bulunamadı: {self.komut}")
        except subprocess.TimeoutExpired:
            raise LabHatasi(f"Docker yanıt vermedi: docker {' '.join(args[:2])}")

    def sh(self, konteyner, betik, kok=False, timeout=30):
        r = self.calistir(["exec", *(["-u", "0"] if kok else []), konteyner, "sh", "-c", betik], timeout)
        if r.returncode != 0:
            raise LabHatasi(f"{konteyner}: {(r.stderr or r.stdout).strip() or 'çıkış kodu ' + str(r.returncode)}")
        return r.stdout

    def durum(self, konteyner):
        """(çalışıyor mu, başlama zamanı). Konteyner yoksa (False, '')."""
        r = self.calistir(["inspect", "-f", "{{.State.Running}}|{{.State.StartedAt}}", konteyner])
        if r.returncode != 0:
            return False, ""
        calisiyor, _, baslama = r.stdout.strip().partition("|")
        return calisiyor == "true", baslama


def waf_modu(docker):
    """İşlenmiş ayardaki SecRuleEngine değerleri: {dosya: değer}."""
    satirlar = docker.sh(WAF_KONTEYNER, MOD_OKU)
    degerler = {}
    for satir in satirlar.splitlines():
        dosya, _, kalan = satir.partition(":")
        parca = kalan.split()
        if len(parca) >= 2:
            degerler[dosya] = parca[1]
    return degerler


def etkin_mod(degerler):
    """Override dosyası en son yüklenir ve geçerli değeri belirler; yoksa son dosya."""
    if not degerler:
        return "?"
    for dosya, deger in degerler.items():
        if "override" in dosya:
            return deger
    return list(degerler.values())[-1]


def waf_modu_ayarla(docker, mod):
    assert mod in ("On", "DetectionOnly")
    betik = MOD_YAZ.replace("__MOD__", mod)
    try:
        docker.sh(WAF_KONTEYNER, betik)
    except LabHatasi as e:
        if "denied" not in str(e).lower() and "izin" not in str(e).lower():
            raise
        docker.sh(WAF_KONTEYNER, betik, kok=True)   # dosya root'a aitse; cat > sahipliği korur
    docker.sh(WAF_KONTEYNER, NGINX_YENILE)
    time.sleep(2)   # reload'da eski işçiler bitene kadar
    simdi = etkin_mod(waf_modu(docker))
    if simdi != mod:
        raise LabHatasi(f"WAF modu {mod} yapılamadı (şu an: {simdi})")
    return simdi


# ------------------------------------------------------------------------------- http
def giris_istegi(base, govde):
    """(HTTP kodu, JSON gövde ya da None)"""
    istek = urllib.request.Request(base + GIRIS, data=json.dumps(govde).encode(), method="POST",
                                   headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(istek, timeout=15) as y:
            kod, ham = y.status, y.read()
    except urllib.error.HTTPError as e:
        kod, ham = e.code, e.read()
    except urllib.error.URLError as e:
        raise LabHatasi(f"Hedefe ulaşılamadı ({base}): {e.reason}")
    try:
        return kod, json.loads(ham.decode("utf-8", "replace"))
    except ValueError:
        return kod, None


def jwt_coz(token):
    """İmza doğrulanmadan yük kısmı (yalnızca göstermek için)."""
    try:
        yuk = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(yuk + "=" * (-len(yuk) % 4)))
    except (IndexError, ValueError):
        return {}


# -------------------------------------------------------------------------------- ids
def eve_boyutu():
    try:
        return EVE.stat().st_size
    except OSError:
        return None


def ids_alarmlari(baslangic, iki_bacak, bekle=IDS_BEKLEME):
    """eve.json'da `baslangic` baytından sonra giriş uç noktasına ait yeni alarmlar:
    {"on": n, "arka": m, "imzalar": [...]}. eve.json yoksa None.
    iki_bacak: istek Juice Shop'a da geçtiyse (savunmasız faz) arka bacak alarmı da beklenir;
    geçmediyse ön bacak alarmından sonra 2 sn daha bakılır (geç yazılan arka alarm kaçmasın)."""
    if baslangic is None:
        return None
    bitis = time.time() + bekle
    ilk_on = None
    while True:
        sonuc = {"on": 0, "arka": 0, "imzalar": []}
        try:
            with open(EVE, "rb") as f:
                f.seek(baslangic)
                for satir in f:
                    try:
                        olay = json.loads(satir)
                    except ValueError:
                        continue
                    if olay.get("event_type") != "alert":
                        continue
                    sid = olay.get("alert", {}).get("signature_id")
                    url = (olay.get("http") or {}).get("url", "")
                    if sid != IDS_SID and not url.lower().startswith(GIRIS):
                        continue
                    arka = any(_arka_mi(olay.get(k)) for k in ("src_ip", "dest_ip"))
                    sonuc["arka" if arka else "on"] += 1
                    imza = olay["alert"].get("signature", str(sid))
                    if imza not in sonuc["imzalar"]:
                        sonuc["imzalar"].append(imza)
        except OSError:
            return None
        if sonuc["on"] and ilk_on is None:
            ilk_on = time.time()
        if iki_bacak:
            yeterli = sonuc["on"] and sonuc["arka"]
        else:
            yeterli = ilk_on is not None and time.time() >= ilk_on + 2
        if yeterli or time.time() >= bitis:
            return sonuc
        time.sleep(1)


def _arka_mi(ip):
    try:
        return ipaddress.ip_address(ip) in ARKA_AG
    except (TypeError, ValueError):
        return False


# ---------------------------------------------------------------------------- akış
class Rapor:
    def __init__(self, sessiz):
        self.sessiz = sessiz
        self.kontroller = []
        self.satirlar = []

    def yaz(self, metin=""):
        self.satirlar.append(metin)
        if not self.sessiz:
            print(metin, flush=True)

    def kontrol(self, ad, ok, detay="", zorunlu=True):
        self.kontroller.append({"ad": ad, "ok": bool(ok), "detay": detay, "zorunlu": zorunlu})
        isaret = "OK  " if ok else ("HATA" if zorunlu else "UYARI")
        self.yaz(f"[{isaret}] {ad}" + (f"  ({detay})" if detay else ""))
        return ok


def faz(base, rapor, baslik, iki_bacak):
    """Kontrol isteği + saldırı isteği; IDS alarmlarıyla birlikte."""
    rapor.yaz(f"\n== {baslik} ==")
    eve0 = eve_boyutu()
    kontrol_kod, _ = giris_istegi(base, KONTROL)
    saldiri_kod, govde = giris_istegi(base, SALDIRI)
    sonuc = {"kontrol_http": kontrol_kod, "saldiri_http": saldiri_kod}
    token = ((govde or {}).get("authentication") or {}).get("token")
    if token:
        veri = jwt_coz(token).get("data", {})
        sonuc.update(token_var=True, email=veri.get("email"), rol=veri.get("role"),
                     token_kisa=token[:24] + "…" + token[-8:])
    else:
        sonuc["token_var"] = False
    rapor.yaz(f"kontrol (yanlış şifre)      -> HTTP {kontrol_kod}")
    rapor.yaz(f"saldırı (email: ' OR 1=1--) -> HTTP {saldiri_kod}"
              + (f", token: {sonuc['email']} / rol: {sonuc['rol']}" if token else ""))
    sonuc["ids"] = ids_alarmlari(eve0, iki_bacak)
    if sonuc["ids"] is not None:
        rapor.yaz(f"IDS alarmı (giriş uç noktası): ön bacak {sonuc['ids']['on']}, "
                  f"arka bacak (Juice Shop) {sonuc['ids']['arka']}")
    return sonuc


def calistir(base, docker, rapor):
    sonuc = {"hedef": base, "zafiyet": "V001", "kural": "SY-7 (10160), CRS 942100",
             "zaman": datetime.datetime.now().isoformat(timespec="seconds")}

    # --- 0. Ön kontrol ---
    rapor.yaz("== Ön kontrol ==")
    waf_ok, _ = docker.durum(WAF_KONTEYNER)
    ids_ok, ids_baslama = docker.durum(IDS_KONTEYNER)
    rapor.kontrol("WAF konteyneri çalışıyor", waf_ok, WAF_KONTEYNER)
    rapor.kontrol("Suricata konteyneri çalışıyor", ids_ok, IDS_KONTEYNER)
    if not (waf_ok and ids_ok):
        raise LabHatasi("Lab çalışmıyor: defense/ klasöründe `docker compose up -d`.")
    ilk_mod = etkin_mod(waf_modu(docker))
    sonuc["ilk_waf_modu"] = ilk_mod
    if ilk_mod == "?":
        raise LabHatasi("WAF ayarında SecRuleEngine satırı bulunamadı (/etc/modsecurity.d). "
                        "WAF imajı değişmiş olabilir; WAF moduna dokunulmadı.")
    rapor.yaz(f"WAF modu (başlangıç): {ilk_mod}"
              + ("" if ilk_mod == "On" else "  (engelleme modunda değil; gösterim sonunda On'a alınacak)"))
    kod, _ = giris_istegi(base, KONTROL)
    if kod == 429:
        raise LabHatasi("Giriş uç noktası hız sınırında (429). test-waf.sh'tan sonra ~2 dk bekleyip "
                        "tekrar deneyin. WAF moduna dokunulmadı.")
    if eve_boyutu() is None:
        rapor.yaz(f"Not: {EVE.relative_to(BURASI.parent)} okunamadı; IDS alarmları sayılmayacak "
                  "(Suricata'nın çalıştığı yine denetlenir).")

    # --- 1. Savunmasız / 2. Savunmalı ---
    try:
        waf_modu_ayarla(docker, "DetectionOnly")
        sonuc["savunmasiz"] = a = faz(base, rapor, "1. Savunmasız: WAF gözlem modunda (DetectionOnly)", True)
        a["waf_modu"] = "DetectionOnly"
    finally:
        # Ne olursa olsun engelleme moduna dön
        rapor.yaz("\nWAF engelleme moduna (On) alınıyor…")
        try:
            sonuc["son_waf_modu"] = waf_modu_ayarla(docker, "On")
        except LabHatasi as e:
            sonuc["son_waf_modu"] = "?"
            rapor.kontrol("WAF engelleme modunda", False, str(e))
            raise
    sonuc["savunmali"] = b = faz(base, rapor, "2. Savunmalı: WAF engelleme modunda (On)", False)
    b["waf_modu"] = "On"

    # --- Değerlendirme ---
    rapor.yaz("\n== Sonuç ==")
    rapor.kontrol("Savunmasız: saldırı admin oturumu aldı",
                  a["saldiri_http"] == 200 and a.get("rol") == "admin",
                  f"HTTP {a['saldiri_http']}" + (f", {a['email']} / {a['rol']}" if a["token_var"] else ", token yok"))
    rapor.kontrol("Savunmalı: aynı saldırı engellendi", b["saldiri_http"] == 403 and not b["token_var"],
                  f"HTTP {b['saldiri_http']}")
    rapor.kontrol("Kontrol isteği iki modda da geçti (yanlış pozitif yok)",
                  a["kontrol_http"] == 401 and b["kontrol_http"] == 401,
                  f"HTTP {a['kontrol_http']} / {b['kontrol_http']}")
    rapor.kontrol("WAF sonunda engelleme modunda", sonuc["son_waf_modu"] == "On", sonuc["son_waf_modu"])
    ids_son, ids_baslama_son = docker.durum(IDS_KONTEYNER)
    rapor.kontrol("Suricata kesintisiz çalıştı", ids_son and ids_baslama_son == ids_baslama,
                  "yeniden başlamadı" if ids_baslama_son == ids_baslama else
                  f"başlama zamanı değişti: {ids_baslama} -> {ids_baslama_son}")
    if a["ids"] is not None and b["ids"] is not None:
        rapor.kontrol("IDS iki modda da alarm üretti", a["ids"]["on"] and b["ids"]["on"],
                      f"ön bacak {a['ids']['on']} / {b['ids']['on']}", zorunlu=False)
        rapor.kontrol("Savunmalı modda saldırı Juice Shop'a ulaşmadı (arka bacakta alarm yok)",
                      b["ids"]["arka"] == 0, f"arka bacak {a['ids']['arka']} -> {b['ids']['arka']}", zorunlu=False)
    sonuc["ids_baslama"] = ids_baslama
    return sonuc


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("base", nargs="?", default="http://localhost:8080")
    p.add_argument("--json", action="store_true", help="Sonucu JSON olarak yaz (uygulama kullanır)")
    p.add_argument("--kayit", nargs="?", const=str(VARSAYILAN_KAYIT), default=None, metavar="DOSYA",
                   help=f"Metin çıktısını dosyaya da yaz (varsayılan: {VARSAYILAN_KAYIT.relative_to(BURASI.parent)})")
    p.add_argument("--docker", default=shutil.which("docker") or "docker", help=argparse.SUPPRESS)
    args = p.parse_args()
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass

    base = args.base.rstrip("/")
    u = urllib.parse.urlparse(base)
    if u.scheme != "http" or u.hostname not in IZINLI_HOSTLAR:
        print(f"Yalnızca yerel lab hedefi: http://localhost:<port> ({base} reddedildi)", file=sys.stderr)
        return 1

    rapor = Rapor(sessiz=args.json)
    rapor.yaz(f"Canlı sömürü gösterimi: V001 login SQLi -> {base}  ({datetime.datetime.now():%Y-%m-%d %H:%M:%S})")
    kod, sonuc, hata = 0, {}, ""
    try:
        sonuc = calistir(base, Docker(args.docker), rapor)
    except (LabHatasi, KeyboardInterrupt) as e:
        hata = "Kullanıcı durdurdu." if isinstance(e, KeyboardInterrupt) else str(e)
        rapor.yaz(f"\nDURDU: {hata}")
    zorunlu_hata = [k for k in rapor.kontroller if k["zorunlu"] and not k["ok"]]
    waf_geri = not any(k["ad"] == "WAF engelleme modunda" and not k["ok"] for k in rapor.kontroller)
    if not waf_geri:
        kod = 2
        rapor.yaz("\n!!! WAF engelleme moduna geri alınamadı. Elle: defense/ klasöründe "
                  "`docker restart waf-nginx` (ayar compose'daki On'dan yeniden üretilir; "
                  "ardından `docker restart lab-suricata`).")
    elif hata or zorunlu_hata:
        kod = 1
    ozet = ("Zafiyet gerçek, savunma kapatıyor: savunmasız modda admin oturumu alındı, savunmalı modda 403."
            if kod == 0 else hata or f"{len(zorunlu_hata)} kontrol beklenen sonucu vermedi.")
    if not hata:   # hata mesajı DURDU satırında zaten yazıldı
        rapor.yaz(f"\n{ozet}")

    sonuc.update(ok=kod == 0, mesaj=ozet, kontroller=rapor.kontroller, cikti="\n".join(rapor.satirlar))
    if args.kayit:
        Path(args.kayit).parent.mkdir(parents=True, exist_ok=True)
        Path(args.kayit).write_text(sonuc["cikti"] + "\n", encoding="utf-8")
        if not args.json:
            print(f"Çıktı kaydedildi: {args.kayit}")
    if args.json:
        print(json.dumps(sonuc, ensure_ascii=False))
    return kod


if __name__ == "__main__":
    sys.exit(main())
