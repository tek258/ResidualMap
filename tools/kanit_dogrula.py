"""[K1/K2] Statik kaynak kodu, bağımlılık erişilebilirliği ve savunma kuralı doğrulama aracı.

Saldırı yükü göndermeden, hedef imajın (bkimminich/juice-shop:v20.2.0) kaynak ağacı,
package-lock.json bağımlılık zinciri ve işletim sistemi paket kayıtları (dpkg) ile
defense/ klasöründeki ModSecurity, Nginx, Suricata, Keycloak/oauth2-proxy ve Docker ağ
yapılandırmalarını çapraz denetler.

Çıktılar:
    inventory/raw/statik_kanitlar.json   Arayüz ve build_after_controls.py için yapılandırılmış kanıtlar
    docs/kanit-dogrulama.md              Rapor için 36 kaydın izlenebilirlik tablosu

Kullanım (repo kökünden):
    python tools/kanit_dogrula.py               # Docker imajı açıksa canlı statik denetim + savunma denetimi
    python tools/kanit_dogrula.py --cevrimdisi  # Kayıtlı imaj verisi + güncel defense/ dosyalarıyla denetim
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

KOK = Path(__file__).resolve().parents[1]
INV = KOK / "inventory" / "inventory_v1.0.csv"
ESLEME = KOK / "inventory" / "control_mapping.csv"
CIKTI_JSON = KOK / "inventory" / "raw" / "statik_kanitlar.json"
CIKTI_MD = KOK / "docs" / "kanit-dogrulama.md"

HEDEF_IMAJ = "bkimminich/juice-shop:v20.2.0@sha256:8739101ade29358abb5469ee66ae78e582c97ed0a5543a4ad102e5fa5193526b"

# 36 envanter kaydının hedef kaynak kodu / bağımlılık ve savunma kuralı tanımı
TANIMLAR: dict[str, dict] = {
    "V001": {
        "kategori": "uygulama",
        "dosya": "routes/login.ts",
        "satirlar": [17, 34],
        "uc_nokta": "POST /rest/user/login",
        "kod_ozeti": "Kullanıcı e-posta alanı parametreli sorgu yerine doğrudan ham SQL dizgesine birleştiriliyor (sequelize.query).",
        "savunma_ozeti": "ModSecurity SY-7 (id:10160) e-posta alanında tırnak karakterini faz 2'de doğrudan 403 ile reddeder; CRS 942100 ve Suricata sid:9000004 izler.",
        "sanal_yama_id": ["10160"],
        "crs_id": ["942100"],
        "suricata_sid": ["9000004"],
        "nginx_satir": ["52-56 (limit_req zone=giris)"],
    },
    "V002": {
        "kategori": "uygulama",
        "dosya": "routes/search.ts",
        "satirlar": [18, 23],
        "uc_nokta": "GET /rest/products/search?q=",
        "kod_ozeti": "Arama parametresi (req.query.q) parametresiz LIKE sorgusuna doğrudan ekleniyor; aynı veritabanındaki Users tablosuna erişim açık.",
        "savunma_ozeti": "ModSecurity SY-6 (id:10150) q parametresinde tek tırnak karakterini faz 1'de 403 ile keser; CRS 942100 ve Suricata sid:9000001 izler.",
        "sanal_yama_id": ["10150"],
        "crs_id": ["942100"],
        "suricata_sid": ["9000001"],
        "nginx_satir": [],
    },
    "V003": {
        "kategori": "uygulama",
        "dosya": "routes/trackOrder.ts",
        "satirlar": [16, 22],
        "ek_dosya": "frontend/src/app/track-result/track-result.component.ts:49",
        "uc_nokta": "GET /rest/track-order/:id",
        "kod_ozeti": "Sipariş numarası hem NoSQL $where ifadesine doğrulanmadan giriyor hem de ön yüzde bypassSecurityTrustHtml ile güvenli işaretleniyor.",
        "savunma_ozeti": "ModSecurity SY-1 (id:10100) pozitif güvenlik modeliyle yalnızca [0-9a-f]{4}-[0-9a-f]{16} biçimli sipariş numaralarına izin verir.",
        "sanal_yama_id": ["10100"],
        "crs_id": ["941100", "941160"],
        "suricata_sid": ["9000002"],
        "nginx_satir": ["28-32 (Content-Security-Policy)"],
    },
    "V004": {
        "kategori": "istemci",
        "dosya": "frontend/src/app/search-result/search-result.component.ts",
        "satirlar": [135, 144],
        "uc_nokta": "GET /#/search?q= (istemci tarafı Angular yönlendirmesi)",
        "kod_ozeti": "URL parçasındaki (#/search) arama değeri sunucuya gönderilmeden tarayıcıda sanitizer.bypassSecurityTrustHtml ile DOM'a yazılıyor.",
        "savunma_ozeti": "Yük URL fragment (#) içinde kaldığından WAF HTTP isteğinde göremez; ilgili API araması geçerse Suricata sid:9000002 düzeyinde gözlenebilir.",
        "sanal_yama_id": [],
        "crs_id": [],
        "suricata_sid": ["9000002"],
        "nginx_satir": ["28-32 (CSP script-src sha256 kısıtı etkisini sınırlar)"],
    },
    "V005": {
        "kategori": "uygulama",
        "dosya": "server.ts",
        "satirlar": [388, 389],
        "ek_dosya": "frontend/src/app/search-result/search-result.component.ts:111",
        "uc_nokta": "PUT /api/Products/:id",
        "kod_ozeti": "server.ts:389 satırında PUT /api/Products/:id için security.isAuthorized() yorum satırı bırakılmış (kimlik doğrulamasız erişim, PR:N doğrulandı); ürün açıklaması ön yüzde bypassSecurityTrustHtml ile işleniyor.",
        "savunma_ozeti": "İstisna I-1 (id:10010) PUT metoduna izin verse de JSON gövdesi OWASP CRS 941100/941160/941170/941210/941390 kurallarıyla (25 puan >= 5 eşik) 403 ile engellenir.",
        "sanal_yama_id": [],
        "crs_id": ["941100", "941160", "941170", "941210", "941390"],
        "suricata_sid": ["9000002"],
        "nginx_satir": [],
    },
    "V006": {
        "kategori": "uygulama",
        "dosya": "routes/basket.ts",
        "satirlar": [18, 31],
        "uc_nokta": "GET /rest/basket/:id",
        "kod_ozeti": "retrieveBasket() fonksiyonu oturum açmış kullanıcının kendi sepet kimliğini (user.bid) istenen req.params.id ile karşılaştırmadan BasketModel.findOne çalıştırıyor.",
        "savunma_ozeti": "İstek standart biçimli yetkili HTTP GET çağrısı olduğundan ağ katmanındaki WAF, IDS ve IAM nesne sahipliğini (user.bid == id) bilemez; açık erişilebilir kalır.",
        "sanal_yama_id": [],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": [],
    },
    "V007": {
        "kategori": "uygulama",
        "dosya": "routes/basketItems.ts",
        "satirlar": [21, 50],
        "uc_nokta": "POST /api/BasketItems",
        "kod_ozeti": "addBasketItem() ham JSON gövdesindeki ilk BasketId değerini oturumla doğruluyor (satır 37), ancak kaydı dizideki son BasketId değeriyle (satır 42) oluşturuyor (yinelenen anahtar uyumsuzluğu).",
        "savunma_ozeti": "Geçerli JSON yapısındaki iş mantığı kusuru ağ katmanı imzalarıyla ayrıştırılamaz; uygulama kodu düzeltmesi gerektirir.",
        "sanal_yama_id": [],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": [],
    },
    "V008": {
        "kategori": "uygulama",
        "dosya": "server.ts",
        "satirlar": [498, 530],
        "uc_nokta": "POST /api/Users/",
        "kod_ozeti": "Finale REST üzerinden açılan kullanıcı oluşturma kancası, istemci gövdesindeki role alanını filtrelemeden Sequelize UserModel kaydına aktarıyor.",
        "savunma_ozeti": "ModSecurity SY-2 (id:10110) POST /api/Users isteklerinde ARGS_NAMES içinde role parametresi bulunduğunda faz 2'de 403 döndürür.",
        "sanal_yama_id": ["10110"],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": [],
    },
    "V009": {
        "kategori": "yapilandirma",
        "dosya": "server.ts",
        "satirlar": [287, 290],
        "uc_nokta": "GET /ftp ve GET /ftp/:file",
        "kod_ozeti": "Express uygulaması /ftp yolunu serveIndex('ftp') ve servePublicFiles() ile kimlik doğrulamasız dizin listelemeye açıyor.",
        "savunma_ozeti": "Nginx location ~* ^/(?:ftp|metrics)(?:/|$) bloğu (satır 138-144) auth_request /oauth2/auth ile Keycloak + oauth2-proxy'ye bağlandı; yalnızca ops rolü erişebilir.",
        "sanal_yama_id": [],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": ["122-144 (auth_request /oauth2/auth -> Keycloak ops rolü)"],
    },
    "V010": {
        "kategori": "uygulama",
        "dosya": "routes/fileUpload.ts",
        "satirlar": [70, 80],
        "ek_dosya": "server.ts:328",
        "uc_nokta": "POST /file-upload",
        "kod_ozeti": "server.ts:328 üzerindeki /file-upload yolu kimlik doğrulama katmanı olmadan handleXmlUpload çalıştırıyor; .xml uzantılı dosyalar libxml ile ayrıştırılıyor.",
        "savunma_ozeti": "ModSecurity SY-4 (id:10130) .xml uzantılı dosya yüklemelerini faz 2'de 403 ile reddeder; ayrıca backend ağı internal:true olduğundan dış ağa veri çıkışı kapalıdır.",
        "sanal_yama_id": ["10130"],
        "crs_id": ["934100"],
        "suricata_sid": [],
        "nginx_satir": [],
    },
    "V011": {
        "kategori": "uygulama",
        "dosya": "routes/resetPassword.ts",
        "satirlar": [35, 47],
        "ek_dosya": "routes/resetPassword.ts:58",
        "uc_nokta": "POST /rest/user/reset-password",
        "kod_ozeti": "Parola sıfırlama uç noktası ek doğrulama veya e-posta onayı olmadan yalnızca statik güvenlik sorusu yanıtının HMAC eşleşmesiyle parolayı güncelliyor.",
        "savunma_ozeti": "Nginx limit_req (satır 52-56, 10 istek/dk) kaba kuvvet tahminini yavaşlatsa da açık kaynak bilgisinden bulunan tek doğru yanıtı ağ kontrolü ayırt edemez.",
        "sanal_yama_id": [],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": ["52-56 (limit_req yalnızca deneme hızını sınırlar)"],
    },
    "V012": {
        "kategori": "uygulama",
        "dosya": "routes/updateUserProfile.ts",
        "satirlar": [15, 44],
        "ek_dosya": "server.ts:686",
        "uc_nokta": "POST /profile",
        "kod_ozeti": "POST /profile uç noktası CSRF belirteci veya Origin kontrolü yapmadan yalnızca req.cookies.token çereziyle kullanıcı adını güncelliyor.",
        "savunma_ozeti": "ModSecurity SY-5 (id:10140) POST /profile isteklerinde yabancı Origin başlığını faz 1'de 403 ile engeller.",
        "sanal_yama_id": ["10140"],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": [],
    },
    "V013": {
        "kategori": "uygulama",
        "dosya": "lib/insecurity.ts",
        "satirlar": [121, 140],
        "ek_dosya": "routes/redirect.ts:15-28",
        "uc_nokta": "GET /redirect?to=",
        "kod_ozeti": "isRedirectAllowed() hedef URL'yi tam eşitlik yerine url.includes(allowedUrl) alt dizge kontrolüyle doğruluyor ve listede kaldırılmış üç kripto adresi bulunuyor.",
        "savunma_ozeti": "ModSecurity SY-3 (id:10120, id:10121) tek bir to parametresini zorunlu kılar ve yalnızca aktif 5 hedef adrese tam eşleşmeyle izin verir.",
        "sanal_yama_id": ["10120", "10121"],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": [],
    },
    "V014": {
        "kategori": "istemci",
        "dosya": "frontend/src/app/login/login.component.ts",
        "satirlar": [62, 63],
        "ek_dosya": "routes/login.ts:65",
        "uc_nokta": "GET /main.js (ön yüz derlenmiş paket)",
        "kod_ozeti": "login.component.ts:62-63 içinde testing@juice-sh.op test hesabının kullanıcı adı ve parolası açık metin sınıf alanı olarak istemci paketine gömülmüş (data/static/users.yml:271-274: email testing, key LetUsTest, role admin; yönetici hesabı olduğu doğrulandı).",
        "savunma_ozeti": "Kimlik bilgisi uygulamanın statik ön yüz JavaScript paketinde yer aldığından WAF veya ağ katmanı kontrolleri dosya içeriğini değiştiremez.",
        "sanal_yama_id": [],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": [],
    },
    "V015": {
        "kategori": "uygulama",
        "dosya": "models/user.ts",
        "satirlar": [36, 75],
        "ek_dosya": "routes/login.ts:17-56",
        "uc_nokta": "POST /rest/user/login",
        "kod_ozeti": "Varsayılan yönetici hesabı sözlükte yaygın bulunan zayıf parolayla oluşturuluyor ve uygulama katmanında giriş denemesi sınırı bulunmuyor.",
        "savunma_ozeti": "Nginx limit_req_zone ($binary_remote_addr, 10r/m, burst=20 -> HTTP 429) X-Forwarded-For ile atlatılamayacak biçimde deneme hızını sınırlar (azaltır).",
        "sanal_yama_id": [],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": ["52-56, 92-93 (limit_req zone=giris rate=10r/m burst=20)"],
    },
    "V016": {
        "kategori": "yapilandirma",
        "dosya": "server.ts",
        "satirlar": [135, 701],
        "ek_dosya": "server.ts:751",
        "uc_nokta": "Tüm hata döndüren yollar (ör. /rest/*, /api/*, /file-upload)",
        "kod_ozeti": "server.ts:701 satırında geliştirme amaçlı errorhandler() orta katmanı üretim modunda da açık bırakılarak Express sürümü ve dosya/satır yığın izini döndürüyor.",
        "savunma_ozeti": "Nginx proxy_intercept_errors on ve error_page 500 502 503 504 406 410 /__hata (satır 88-100) yığın izini genel JSON mesajıyla maskeler; 401/403 uygulama mesajları korunduğundan etki azaltır.",
        "sanal_yama_id": [],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": ["88-100 (proxy_intercept_errors on -> /__hata)"],
    },
    "V017": {
        "kategori": "yapilandirma",
        "dosya": "server.ts",
        "satirlar": [186, 188],
        "uc_nokta": "Tüm HTTP yanıtları (Content-Security-Policy başlığı)",
        "kod_ozeti": "server.ts:186-188 yalnızca helmet.noSniff() ve helmet.frameguard() etkinleştiriyor; genel yanıtlar için Content-Security-Policy politikası tanımlanmamış (ZAP 10038).",
        "savunma_ozeti": "Nginx map $upstream_http_content_security_policy (satır 28-32) sha256 betik özetli sıkı CSP ekler; Angular Material için style-src 'unsafe-inline' kaldığından azaltır olarak sınıflandırıldı.",
        "sanal_yama_id": [],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": ["28-32 (more_set_headers Content-Security-Policy)"],
    },
    "V018": {
        "kategori": "yapilandirma",
        "dosya": "server.ts",
        "satirlar": [182, 183],
        "uc_nokta": "Tüm HTTP yanıtları (CORS başlığı)",
        "kod_ozeti": "server.ts:182-183 üzerinde kısıtsız app.use(cors()) çağrısı tüm yanıtlara Access-Control-Allow-Origin: * başlığı ekliyor (ZAP 10098).",
        "savunma_ozeti": "Nginx more_clear_headers 'Access-Control-Allow-Origin' (satır 38) geniş CORS başlığını tüm yanıtlardan temizler; ZAP sonrası taramada 10098 tamamen kapandı.",
        "sanal_yama_id": [],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": ["38 (more_clear_headers Access-Control-Allow-Origin)"],
    },
    "V019": {
        "kategori": "yapilandirma",
        "dosya": "defense/nginx/default.conf.template",
        "satirlar": [10, 15],
        "uc_nokta": "Tüm HTTP yanıtları (Server başlığı)",
        "kod_ozeti": "İlk pasif ZAP taramasında (10036) ters vekil katmanındaki varsayılan Nginx sürüm başlığı (Server: nginx/...) dışarıya görünüyordu.",
        "savunma_ozeti": "docker-compose.yml içinde SERVER_TOKENS=off ve boş SERVER_HEADER ile Nginx satır 10-15'te Server başlığı tamamen kaldırıldı (5 örnek -> 0).",
        "sanal_yama_id": [],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": ["10-15 (server_tokens off; more_set_headers Server)"],
    },
    "V020": {
        "kategori": "istemci",
        "dosya": "frontend/dist/frontend/main.js",
        "satirlar": [1, 1],
        "uc_nokta": "GET /main.js",
        "kod_ozeti": "Derlenmiş Angular ön yüz paketindeki üçüncü taraf çalışma zamanı yardımcıları ZAP pasif tarayıcısında (eklenti 10110) dinamik JS fonksiyon kalıbı olarak işaretleniyor.",
        "savunma_ozeti": "Statik istemci paketi sunucu arkasından aynen sunulduğu için WAF müdahale etmez; ancak Nginx CSP başlığı (satır 28-32, unsafe-eval yok) çalışma zamanında dinamik kod yürütmeyi kısıtlar.",
        "sanal_yama_id": [],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": ["28-32 (CSP script-src içinde unsafe-eval bulunmaz)"],
    },
    "V021": {
        "kategori": "yapilandirma",
        "dosya": "server.ts",
        "satirlar": [186, 188],
        "uc_nokta": "Tüm HTTP yanıtları (COOP / COEP / CORP başlıkları)",
        "kod_ozeti": "Uygulama yanıtlarında kesitler arası izolasyon başlıkları (Cross-Origin-Opener-Policy ve Cross-Origin-Embedder-Policy) tanımlı değil (ZAP 90004).",
        "savunma_ozeti": "Nginx satır 33-35 üzerinde COOP: same-origin, COEP: require-corp ve CORP: same-origin başlıkları eklendi; ZAP taramasında 90004 tamamen kapandı.",
        "sanal_yama_id": [],
        "crs_id": [],
        "suricata_sid": [],
        "nginx_satir": ["33-35 (COOP same-origin, COEP require-corp, CORP same-origin)"],
    },
    "V022": {
        "kategori": "bagimlilik",
        "paket": "jsonwebtoken",
        "beklenen_surumler": ["0.4.0", "0.1.0"],
        "zincir": "juice-shop -> jsonwebtoken@0.4.0 ve express-jwt@0.1.3 -> jsonwebtoken@0.1.0",
        "cagri_noktasi": "lib/insecurity.ts:11, routes/verify.ts:8, routes/authenticatedUsers.ts:7",
        "erisilebilirlik": "dogrudan_calisma_zamani",
        "kod_ozeti": "Uygulama kimlik doğrulama belirteçlerini doğrudan jsonwebtoken@0.4.0 (ve express-jwt üzerinden 0.1.0) ile üretip doğruluyor; kütüphane çalışma zamanında aktif.",
        "savunma_ozeti": "WAF ve IDS HTTP Authorization başlığındaki JWT'nin kriptografik algoritma/imza doğrulamasını yapamaz; çözüm kütüphane sürüm yükseltmesidir (yama uygulanmadı).",
    },
    "V023": {
        "kategori": "bagimlilik",
        "paket": "lodash",
        "beklenen_surumler": ["2.4.2"],
        "zincir": "juice-shop -> sanitize-html@1.4.2 -> lodash@2.4.2 (kök dizinde ayrıca lodash@4.18.1 kurulu)",
        "cagri_noktasi": "lib/insecurity.ts:13 ve lib/challengeUtils.ts:5 (sanitize-html üzerinden dolaylı)",
        "erisilebilirlik": "dolayli_calisma_zamani",
        "kod_ozeti": "Açıklı lodash@2.4.2 sürümü doğrudan uygulama tarafından değil, HTML temizleme için kullanılan eski sanitize-html@1.4.2 paketi içinden yükleniyor.",
        "savunma_ozeti": "Bellek içi JavaScript prototip birleştirme işlemleri uygulama sürecinde gerçekleşir; ağ kontrolleri paket içi çağrıyı göremez ve yama uygulanmadı.",
    },
    "V024": {
        "kategori": "bagimlilik",
        "paket": "lodash",
        "beklenen_surumler": ["2.4.2"],
        "zincir": "juice-shop -> sanitize-html@1.4.2 -> lodash@2.4.2",
        "cagri_noktasi": "lib/insecurity.ts:13 (sanitize-html; lodash.template doğrudan çağrılmıyor)",
        "erisilebilirlik": "dolayli_kisitli",
        "kod_ozeti": "lodash@2.4.2 yalnızca sanitize-html@1.4.2 alt bağımlılığı olarak mevcut; uygulama kaynak kodunda lodash.template çağrısı bulunmuyor.",
        "savunma_ozeti": "Paket imajda güncellenmediği için Trivy bulgusu açık kalır; ağ katmanı kontrolleri iç kütüphane şablon motoruna müdahale edemez.",
    },
    "V025": {
        "kategori": "bagimlilik",
        "paket": "crypto-js",
        "beklenen_surumler": ["3.3.0"],
        "zincir": "juice-shop -> pdfkit -> crypto-js@3.3.0",
        "cagri_noktasi": "routes/order.ts:42 (PDF sipariş faturası üretimi sırasında pdfkit üzerinden dolaylı)",
        "erisilebilirlik": "dolayli_calisma_zamani",
        "kod_ozeti": "crypto-js@3.3.0 doğrudan parola saklamada değil, pdfkit alt bağımlılığı olarak kurulu; saldırı grafiğinde V002 ile sızabilecek karmaların zayıf kriptografiyle çözülmesi halkasını temsil eder.",
        "savunma_ozeti": "Kriptografik algoritma zayıflığı çevrimdışı kırma veya uygulama içi hesaplamayla ilgilidir; WAF/IDS etkisizdir, ancak V002 SY-6 ile kesildiği için V002->V025 zincir yolu kesilmiştir.",
    },
    "V026": {
        "kategori": "bagimlilik",
        "paket": "crypto-js",
        "beklenen_surumler": ["3.3.0"],
        "zincir": "juice-shop -> pdfkit -> crypto-js@3.3.0",
        "cagri_noktasi": "routes/order.ts:42 (pdfkit üzerinden dolaylı)",
        "erisilebilirlik": "dolayli_calisma_zamani",
        "kod_ozeti": "node_modules/crypto-js@3.3.0 paketi pdfkit bağımlılığı olarak imajda yer alıyor; zayıf rastgele sayı üretimi kusuru paket düzeyindedir.",
        "savunma_ozeti": "Uygulama içi kütüphane rastgelelik kaynağına ağ güvenlik duvarı veya IDS etki edemez; paket güncellemesi uygulanmadı.",
    },
    "V027": {
        "kategori": "bagimlilik",
        "paket": "decompress",
        "beklenen_surumler": ["4.2.1"],
        "zincir": "juice-shop -> download -> decompress@4.2.1",
        "cagri_noktasi": "lib/utils.ts:10, 110 (downloadToFile yardımcısı üzerinden dolaylı)",
        "erisilebilirlik": "dolayli_calisma_zamani",
        "kod_ozeti": "decompress@4.2.1 paketi lib/utils.ts içindeki download modülünün alt bağımlılığı olarak kurulu (ZIP şikayet yüklemesi ise unzipper kullanıyor).",
        "savunma_ozeti": "Arşiv çıkarma sırasındaki yol geçişi (path traversal) sıkıştırılmış dosya gövdesi içinde kaldığından WAF/IDS göremez; paket yaması uygulanmadı.",
    },
    "V028": {
        "kategori": "bagimlilik",
        "paket": "proxy-addr",
        "beklenen_surumler": ["2.0.7"],
        "zincir": "juice-shop -> express / express-ipfilter -> proxy-addr@2.0.7",
        "cagri_noktasi": "server.ts:28 (express-ipfilter) ve Express istemci IP çözümlemesi",
        "erisilebilirlik": "dolayli_calisma_zamani",
        "kod_ozeti": "proxy-addr@2.0.7 Express ve express-ipfilter tarafından X-Forwarded-For güven zincirini çözümlemek için çalışma zamanında yükleniyor.",
        "savunma_ozeti": "Nginx hız sınırı kendi $binary_remote_addr değerini kullansa da uygulama içi proxy-addr paketi güncellenmediği için bağımlılık riski açık kalır.",
    },
    "V029": {
        "kategori": "bagimlilik",
        "paket": "tar",
        "beklenen_surumler": ["6.2.1"],
        "zincir": "juice-shop -> sqlite3@5.1.7 -> node-gyp / cacache -> tar@6.2.1 (kök dizinde tar@7.5.22)",
        "cagri_noktasi": "Çalışma zamanı HTTP yollarından çağrılmaz (sqlite3 yerel derleme/kurulum alt bağımlılığı)",
        "erisilebilirlik": "kurulum_bagimliligi",
        "kod_ozeti": "Açıklı tar@6.2.1 yalnızca node_modules/sqlite3/node_modules/tar altında derleme aracı bağımlılığı olarak bulunuyor; uygulama çalışma zamanında çağrılmıyor.",
        "savunma_ozeti": "Konteyner imajında paket temizliği veya sürüm yaması yapılmadığı için Trivy taramasında açık görünür; ağ kontrolleri etkisizdir.",
    },
    "V030": {
        "kategori": "bagimlilik",
        "paket": "express-jwt",
        "beklenen_surumler": ["0.1.3"],
        "zincir": "juice-shop -> express-jwt@0.1.3 (doğrudan bağımlılık)",
        "cagri_noktasi": "lib/insecurity.ts:10 (security.isAuthorized() orta katmanı, tüm korumalı REST yolları)",
        "erisilebilirlik": "dogrudan_calisma_zamani",
        "kod_ozeti": "Çok eski express-jwt@0.1.3 sürümü lib/insecurity.ts:10 üzerinde doğrudan import edilerek uygulamanın ana JWT yetkilendirme katmanını oluşturuyor.",
        "savunma_ozeti": "Uygulama içi JWT yetkilendirme orta katmanındaki mantıksal atlatma WAF veya IDS ile kapatılamaz (`/ftp` dışındaki API yolları kendi JWT'sini kullanır); yama uygulanmadı.",
    },
    "V031": {
        "kategori": "bagimlilik",
        "paket": "moment",
        "beklenen_surumler": ["2.0.0"],
        "zincir": "juice-shop -> express-jwt@0.1.3 -> jsonwebtoken@0.1.0 -> moment@2.0.0 (kök dizinde moment@2.30.1)",
        "cagri_noktasi": "lib/insecurity.ts:10 -> express-jwt/jsonwebtoken alt ağacı (yerel ayar yükleme fonksiyonu çağrılmıyor)",
        "erisilebilirlik": "dolayli_kisitli",
        "kod_ozeti": "Açıklı moment@2.0.0 yalnızca eski jsonwebtoken@0.1.0 paketi altında bulunuyor; uygulamanın kendisi kök dizinde moment@2.30.1 sürümünü kullanıyor.",
        "savunma_ozeti": "Alt bağımlılık ağacındaki eski paket güncellenmediği için imajda mevcuttur; ağ kontrolleri paket içi çağrılara müdahale edemez.",
    },
    "V032": {
        "kategori": "bagimlilik",
        "paket": "moment",
        "beklenen_surumler": ["2.0.0"],
        "zincir": "juice-shop -> express-jwt@0.1.3 -> jsonwebtoken@0.1.0 -> moment@2.0.0",
        "cagri_noktasi": "lib/insecurity.ts:10 -> jsonwebtoken@0.1.0 alt ağacı (tarih dizgesi ayrıştırma ReDoS yolu tetiklenmiyor)",
        "erisilebilirlik": "dolayli_kisitli",
        "kod_ozeti": "moment@2.0.0 ReDoS kusuru yalnızca eski jsonwebtoken@0.1.0 alt paketinde yer alıyor; dışarıdan serbest tarih biçimi girdisi bu alt pakete aktarılmıyor.",
        "savunma_ozeti": "Kütüphane içi düzenli ifade motoru (ReDoS) ağ katmanı tarafından denetlenemez; express-jwt/jsonwebtoken güncellenmediği için açık kalır.",
    },
    "V033": {
        "kategori": "bagimlilik",
        "paket": "ws",
        "beklenen_surumler": ["7.4.6"],
        "zincir": "juice-shop -> socket.io -> engine.io@4.1.2 -> ws@7.4.6 (kök dizinde ayrıca ws@8.21.0)",
        "cagri_noktasi": "lib/startup/registerWebsocketEvents.ts (/socket.io/ WebSocket yükseltme istekleri)",
        "erisilebilirlik": "dolayli_calisma_zamani",
        "kod_ozeti": "engine.io@4.1.2 altındaki ws@7.4.6, uygulamanın canlı bildirim WebSocket bağlantılarında (/socket.io/) doğrudan HTTP başlıklarını işliyor.",
        "savunma_ozeti": "Nginx/ModSecurity WebSocket yükseltme sonrası çerçeveleri ve başlık sayısı sınırını ws kütüphanesi adına daraltmaz (docs/waf-engelleme-notu.md Bölüm 10); yama uygulanmadı.",
    },
    "V034": {
        "kategori": "bagimlilik",
        "paket": "multer",
        "beklenen_surumler": ["1.4.5-lts.2"],
        "zincir": "juice-shop -> multer@1.4.5-lts.2 (doğrudan bağımlılık)",
        "cagri_noktasi": "server.ts:11, 328 (POST /file-upload) ve server.ts:329 (POST /profile/image/file)",
        "erisilebilirlik": "dogrudan_calisma_zamani",
        "kod_ozeti": "multer@1.4.5-lts.2 doğrudan server.ts:11 üzerinde yükleniyor ve dosya ile profil resmi yükleme uç noktalarında multipart/form-data akışlarını ayrıştırıyor.",
        "savunma_ozeti": "SY-4 yalnızca .xml dosya adını engeller; hatalı biçimlendirilmiş multipart akışlarının multer içinde yol açtığı bellek/süreç hatasını WAF engellemez, yama uygulanmadı.",
    },
    "V035": {
        "kategori": "isletim_sistemi",
        "paket": "libc6",
        "beklenen_surumler": ["2.41-12+deb13u3"],
        "zincir": "Debian 13 (trixie) taban katmanı -> /var/lib/dpkg/status.d/libc6 (2.41-12+deb13u3)",
        "cagri_noktasi": "Node.js çalışma zamanı (/nodejs/bin/node) sistem C kütüphanesi",
        "erisilebilirlik": "isletim_sistemi_paketi",
        "kod_ozeti": "Distroless Debian 13 taban imajındaki glibc (libc6 2.41-12+deb13u3) paketi; Trivy önem derecesi MEDIUM olup NVD taban skoru (9.8) ile yerel bağlam riski ayrışmaktadır.",
        "savunma_ozeti": "İşletim sistemi bellek yönetimi katmanındaki yerel C kütüphanesi kusurlarına HTTP ters vekili, WAF veya IDS müdahale edemez; taban imaj güncellemesi uygulanmadı.",
    },
    "V036": {
        "kategori": "isletim_sistemi",
        "paket": "libc6",
        "beklenen_surumler": ["2.41-12+deb13u3"],
        "zincir": "Debian 13 (trixie) taban katmanı -> /var/lib/dpkg/status.d/libc6 (2.41-12+deb13u3)",
        "cagri_noktasi": "Node.js çalışma zamanı (/nodejs/bin/node) sistem C kütüphanesi",
        "erisilebilirlik": "isletim_sistemi_paketi",
        "kod_ozeti": "Debian güvenlik izleyicisinde düşük öncelikli / tartışmalı (LOW) olarak sınıflandırılan eski glibc kaydı (CVE-2019-1010022); konteyner dpkg veritabanında sürüm doğrulandı.",
        "savunma_ozeti": "Ağ katmanı kontrolleri işletim sistemi libc6 paketini etkileyemez; taban imaj yaması uygulanmadı.",
    },
}


# --- Saldırı grafiği kanıtları: giriş rotası, tetikleyen yol, hedef gerekçesi, erişilebilirlik çarpanı ---
# Kaynak: bkimminich/juice-shop:v20.2.0 (server.ts rota tablosu, routes/*, data/static/users.yml) ve NVD CVSS v3.1
# CIA etki vektörü. Envanterdeki entry_point / auth_required / hedef bu tablolarla denetlenir (uyuşmazlık = hata).

# Giriş noktası kuralı (rota -> düğüm). Sıra önemli: ilk eşleşen kazanır.
GIRIS_KURALI = [
    ("login", ("/rest/user/login", "/rest/user/reset-password")),
    ("search", ("/rest/products/search", "/#/search")),
    ("api", ("/api/", "/rest/basket", "/file-upload")),
]


def giris_kurali(rota: str) -> str:
    yol = rota.split(" ", 1)[-1]
    for nokta, onekler in GIRIS_KURALI:
        if yol.startswith(onekler):
            return nokta
    return "web"


# Uygulama / yapılandırma / istemci kayıtları: (rota, server.ts ya da yapılandırma kanıtı, oturum gerekir mi)
GIRIS_ROTALARI: dict[str, tuple[str, str, bool]] = {
    "V001": ("POST /rest/user/login", "server.ts:615", False),
    "V002": ("GET /rest/products/search", "server.ts:621", False),
    "V003": ("GET /rest/track-order/:id", "server.ts:636 (track-result.component.ts:49 #/track-result)", False),
    "V004": ("GET /#/search", "search-result.component.ts:135-144 (istemci tarafı yönlendirme)", False),
    "V005": ("PUT /api/Products/:id", "server.ts:389 (security.isAuthorized() satırı yorumda)", False),
    "V006": ("GET /rest/basket/:id", "server.ts:622 (server.ts:375 security.isAuthorized())", True),
    "V007": ("POST /api/BasketItems", "server.ts:446 (server.ts:377 security.isAuthorized())", True),
    "V008": ("POST /api/Users", "server.ts:427-441 (POST için security.isAuthorized() yok; yalnızca GET server.ts:382)", False),
    "V009": ("GET /ftp", "server.ts:288-289", False),
    "V010": ("POST /file-upload", "server.ts:328 (security.isAuthorized() yok; defense/test-waf.sh:93 oturumsuz 204)", False),
    "V011": ("POST /rest/user/reset-password", "server.ts:362, 617", False),
    "V012": ("POST /profile", "server.ts:686", False),
    "V013": ("GET /redirect", "server.ts:678", False),
    "V014": ("GET /main.js", "server.ts:307 (express.static frontend/dist/frontend)", False),
    "V015": ("POST /rest/user/login", "server.ts:615", False),
    "V016": ("GET /* (hata yanıtları)", "server.ts:701 (app.use(errorhandler()))", False),
    "V017": ("GET /* (yanıt başlıkları)", "server.ts:186-188 (helmet.xssFilter yorumda, CSP yok)", False),
    "V018": ("GET /* (CORS başlığı)", "server.ts:182-183 (app.use(cors()))", False),
    "V019": ("GET /* (Server başlığı)", "defense/nginx/default.conf.template:10 (server_tokens)", False),
    "V020": ("GET /main.js", "server.ts:307 (express.static frontend/dist/frontend)", False),
    "V021": ("GET /* (yanıt başlıkları)", "server.ts:186-188 (COOP/COEP/CORP başlıkları yok)", False),
}

# Bağımlılık ve OS paketi kayıtları: açıklı koda hangi HTTP/WebSocket yolunun ulaştığı (ya da ulaşmadığı)
TETIKLEYEN_YOL: dict[str, str] = {
    "V022": "lib/insecurity.ts:10-11, 52-54: security.isAuthorized() ile korunan bütün /api/* ve /rest/* istekleri (JWT doğrulama) ve POST /rest/user/login (jwt.sign)",
    "V023": "lib/insecurity.ts:13, 58 sanitizeHtml(): models/feedback.ts:44 üzerinden POST /api/Feedbacks yorum alanı",
    "V024": "Tetikleyen yol yok: sanitize-html@1.4.2 lodash.template'i çağırmıyor; açıklı fonksiyon yalnızca pakette duruyor",
    "V025": "routes/order.ts:42-43 (pdfkit): POST /rest/basket/:id/checkout (server.ts:623) sipariş PDF'i üretimi",
    "V026": "routes/order.ts:42-43 (pdfkit): POST /rest/basket/:id/checkout (server.ts:623) sipariş PDF'i üretimi",
    "V027": "HTTP isteğiyle tetiklenmiyor: download -> decompress yalnızca açılışta data/datacreator.ts:346, 390, 418 yapılandırmadaki görsel adreslerini indirirken çalışıyor (lib/utils.ts:108 downloadToFile)",
    "V028": "server.ts:450: /api/Quantitys/:id IpFilter izin listesi ve Express'in her istekte yaptığı istemci IP çözümlemesi",
    "V029": "Tetikleyen yol yok: tar@6.2.1 yalnızca sqlite3 derleme/kurulum alt bağımlılığı",
    "V030": "lib/insecurity.ts:52 security.isAuthorized(): korunan bütün /api/* ve /rest/* uçları",
    "V031": "Tetikleyen yol yok: express-jwt -> jsonwebtoken@0.1.0 alt ağacında moment.locale() çağrılmıyor",
    "V032": "Tetikleyen yol yok: jsonwebtoken@0.1.0 kullanıcı girdisini moment() tarih ayrıştırıcısına iletmiyor",
    "V033": "server.ts:770, lib/startup/registerWebsocketEvents.ts:7: /socket.io/ WebSocket bağlantıları",
    "V034": "server.ts:328-329: POST /file-upload ve POST /profile/image/file (multer)",
    "V035": "Bütün istekler (Node.js süreci glibc üzerinde çalışıyor); açıklı fonksiyona HTTP girdisiyle ulaşıldığı doğrulanmadı",
    "V036": "Bütün istekler (Node.js süreci glibc üzerinde çalışıyor); açıklı fonksiyona HTTP girdisiyle ulaşıldığı doğrulanmadı",
}

# Erişilebilirlik sınıfı -> yol sömürülme olasılığı çarpanı (graph/find_paths.py ile aynı tablo)
ERISILEBILIRLIK_CARPANI = {
    "uygulama": 1.0, "yapilandirma": 1.0, "istemci": 1.0, "dogrudan_calisma_zamani": 1.0,
    "dolayli_calisma_zamani": 0.6,
    "dolayli_kisitli": 0.25, "isletim_sistemi_paketi": 0.25,
    "kurulum_bagimliligi": 0.1,
}

# Kayıt bazlı hedef: (hedef düğümü, gerekçe). CIA vektörü envanterdeki cvss_vector'dan eklenir.
HEDEF_KANITI: dict[str, tuple[str, str]] = {
    "V001": ("node_target_admin", "routes/login.ts:34 ham SQL sorgusu kimlik doğrulamayı atlatıp ilk kullanıcı olan yöneticinin oturum jetonunu döndürüyor (admin_session)."),
    "V002": ("node_target_leak", "routes/search.ts:23 UNION enjeksiyonu Users tablosundaki e-posta ve parola karmalarını okutuyor; oturum açtırmıyor, veri sızdırıyor."),
    "V003": ("node_target_account_takeover", "track-result.component.ts:49 bypassSecurityTrustHtml ile yansıyan betik kurbanın tarayıcısında çalışıp oturum jetonunu çaldırabiliyor (stolen_session)."),
    "V004": ("node_target_account_takeover", "search-result.component.ts:135-144 URL parçasındaki değer DOM'a betik olarak yazılıyor; kurbanın oturumu çalınabiliyor (stolen_session)."),
    "V005": ("node_target_account_takeover", "server.ts:389 yetkisiz PUT /api/Products/:id ile kalıcı betik ürün açıklamasına yazılıyor; ürünü açan her kullanıcının oturumu çalınabiliyor (stolen_session)."),
    "V006": ("node_target_leak", "routes/basket.ts:18-31 sepet sahipliğini doğrulamadan başka kullanıcıların sepet verisini döndürdüğü için doğrudan hassas veri sızıntısına yol açar; oturum, parola ya da hesap kontrolü vermez."),
    "V007": ("node_target_account_takeover", "routes/basketItems.ts:37-42 ilk BasketId'yi doğrulayıp sonuncusunu kaydediyor; başka bir kullanıcının hesabına bağlı sepete onun adına yazılıyor (hesap verisi bütünlüğü)."),
    "V008": ("node_target_admin", "server.ts:427-441 POST /api/Users gövdesindeki role alanını süzmüyor; role=admin ile yönetici hesabı açılıyor (admin_session)."),
    "V009": ("node_target_leak", "server.ts:288-289 /ftp dizini listeleniyor ve gizli belgeler (ör. acquisitions.md) indirilebiliyor."),
    "V010": ("node_target_leak", "routes/fileUpload.ts:70-80 XML dış varlıkları çözülüyor; sunucudaki dosyalar (ör. /etc/passwd) yanıtla okunabiliyor."),
    "V011": ("node_target_account_takeover", "routes/resetPassword.ts:35-47 tahmin edilebilir güvenlik sorusu cevabıyla başka bir kullanıcının parolası değiştirilip hesabı ele geçiriliyor."),
    "V012": ("node_target_account_takeover", "routes/updateUserProfile.ts:15-44 CSRF koruması yok; başka bir siteden kurbanın oturumuyla profil değişikliği yaptırılıyor."),
    "V013": ("node_target_account_takeover", "lib/insecurity.ts:121-140 eski izin listesi dış adrese yönlendirmeye izin veriyor; güvenilir alan adıyla kimlik bilgisi oltalaması mümkün."),
    "V014": ("node_target_admin", "login.component.ts:62-63 içindeki testing@juice-sh.op hesabının data/static/users.yml:271-274 içinde admin rolünde olduğu doğrulandı; açık parola yönetici girişi sağlıyor (admin_credentials)."),
    "V015": ("node_target_admin", "models/user.ts:36-75 parola gücü denetlenmiyor; yönetici hesabının zayıf parolası kaba kuvvetle bulunup yönetici oturumu açılıyor (admin_session)."),
    "V016": ("node_target_leak", "server.ts:701 errorhandler() yığın izi ve sürüm bilgisini yanıtta gösteriyor; iç yapı sızıyor."),
    "V017": ("node_target_account_takeover", "server.ts:186-188 CSP yok; enjekte edilen betikler engellenmeden çalışıp oturum çalınmasını kolaylaştırıyor."),
    "V018": ("node_target_leak", "server.ts:182-183 cors() her kökene izin veriyor; başka bir site kullanıcının yanıt verisini okuyabiliyor."),
    "V019": ("node_target_leak", "defense/nginx/default.conf.template:10 Server başlığı yazılım ve sürüm bilgisini sızdırıyor."),
    "V020": ("node_target_account_takeover", "main.js içindeki dinamik JS fonksiyon kalıpları istemci tarafı betik enjeksiyonu yüzeyini genişletiyor; oturum çalınmasına zemin hazırlıyor."),
    "V021": ("node_target_account_takeover", "server.ts:186-188 COOP/COEP/CORP başlıkları yok; pencereler arası saldırılarla kullanıcı oturumu hedeflenebiliyor."),
    "V022": ("node_target_admin", "jsonwebtoken@0.4.0/0.1.0 algoritma doğrulamasını zorlamıyor (lib/insecurity.ts:52); sahte imzalı jetonla yönetici kimliğine bürünülüyor (forged_identity)."),
    "V023": ("node_target_rce", "lodash@2.4.2 prototip kirletme (I:H/A:H) sanitize-html üzerinden Object.prototype'ı değiştiriyor; Node sürecinde kod yürütmeye zemin hazırlıyor."),
    "V024": ("node_target_rce", "lodash.template komut enjeksiyonu (C:H/I:H/A:H) sunucuda keyfi kod çalıştırıyor; açıklı fonksiyon çağrılmadığı için erişilebilirlik ×0.25."),
    "V025": ("node_target_admin", "crypto-js@3.3.0 zayıf PBKDF2 varsayılanları, V002 ile elde edilen parola karmalarının yönetici parolasına çevrilmesini kolaylaştırıyor (admin_credentials)."),
    "V026": ("node_target_leak", "crypto-js@3.3.0 zayıf rastgelelik pdfkit (routes/order.ts:42-43) tarafından kullanılıyor; tahmin edilebilir değerler sipariş belgesi verisini açığa çıkarabiliyor (C:H). Oturum jetonu üretiminde kullanılmadığı için hesap ele geçirme değil."),
    "V027": ("node_target_rce", "decompress@4.2.1 Zip Slip ile arşiv dışına keyfi dosya yazıyor (C:H/I:H); çalıştırılabilir dosyanın üzerine yazılarak kod yürütülebiliyor."),
    "V028": ("node_target_admin", "proxy-addr@2.0.7 istemci IP'sinin sahtelenmesine izin veriyor; server.ts:450 IpFilter izin listesiyle korunan ayrıcalıklı /api/Quantitys/:id ucu aşılabiliyor."),
    "V029": ("node_target_rce", "tar@6.2.1 Unicode normalizasyonu ile arşiv dışına dosya yazdırabiliyor (I:H); yalnızca derleme bağımlılığı olduğu için erişilebilirlik ×0.10."),
    "V030": ("node_target_admin", "express-jwt@0.1.3 yetki denetimini atlatmaya izin veriyor (lib/insecurity.ts:52); yönetici yetkisi gerektiren uçlara erişiliyor (admin_session)."),
    "V031": ("node_target_rce", "moment@2.0.0 locale yol geçişi (NVD C:N/I:H/A:N) Node'da keyfi bir .js dosyasını yerel ayar diye require ettirebiliyor, bu da kod yüklemek demek; moment.locale() çağrılmadığı için erişilebilirlik ×0.25. V027'den farkı: dosya yazmıyor, var olan dosyayı yüklüyor."),
    "V032": ("node_target_dos", "moment@2.0.0 düzenli ifade karmaşıklığı (A:H) uzun tarih dizgesiyle işlemciyi kilitliyor; hizmet kesintisi."),
    "V033": ("node_target_dos", "ws@7.4.6 çok sayıda başlıkla boş işaretçi hatası (A:H) /socket.io/ sunucusunu çökertiyor; hizmet kesintisi."),
    "V034": ("node_target_dos", "multer@1.4.5-lts.2 bozuk çok parçalı istekte yakalanmayan istisna (A:H) süreci sonlandırıyor; hizmet kesintisi."),
    "V035": ("node_target_rce", "glibc yığın taşması (C:H/I:H/A:H) Node sürecinde bellek bozulmasıyla kod yürütmeye yol açabiliyor; HTTP girdisiyle ulaşıldığı doğrulanmadığı için erişilebilirlik ×0.25."),
    "V036": ("node_target_rce", "glibc bellek taşması (C:H/I:H/A:H) Node sürecinde kod yürütmeye yol açabiliyor; HTTP girdisiyle ulaşıldığı doğrulanmadığı için erişilebilirlik ×0.25."),
}


def cia(vektor: str) -> str:
    p = dict(x.split(":") for x in (vektor or "").split("/")[1:] if ":" in x)
    return "/".join(f"{k}:{p[k]}" for k in ("C", "I", "A") if k in p)


NODE_DENETIM_BETIGI = r"""
const fs = require("fs");
const path = require("path");
const girdi = JSON.parse(process.argv[1]);
const sonuc = { imaj_surumu: null, dosyalar: {}, paketler: {} };

try {
  sonuc.imaj_surumu = JSON.parse(fs.readFileSync("package.json", "utf8")).version;
} catch (e) {
  sonuc.imaj_surumu = "bilinmiyor";
}

for (const [vid, t] of Object.entries(girdi)) {
  if (t.dosya && !t.dosya.startsWith("defense/")) {
    const varMi = fs.existsSync(t.dosya);
    let satirSayisi = 0;
    let ornekSatir = "";
    if (varMi && !t.dosya.endsWith(".js")) {
      const ls = fs.readFileSync(t.dosya, "utf8").split("\n");
      satirSayisi = ls.length;
      const hedefSatir = (t.satirlar && t.satirlar[1]) ? t.satirlar[1] : 1;
      ornekSatir = (ls[hedefSatir - 1] || "").trim().slice(0, 140);
    } else if (varMi) {
      satirSayisi = 1;
      ornekSatir = "derlenmis on yuz paketi (" + fs.statSync(t.dosya).size + " bayt)";
    }
    sonuc.dosyalar[vid] = { var: varMi, toplam_satir: satirSayisi, ornek: ornekSatir };
  }
  if (t.paket) {
    if (t.paket === "libc6") {
      let ver = null;
      const p = "/var/lib/dpkg/status.d/libc6";
      if (fs.existsSync(p)) {
        const m = fs.readFileSync(p, "utf8").match(/^Version:\s*(.+)$/m);
        ver = m ? m[1].trim() : null;
      }
      sonuc.paketler[vid] = { kurulu: ver ? [p + "@" + ver] : [] };
    } else {
      const bulunan = [];
      function ara(d, derinlik) {
        if (derinlik > 4 || !fs.existsSync(d)) return;
        const pj = path.join(d, t.paket, "package.json");
        if (fs.existsSync(pj)) {
          const v = JSON.parse(fs.readFileSync(pj, "utf8")).version;
          bulunan.push(pj + "@" + v);
        }
        for (const e of fs.readdirSync(d, { withFileTypes: true })) {
          if (e.isDirectory() && e.name !== ".bin") {
            const alt = path.join(d, e.name, "node_modules");
            if (fs.existsSync(alt)) ara(alt, derinlik + 1);
          }
        }
      }
      ara("node_modules", 0);
      sonuc.paketler[vid] = { kurulu: bulunan };
    }
  }
}
console.log(JSON.stringify(sonuc));
"""


def imaj_statik_denetimi(cevrimdisi: bool = False) -> tuple[dict, str]:
    """Sabitlenmiş Juice Shop imajında dosya, satır ve paket sürümlerini salt-okunur doğrular."""
    if not cevrimdisi and shutil.which("docker"):
         payload = json.dumps(
             {k: {"dosya": v.get("dosya"), "satirlar": v.get("satirlar"), "paket": v.get("paket")}
              for k, v in TANIMLAR.items()}
         )
         r = subprocess.run(
             ["docker", "run", "--rm", "--entrypoint", "/nodejs/bin/node", HEDEF_IMAJ, "-e", NODE_DENETIM_BETIGI, payload],
             capture_output=True, text=True, encoding="utf-8", timeout=60,
         )
         if r.returncode == 0 and r.stdout.strip():
             return json.loads(r.stdout.strip()), "canli_imaj"
    if CIKTI_JSON.exists():
        eski = json.loads(CIKTI_JSON.read_text(encoding="utf-8"))
        dosyalar = {}
        paketler = {}
        for vid, kayit in eski.get("kayitlar", {}).items():
            kk = kayit.get("kaynak_kodu", {})
            if "toplam_satir" in kk:
                dosyalar[vid] = {"var": kk.get("dosya_dogrulandi", True),
                                 "toplam_satir": kk["toplam_satir"],
                                 "ornek": kk.get("kod_satiri", "")}
            if "kurulu_konumlar" in kk:
                paketler[vid] = {"kurulu": kk["kurulu_konumlar"]}
        return {"imaj_surumu": eski.get("imaj_surumu", "20.2.0"), "dosyalar": dosyalar, "paketler": paketler}, "kayitli_json"
    raise RuntimeError("Docker imajına erişilemedi ve kayıtlı statik_kanitlar.json bulunamadı.")


def savunma_kurallarini_oku() -> dict:
    """defense/ altındaki gerçek kural ve yapılandırma dosyalarından kural kimliklerini ve satırlarını çıkarır."""
    vp_yol = KOK / "defense" / "modsecurity" / "REQUEST-900-VIRTUAL-PATCHES-JUICESHOP.conf"
    ex_yol = KOK / "defense" / "modsecurity" / "REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf"
    ng_yol = KOK / "defense" / "nginx" / "default.conf.template"
    su_yol = KOK / "defense" / "suricata" / "rules" / "local.rules"
    dc_yol = KOK / "defense" / "docker-compose.yml"

    sanal_yamalar = {}
    for i, satir in enumerate(vp_yol.read_text(encoding="utf-8").splitlines(), 1):
        m = re.search(r"id:(101\d\d)", satir)
        if m:
            sanal_yamalar[m.group(1)] = f"{vp_yol.relative_to(KOK).as_posix()}:{i}"

    istisnalar = {}
    for i, satir in enumerate(ex_yol.read_text(encoding="utf-8").splitlines(), 1):
        m = re.search(r"id:(100\d\d)", satir)
        if m:
            istisnalar[m.group(1)] = f"{ex_yol.relative_to(KOK).as_posix()}:{i}"

    suricata = {}
    for i, satir in enumerate(su_yol.read_text(encoding="utf-8").splitlines(), 1):
        m = re.search(r"sid:(9000\d+);", satir)
        if m:
            suricata[m.group(1)] = f"{su_yol.relative_to(KOK).as_posix()}:{i}"

    compose_metin = dc_yol.read_text(encoding="utf-8")
    internal_ag = "internal: true" in compose_metin
    oauth_ops = "--allowed-role=ops" in compose_metin
    nginx_satir_sayisi = len(ng_yol.read_text(encoding="utf-8").splitlines())

    return {
        "sanal_yamalar": sanal_yamalar,
        "istisnalar": istisnalar,
        "suricata": suricata,
        "internal_ag": internal_ag,
        "oauth_ops": oauth_ops,
        "nginx_dosya": ng_yol.relative_to(KOK).as_posix(),
        "nginx_satir_sayisi": nginx_satir_sayisi,
    }


def kanit_uret(cevrimdisi: bool = False) -> dict:
    envanter = {r["vuln_id"]: r for r in csv.DictReader(INV.open(encoding="utf-8"))}
    esleme = {r["vuln_id"]: r for r in csv.DictReader(ESLEME.open(encoding="utf-8"))}
    imaj_veri, mod = imaj_statik_denetimi(cevrimdisi=cevrimdisi)
    sav = savunma_kurallarini_oku()

    hatalar = []
    kayitlar = {}

    for vid in sorted(envanter):
        if vid not in TANIMLAR:
            hatalar.append(f"{vid}: TANIMLAR içinde eksik")
            continue
        t = TANIMLAR[vid]
        e = esleme.get(vid, {})

        # 1. Kaynak kodu / bağımlılık doğrulaması
        if "dosya" in t:
            if t["dosya"].startswith("defense/"):
                p = KOK / t["dosya"]
                dosya_ok = p.is_file()
                ls = p.read_text(encoding="utf-8").splitlines() if dosya_ok else []
                ornek = ls[t["satirlar"][0] - 1].strip() if dosya_ok and ls else ""
                toplam_satir = len(ls)
            else:
                d = imaj_veri["dosyalar"].get(vid, {})
                dosya_ok = bool(d.get("var"))
                toplam_satir = d.get("toplam_satir", 0)
                ornek = d.get("ornek", "")
            if not dosya_ok:
                hatalar.append(f"{vid}: hedef dosya doğrulanamadı ({t['dosya']})")
            bas, bit = t["satirlar"]
            konum = t["dosya"] if bas == bit == 1 else f"{t['dosya']}:{bas}-{bit}"
            if t.get("ek_dosya"):
                konum = f"{konum} ({t['ek_dosya']})"
            kaynak_kodu = {
                "tur": t["kategori"],
                "konum": konum,
                "uc_nokta": t["uc_nokta"],
                "aciklama": t["kod_ozeti"],
                "dosya_dogrulandi": dosya_ok,
                "toplam_satir": toplam_satir,
                "kod_satiri": ornek,
            }
        else:
            kurulu = imaj_veri["paketler"].get(vid, {}).get("kurulu", [])
            beklenen = t["beklenen_surumler"]
            surum_ok = all(any(k.endswith("@" + b) for k in kurulu) for b in beklenen)
            if not surum_ok:
                hatalar.append(f"{vid}: beklenen paket sürümü ({beklenen}) imajda bulunamadı ({kurulu})")
            kaynak_kodu = {
                "tur": t["kategori"],
                "konum": ", ".join(kurulu),
                "uc_nokta": t["cagri_noktasi"],
                "zincir": t["zincir"],
                "erisilebilirlik": t["erisilebilirlik"],
                "aciklama": t["kod_ozeti"],
                "dosya_dogrulandi": surum_ok,
                "kurulu_konumlar": kurulu,
            }

        # 2. Savunma kuralı izlenebilirliği doğrulaması
        kural_etiketleri = []
        for sy in t.get("sanal_yama_id", []):
            if sy not in sav["sanal_yamalar"]:
                hatalar.append(f"{vid}: ModSecurity kural id:{sy} dosyada bulunamadı")
            else:
                kural_etiketleri.append(f"ModSecurity id:{sy} ({sav['sanal_yamalar'][sy]})")
        for crs in t.get("crs_id", []):
            kural_etiketleri.append(f"OWASP CRS {crs}")
        for sid in t.get("suricata_sid", []):
            if sid not in sav["suricata"]:
                hatalar.append(f"{vid}: Suricata sid:{sid} local.rules içinde bulunamadı")
            else:
                kural_etiketleri.append(f"Suricata sid:{sid} ({sav['suricata'][sid]})")
        for ng in t.get("nginx_satir", []):
            kural_etiketleri.append(f"Nginx {sav['nginx_dosya']}:{ng}")
        if vid == "V009" and sav["oauth_ops"]:
            kural_etiketleri.append("oauth2-proxy --allowed-role=ops (Keycloak realm-lab.json)")
        if vid == "V010" and sav["internal_ag"]:
            kural_etiketleri.append("Docker backend ağı internal:true (defense/docker-compose.yml:181)")

        # 3. Saldırı grafiği girdileri: giriş rotası / tetikleyen yol, hedef, erişilebilirlik çarpanı
        inv = envanter[vid]
        if "dosya" in t:
            rota, rota_kaniti, oturum = GIRIS_ROTALARI[vid]
            beklenen_giris = giris_kurali(rota)
            kaynak_kodu["giris"] = {"nokta": beklenen_giris, "rota": rota, "kanit": rota_kaniti, "oturum": oturum}
            if (inv.get("requires_capability") or "none") == "none" and inv["entry_point"] != beklenen_giris:
                hatalar.append(f"{vid}: entry_point {inv['entry_point']!r}, rota kuralına göre {beklenen_giris!r} ({rota})")
            if (inv["auth_required"] == "evet") != oturum:
                hatalar.append(f"{vid}: auth_required {inv['auth_required']!r}, rota kanıtı {'evet' if oturum else 'hayir'} ({rota_kaniti})")
            sinif = t["kategori"]
        else:
            kaynak_kodu["tetikleyen_yol"] = TETIKLEYEN_YOL[vid]
            if (inv.get("requires_capability") or "none") == "none" and inv["entry_point"] != "dependency":
                hatalar.append(f"{vid}: bağımlılık kaydının entry_point'i 'dependency' olmalı")
            sinif = t["erisilebilirlik"]
        hedef, gerekce = HEDEF_KANITI[vid]
        if inv.get("hedef") != hedef:
            hatalar.append(f"{vid}: envanterdeki hedef {inv.get('hedef')!r}, kanıtlı hedef {hedef!r}")
        if inv.get("hedef_gerekcesi") != gerekce:
            hatalar.append(f"{vid}: envanterdeki hedef_gerekcesi statik kanıttakiyle aynı değil")

        kayitlar[vid] = {
            "vuln_id": vid,
            "ad": envanter[vid]["name"],
            "cwe_id": envanter[vid]["cwe_id"],
            "cve_id": envanter[vid]["cve_id"] or None,
            "dogrulandi": True,
            "kaynak_kodu": kaynak_kodu,
            "erisilebilirlik_carpani": ERISILEBILIRLIK_CARPANI[sinif],
            "hedef_kaniti": {"hedef": hedef, "gerekce": gerekce, "cia": cia(inv["cvss_vector"])},
            "savunma": {
                "dayanak": e.get("dayanak", ""),
                "kurallar": kural_etiketleri,
                "aciklama": t["savunma_ozeti"],
                "esleme_kaniti": e.get("kanit", ""),
            },
        }

    if hatalar:
        for h in hatalar:
            print(f"[HATA] {h}", file=sys.stderr)
        raise SystemExit(1)

    paket = {
        "hedef_imaj": HEDEF_IMAJ,
        "imaj_surumu": imaj_veri["imaj_surumu"],
        "dogrulama_kipi": mod,
        "toplam_kayit": len(kayitlar),
        "dogrulanan_kayit": sum(1 for k in kayitlar.values() if k["dogrulandi"]),
        "savunma_ozeti": {
            "sanal_yama_sayisi": len(sav["sanal_yamalar"]),
            "istisna_sayisi": len(sav["istisnalar"]),
            "suricata_yerel_kural": len(sav["suricata"]),
            "backend_internal_ag": sav["internal_ag"],
            "iam_ops_rolu": sav["oauth_ops"],
        },
        "kayitlar": kayitlar,
    }
    return paket


def md_metni(paket: dict) -> str:
    """Paketin rapor Markdown'ını döndürür (dosyaya yazmaz)."""
    ERISIM_ETIKET = {
        "dogrudan_calisma_zamani": "Doğrudan çalışma zamanı (`import`/`require`)",
        "dolayli_calisma_zamani": "Dolaylı çalışma zamanı (alt paket)",
        "dolayli_kisitli": "Dolaylı / kısıtlı (açıklı fonksiyon çağrılmıyor)",
        "kurulum_bagimliligi": "Kurulum / derleme alt bağımlılığı",
        "isletim_sistemi_paketi": "İşletim sistemi taban paketi (`dpkg`)",
    }
    satirlar = [
        "# Statik Kaynak Kodu, Bağımlılık Erişilebilirliği ve Savunma İzlenebilirlik Raporu",
        "",
        f"- **Doğrulanan hedef imaj:** `{paket['hedef_imaj']}` (uygulama sürümü `{paket['imaj_surumu']}`)",
        f"- **Kapsam:** {paket['dogrulanan_kayit']} / {paket['toplam_kayit']} dondurulmuş envanter kaydı",
        "- **Üretim komutu:** `python tools/kanit_dogrula.py` (`inventory/raw/statik_kanitlar.json`)",
        "",
        "Bu belge aktif saldırı yükü göndermeden; hedef konteyner imajındaki gerçek TypeScript kaynak dosyalarını, "
        "`package-lock.json` / `node_modules` bağımlılık zincirini, `dpkg` paket veritabanını ve `defense/` "
        "altındaki ModSecurity, Nginx, Suricata, Keycloak/oauth2-proxy yapılandırmalarını satır düzeyinde eşleştirir.",
        "",
        "## 1. Uygulama ve Yapılandırma Zafiyetleri (`V001`–`V021`)",
        "",
        "| ID | Zafiyet | Kaynak Konumu & Uç Nokta | Kök Neden (Statik İnceleme) | Savunma İzlenebilirliği |",
        "|---|---|---|---|---|",
    ]
    for vid, k in sorted(paket["kayitlar"].items()):
        kk = k["kaynak_kodu"]
        if kk["tur"] in ("bagimlilik", "isletim_sistemi"):
            continue
        kurallar = "<br>".join(f"`{x}`" for x in k["savunma"]["kurallar"]) or "Ağ katmanı kapsam dışı"
        satirlar.append(
            f"| **{vid}** | {k['ad']} ({k['cwe_id']}) | `{kk['konum']}`<br>`{kk['uc_nokta']}` | "
            f"{kk['aciklama']} | {kurallar}<br>{k['savunma']['aciklama']} |"
        )

    satirlar += [
        "",
        "## 2. Bağımlılık ve İşletim Sistemi Paketi Zafiyetleri (`V022`–`V036`)",
        "",
        "| ID | CVE & Paket | İmaj İçi Konum ve Bağımlılık Zinciri | Erişilebilirlik & Çağrı Noktası | Savunma Değerlendirmesi |",
        "|---|---|---|---|---|",
    ]
    for vid, k in sorted(paket["kayitlar"].items()):
        kk = k["kaynak_kodu"]
        if kk["tur"] not in ("bagimlilik", "isletim_sistemi"):
            continue
        erisim = ERISIM_ETIKET.get(kk.get("erisilebilirlik", ""), kk.get("erisilebilirlik", ""))
        satirlar.append(
            f"| **{vid}** | `{k['cve_id']}`<br>{k['ad']} | `{kk['zincir']}`<br>Konum: `{kk['konum']}` | "
            f"**{erisim}**<br>`{kk['uc_nokta']}` | {k['savunma']['aciklama']} |"
        )
    HEDEF_AD = {"node_target_admin": "Yönetici erişimi", "node_target_leak": "Veri sızıntısı",
                "node_target_account_takeover": "Hesap ele geçirme", "node_target_rce": "Kod çalıştırma",
                "node_target_dos": "Hizmet kesintisi"}
    satirlar += [
        "",
        "## 3. Saldırı Grafiği Girdileri: Giriş, Hedef ve Erişilebilirlik",
        "",
        "Giriş noktası `server.ts` rota tablosundan kuralla türetilir (`login`: kimlik doğrulama ve parola sıfırlama; "
        "`search`: ürün arama; `api`: `/api/*`, `/rest/basket*`, `/file-upload`; diğerleri `web`). Bağımlılıklar "
        "`dependency` girişinden gelir; açıklı koda ulaşan yol `tetikleyen_yol` alanındadır. Hedef CWE kümesinden "
        "değil, kayıt bazlı kod kanıtı ve NVD CIA vektöründen gelir. Yoldaki olasılık "
        "`P_i = CVSS olasılığı × erişilebilirlik çarpanı` (`graph/find_paths.py`). Envanterdeki `entry_point`, "
        "`auth_required`, `hedef` ve `hedef_gerekcesi` bu tabloyla uyuşmazsa araç hata verir.",
        "",
        "| ID | Giriş / tetikleyen yol | Hedef | CIA | Çarpan | Hedef gerekçesi |",
        "|---|---|---|---|---|---|",
    ]
    for vid, k in sorted(paket["kayitlar"].items()):
        kk, hk = k["kaynak_kodu"], k["hedef_kaniti"]
        if "giris" in kk:
            g = kk["giris"]
            giris = f"`{g['nokta']}`: `{g['rota']}`<br>{g['kanit']}" + (" (oturum gerekir)" if g["oturum"] else "")
        else:
            giris = f"`dependency`: {kk['tetikleyen_yol']}"
        satirlar.append(f"| **{vid}** | {giris} | {HEDEF_AD.get(hk['hedef'], hk['hedef'])} | `{hk['cia']}` | "
                        f"×{k['erisilebilirlik_carpani']:.2f} | {hk['gerekce']} |")
    satirlar.append("")
    return "\n".join(satirlar)


def md_yaz(paket: dict) -> None:
    CIKTI_MD.write_text(md_metni(paket), encoding="utf-8")


def karsilastir(paket: dict, cevrimdisi: bool = False) -> list[str]:
    """Taze üretilen paketi envanterden committed statik_kanitlar.json ile karşılaştırır.

    Fark varsa Türkçe hata mesajı listesi döndürür; her şey tutarlıysa boş liste.
    cevrimdisi=True iken dogrulama_kipi farkı beklenir (paket kayitli_json,
    committed dosya canli_imaj olabilir) ve bu fark hata sayılmaz.
    """
    if not CIKTI_JSON.exists():
        return [f"Committed dosya yok: {CIKTI_JSON.relative_to(KOK).as_posix()}"]
    try:
        eski = json.loads(CIKTI_JSON.read_text(encoding="utf-8"))
    except (ValueError, OSError) as e:
        return [f"Committed okunamadı ({CIKTI_JSON.relative_to(KOK).as_posix()}): {e}"]

    hatalar = []
    for alan in ("hedef_imaj", "imaj_surumu", "toplam_kayit", "dogrulanan_kayit"):
        if paket.get(alan) != eski.get(alan):
            hatalar.append(f"{alan}: taze={paket.get(alan)!r}, committed={eski.get(alan)!r}")

    if paket.get("dogrulama_kipi") != eski.get("dogrulama_kipi") and not cevrimdisi:
        # cevrimdisi modda dogrulama_kipi farkı beklenir; hata sayılmaz.
        hatalar.append(
            f"dogrulama_kipi: taze={paket.get('dogrulama_kipi')!r}, committed={eski.get('dogrulama_kipi')!r}")

    if not cevrimdisi:
        taze_kayitlar = paket.get("kayitlar", {})
        eski_kayitlar = eski.get("kayitlar", {})
        for vid in sorted(set(taze_kayitlar) | set(eski_kayitlar)):
            if taze_kayitlar.get(vid) != eski_kayitlar.get(vid):
                hatalar.append(f"kayıt {vid}: taze ve committed arasında fark var")

    if cevrimdisi and CIKTI_MD.exists():
        taze_md = md_metni(paket)
        dosya_md = CIKTI_MD.read_text(encoding="utf-8")
        # dogrulama_kipi içeren satırlar ayıklanarak karşılaştırılır (kip farkı beklenir).
        taze_satirlar = [s for s in taze_md.splitlines() if "dogrulama_kipi" not in s]
        dosya_satirlar = [s for s in dosya_md.splitlines() if "dogrulama_kipi" not in s]
        if taze_satirlar != dosya_satirlar:
            hatalar.append(
                f"{CIKTI_MD.relative_to(KOK).as_posix()} içeriği taze üretilen raporla aynı değil")

    return hatalar


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cevrimdisi", action="store_true", help="Docker çalıştırmadan kayıtlı imaj verisini doğrula")
    ap.add_argument("--sadece-kontrol", action="store_true",
                    help="Çıktıları yazmadan taze paketi committed statik_kanitlar.json ile karşılaştır")
    args = ap.parse_args()

    paket = kanit_uret(cevrimdisi=args.cevrimdisi)
    if args.sadece_kontrol:
        hatalar = karsilastir(paket, cevrimdisi=args.cevrimdisi)
        if hatalar:
            for h in hatalar:
                print(f"[HATA] {h}", file=sys.stderr)
            sys.exit(1)
        print(f"Doğrulandı (salt-okunur, {paket['dogrulama_kipi']}): "
              f"{paket['dogrulanan_kayit']}/{paket['toplam_kayit']} kayıt")
        return
    CIKTI_JSON.write_text(json.dumps(paket, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_yaz(paket)
    print(f"Doğrulandı ({paket['dogrulama_kipi']}): {paket['dogrulanan_kayit']}/{paket['toplam_kayit']} kayıt")
    print(f"Yazıldı: {CIKTI_JSON.relative_to(KOK).as_posix()} ve {CIKTI_MD.relative_to(KOK).as_posix()}")


if __name__ == "__main__":
    main()
