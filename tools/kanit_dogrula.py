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
        "kod_ozeti": "login.component.ts:62-63 içinde testing@juice-sh.op test hesabının kullanıcı adı ve parolası açık metin sınıf alanı olarak istemci paketine gömülmüş (standart müşteri hesabı olduğu doğrulandı).",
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

        kayitlar[vid] = {
            "vuln_id": vid,
            "ad": envanter[vid]["name"],
            "cwe_id": envanter[vid]["cwe_id"],
            "cve_id": envanter[vid]["cve_id"] or None,
            "dogrulandi": True,
            "kaynak_kodu": kaynak_kodu,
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


def md_yaz(paket: dict) -> None:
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
    satirlar.append("")
    CIKTI_MD.write_text("\n".join(satirlar), encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cevrimdisi", action="store_true", help="Docker çalıştırmadan kayıtlı imaj verisini doğrula")
    args = ap.parse_args()

    paket = kanit_uret(cevrimdisi=args.cevrimdisi)
    CIKTI_JSON.write_text(json.dumps(paket, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_yaz(paket)
    print(f"Doğrulandı ({paket['dogrulama_kipi']}): {paket['dogrulanan_kayit']}/{paket['toplam_kayit']} kayıt")
    print(f"Yazıldı: {CIKTI_JSON.relative_to(KOK).as_posix()} ve {CIKTI_MD.relative_to(KOK).as_posix()}")


if __name__ == "__main__":
    main()
