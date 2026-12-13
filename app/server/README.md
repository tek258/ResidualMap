# ResidualMap arayüzü (FastAPI + React)

Streamlit uygulamasının yerini alacak yeni arayüz. Hesap kodu değişmedi: ekranlar `app/pipeline/`,
ekibin scriptleri (`ai/onlem_secimi.py`, `graph/`, `defense/test-waf.sh`) ve dondurulmuş sonuç
dosyaları üzerinden çalışır.

## Çalıştırma

Repo kök dizininde:

```powershell
pip install -r requirements-app.txt
python app/server/main.py
```

Tarayıcıda http://localhost:8000 açılır. Sunucu yalnızca bu bilgisayardan erişilebilir. Derlenmiş ön yüz
`app/server/static/` içinde geldiği için **Node gerekmez**.

## Ekranlar

| Sekme | Ne gösterir |
|---|---|
| Genel bakış | Açık / zayıf / kesik yollar, kritik varlıklar, önce yapılacak önlemler, en riskli açık yollar |
| Saldırı yolları | Liste (filtre, sayfalama, yol ayrıntısı) ve katmanlı grafik (kontroller öncesi / bugün / %30 planı sonrası; zafiyete tıklayınca "nasıl ulaşılıyor, neden bu varlığa gidiyor") |
| Zafiyetler | AI ve CVSS skorları yan yana, ayrışanlar işaretli; "Model ne düşündü?" paneli |
| Savunma | `test-waf.sh` sonuçları: saldırı ve kontrol istekleri yan yana. Lab açıksa "Testi çalıştır" betiği gerçekten çalıştırır. Canlı sömürü gösterimi: V001 önce WAF gözlem modunda (admin oturumu alınır), sonra engelleme modunda (403) sömürülür (`docs/canli-somuru.md`) |
| Önlem planı | "Riski %X azalt" hedefine en az eforla ulaşan önlemler ve uygulama sırası |
| Analizler | Ortam durumu; yeni analiz (hedef → tarama → bulgu seçimi ve grafiğe bağlantı → grafik ve AI skoru); analizleri açma. Açık analiz bütün sonuç sekmelerine yansır |

## Yerel AI

Ollama açıksa (Analizler → "Ortamı başlat" açar): Zafiyetler'de "Modele giden prompt" ve "Şimdi canlı skorla",
Önlem planında "Planı AI ile açıkla", Analizler'de yeni bulgular için "AI'ya sor" ve "modelle skorla".
Bütün çağrılar sağ üstteki **AI izi** sayfasında görünür. Referans analizde canlı skor yalnızca gösterilir;
ekibin dondurulmuş sonuçları değişmez.

## Henüz yapılmayanlar

- Yeni bulguların grafiğe bağlantısını elle düzeltme (hedef, giriş, yetkinlik). Şimdilik ekip kuralı,
  MITRE CWE ve AI önerisi kullanılır; elle düzeltme Streamlit'te (`streamlit run app/main.py`, 3. adım).

## Geliştirme

| | Nerede |
|---|---|
| API | `app/server/main.py` (uç noktalar), `referans.py` (ekran verileri), `plan.py`, `savunma.py`, `somuru.py`, `ortam_durum.py` |
| Ekranda görünen adlar | `app/server/etiketler.py`, zafiyet açıklamaları `app/server/aciklama.py` |
| Renkler, yazı tipi | `app/web/src/index.css` (tasarım token'ları) |
| Ortak parçalar | `app/web/src/bilesenler/ortak.tsx` |
| Ekranlar | `app/web/src/sayfalar/` (canlı sömürü bölümü: `bilesenler/CanliSomuru.tsx`) |

Ön yüzü değiştirmek için Node 20+ gerekir:

```powershell
cd app/web
npm install
npm run dev      # http://localhost:5173, API için python app/server/main.py açık olmalı
npm run build    # app/server/static/ güncellenir; bunu da commit'leyin
```

Testler (sayıların ekibin sonuçlarıyla aynı kaldığını denetler):

```powershell
pip install -r requirements-test.txt
python -m pytest app/server/test_api.py
```
