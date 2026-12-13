# Sonuç dosyaları

Rapordaki bütün sayılar bu dosyalardan gelir. `v-sonuclar` etiketinden sonra bu dosyalara dokunulmaz; hata bulunursa K1'e bildirilir ve düzeltme ayrı bir etiketle (`v-sonuclar-2`) yapılır.

Bu belge `python tools/sonuc_kontrol.py` ile üretilir. SHA-256 özetleri, metin dosyalarında satır sonları LF'ye çevrilerek hesaplanır; Windows ve Linux klonları aynı özeti verir.

## Dosyalar

| Dosya | İçerik | Üreten | Komut | Kayıt | SHA-256 |
|---|---|---|---|---|---|
| `inventory/inventory_v1.0.csv` | Dondurulmuş envanter | K2 (elle, S1) | `-` | 36 | `a9ee9d454609a116…` |
| `inventory/control_mapping.csv` | Kontrol eşlemesi (etki, dayanak, kanıt) | K2 (elle, S4-S5) | `-` | 36 | `99a7050d84da343c…` |
| `inventory/after_controls.csv` | Kontroller açıkken durum | inventory/build_after_controls.py | `python inventory/build_after_controls.py` | 36 | `9d4f8d02b287a945…` |
| `ai/results_v2_llm.csv` | AI risk skoru (risk_before) | ai/model_v2_local_llm.py | `python ai/model_v2_local_llm.py --tekrar-ids V001 V012 V035` | 36 | `134c568bc94611bc…` |
| `ai/residual_risk.csv` | Zafiyet düzeyinde artık risk | ai/residual_risk.py | `python ai/residual_risk.py` | 36 | `6b12cc2f7aa79319…` |
| `ai/before_after.csv` | Önce/sonra tablosu | ai/before_after.py | `python ai/before_after.py` | 36 | `8bbd22423299b837…` |
| `graph/edges.json` | Saldırı grafiği kenarları | graph/generate_edges.py | `python graph/generate_edges.py` | 72 | `c1e1d5315048d8b6…` |
| `graph/paths.json` | Saldırı yolları ve riskleri | graph/find_paths.py | `python graph/find_paths.py` | 36 | `70b624b096319094…` |
| `graph/edges_after.json` | Kontrol sonrası kenar durumları | graph/cut_edges.py | `python graph/cut_edges.py` | 72 | `dc93a18012157bea…` |
| `graph/paths_after.json` | Kontrol sonrası yol durumu ve riski | graph/paths_after.py | `python graph/paths_after.py` | 36 | `40d833f770133932…` |
| `docs/once-sonra-ozet.md` | Önce/sonra özeti | ai/before_after.py | `python ai/before_after.py` | - | `b4d46fc51d3a08c0…` |
| `report/img/once-sonra.png` | Rapor grafiği | ai/before_after.py | `python ai/before_after.py` | - | `d2a41555a49f6aff…` |
| `graph/attack_graph_v2.html` | Grafik (önce) | graph/visualize_graph.py | `python graph/visualize_graph.py` | - | `5651b4d3e8d46f12…` |
| `graph/attack_graph_after.html` | Grafik (sonra) | graph/visualize_graph.py | `python graph/visualize_graph.py --after` | - | `87b4de584836d043…` |
| `report/img/graf-once.png` | Rapor görseli | tarayıcı ekran görüntüsü | `attack_graph_v2.html, 1600×900, fizik yerleşimi durduktan sonra, ölçek 2` | - | `bdea64101715dfca…` |
| `report/img/graf-sonra.png` | Rapor görseli | tarayıcı ekran görüntüsü | `attack_graph_after.html, 1600×900, fizik yerleşimi durduktan sonra, ölçek 2` | - | `258256e376e4de70…` |
| `inventory/onlem_katalogu.csv` | Aday önlemler: etki, efor, kesinti, gerekçe | elle (ek savunma) | `-` | 15 | `c9afdf0fa016b3fe…` |
| `ai/onlem_tekil.csv` | Önlemler tek başına | ai/onlem_secimi.py | `python ai/onlem_secimi.py` | 15 | `4a77a25aed2e2bea…` |
| `ai/onlem_secimi.json` | Bütçeye göre en iyi bileşim | ai/onlem_secimi.py | `python ai/onlem_secimi.py` | 4 | `6423b31099efc9a3…` |
| `docs/onlem-secimi.md` | Önlem seçimi özeti | ai/onlem_secimi.py | `python ai/onlem_secimi.py` | - | `0faba35a205bb8ec…` |
| `report/img/onlem-butce.png` | Rapor grafiği | ai/onlem_secimi.py | `python ai/onlem_secimi.py` | - | `5285da59b2c08566…` |
| `inventory/raw/statik_kanitlar.json` | Statik kod, bağımlılık erişilebilirliği ve kural doğrulaması | tools/kanit_dogrula.py | `python tools/kanit_dogrula.py` | 36 | `9b2dd20552d2ea19…` |
| `docs/kanit-dogrulama.md` | Statik doğrulama ve izlenebilirlik raporu | tools/kanit_dogrula.py | `python tools/kanit_dogrula.py` | - | `2e1178df0389133c…` |

Tam özetler (`sha256sum` çıktısıyla karşılaştırmak için; satır sonları LF):

```
a9ee9d454609a11658645b80d083f782f5181f4f5eaa486ce6b1abbd7c45ddef  inventory/inventory_v1.0.csv
99a7050d84da343c2b4c70e2e3b1caede7c6cce5f97666ae01c3c94a74ccd9ad  inventory/control_mapping.csv
9d4f8d02b287a94576a9a8d7d844344a4f83f0de7cba9152342537f2ea25c85f  inventory/after_controls.csv
134c568bc94611bc4fcac40c6405a8aec2488b776348cd80c9fb178566c1f211  ai/results_v2_llm.csv
6b12cc2f7aa793197a56895ffe5796f2cbbd484a4f67f09cf8caef5475f5e63e  ai/residual_risk.csv
8bbd22423299b837408dcacdb9b703c4640ade535d50466b9bc7e721a950b52b  ai/before_after.csv
c1e1d5315048d8b6f10e4d09b39b6de7d07dfb58d9f9893b4ca70553f3dbb947  graph/edges.json
70b624b096319094c2e4903de87112c6957c13467e863c12c21f9581100d0699  graph/paths.json
dc93a18012157beac5d0b9e43ebe3c14a37e5849afa60501f86a030c871a9d2c  graph/edges_after.json
40d833f770133932a7cf4a3702d393e5ff5bbc4caf5dc40a1e20b40e3f02cdb8  graph/paths_after.json
b4d46fc51d3a08c03c2576a97de5c600d42ba6f25b4845130495279478480691  docs/once-sonra-ozet.md
d2a41555a49f6aff860da150348a7c9830a65bad5b7e7a6d3f7aeb6d25d4e102  report/img/once-sonra.png
5651b4d3e8d46f122dbe29b92e0f8c7f4b50e3448eb20c092060fe517dea67fb  graph/attack_graph_v2.html
87b4de584836d04368fb860118d011a15ea820cc65fb6d743f7e4e32f9de926c  graph/attack_graph_after.html
bdea64101715dfca3d0d14c7589f0364174399a8a4f5be03065738d38cb5f242  report/img/graf-once.png
258256e376e4de707c2462f00d9de37f2da1b2409403e8a79c3097bee92e80b1  report/img/graf-sonra.png
c9afdf0fa016b3fecd566f62df19c44f793ef65d0d60a440423392bf7d54f80c  inventory/onlem_katalogu.csv
4a77a25aed2e2bea209fee7c0c36cb21a8d6bb84aeb529a9d092f3f8c443b9ec  ai/onlem_tekil.csv
6423b31099efc9a3e8a78ed6b1f429a77fad86c9b679b72ace522b4de0fb35bb  ai/onlem_secimi.json
0faba35a205bb8ec4b614be3dfffe2bbdc0c0ab058a37128f9fda2be26e6d5a6  docs/onlem-secimi.md
5285da59b2c085660f70c1d42181729a65dc5e244c3449ae61f960b988d49a23  report/img/onlem-butce.png
9b2dd20552d2ea19c1ab5b4cb827b17719537e7ef9a02ef51109bd3c5becb94d  inventory/raw/statik_kanitlar.json
2e1178df0389133ca7aff3c858f159ab53b6ff8254ce52ae9b4d8167b9475c0f  docs/kanit-dogrulama.md
```

## Yeniden üretim sırası

Bir girdi değişirse sonraki adımların hepsi yeniden çalıştırılır:

1. `python graph/generate_edges.py` → `python graph/find_paths.py`
2. `python inventory/build_after_controls.py`
3. `python ai/residual_risk.py`
4. `python graph/cut_edges.py` → `python graph/paths_after.py`
5. `python ai/before_after.py`
6. `python graph/visualize_graph.py` ve `python graph/visualize_graph.py --after`; PNG'ler tarayıcıdan 1600×900 pencerede, yerleşim durduktan sonra alınır
7. `python ai/onlem_secimi.py` (önlem kataloğu ya da residual_risk değişirse)
8. `python tools/sonuc_kontrol.py`

## Kontrol sonucu

- Zafiyet: engellendi 12, azaltildi 3; yol: kesildi 13, zayifladi 4, acik 19
- Toplam artık risk: 240.30 -> 163.33 (%32.03)
- Önlem seçimi: 15 aday, bütün önlemlerle (48 sa) yol riski 101.44 -> 44.58
- Tutarsızlık yok.
