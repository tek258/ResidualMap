# Sonuç dosyaları

Rapordaki bütün sayılar bu dosyalardan gelir. `v-sonuclar` etiketinden sonra bu dosyalara dokunulmaz; hata bulunursa K1'e bildirilir ve düzeltme ayrı bir etiketle (`v-sonuclar-2`) yapılır.

Bu belge `python tools/sonuc_kontrol.py` ile üretilir. SHA-256 özetleri, metin dosyalarında satır sonları LF'ye çevrilerek hesaplanır; Windows ve Linux klonları aynı özeti verir.

## Dosyalar

| Dosya | İçerik | Üreten | Komut | Kayıt | SHA-256 |
|---|---|---|---|---|---|
| `inventory/inventory_v1.0.csv` | Dondurulmuş envanter | K2 (elle, S1) | `-` | 36 | `92630def8c83e8c9…` |
| `inventory/control_mapping.csv` | Kontrol eşlemesi (etki, dayanak, kanıt) | K2 (elle, S4-S5) | `-` | 36 | `f01b2a891c01afc3…` |
| `inventory/after_controls.csv` | Kontroller açıkken durum | inventory/build_after_controls.py | `python inventory/build_after_controls.py` | 36 | `9d4f8d02b287a945…` |
| `ai/results_v2_llm.csv` | AI risk skoru (risk_before) | ai/model_v2_local_llm.py | `python ai/model_v2_local_llm.py --tekrar-ids V001 V012 V035` | 36 | `134c568bc94611bc…` |
| `ai/residual_risk.csv` | Zafiyet düzeyinde artık risk | ai/residual_risk.py | `python ai/residual_risk.py` | 36 | `6b12cc2f7aa79319…` |
| `ai/before_after.csv` | Önce/sonra tablosu | ai/before_after.py | `python ai/before_after.py` | 36 | `8bbd22423299b837…` |
| `graph/edges.json` | Saldırı grafiği kenarları | graph/generate_edges.py | `python graph/generate_edges.py` | 72 | `8ffab5f3deddac8f…` |
| `graph/paths.json` | Saldırı yolları ve riskleri | graph/find_paths.py | `python graph/find_paths.py` | 36 | `fa8ee4e998668b1e…` |
| `graph/edges_after.json` | Kontrol sonrası kenar durumları | graph/cut_edges.py | `python graph/cut_edges.py` | 72 | `bb75efbb9744c90d…` |
| `graph/paths_after.json` | Kontrol sonrası yol durumu ve riski | graph/paths_after.py | `python graph/paths_after.py` | 36 | `6517799f9b890740…` |
| `docs/once-sonra-ozet.md` | Önce/sonra özeti | ai/before_after.py | `python ai/before_after.py` | - | `b4d46fc51d3a08c0…` |
| `report/img/once-sonra.png` | Rapor grafiği | ai/before_after.py | `python ai/before_after.py` | - | `d2a41555a49f6aff…` |
| `graph/attack_graph_v2.html` | Grafik (önce) | graph/visualize_graph.py | `python graph/visualize_graph.py` | - | `b00e3998cc06bbf4…` |
| `graph/attack_graph_after.html` | Grafik (sonra) | graph/visualize_graph.py | `python graph/visualize_graph.py --after` | - | `0de9042c184e0849…` |
| `report/img/graf-once.png` | Rapor görseli | tarayıcı ekran görüntüsü | `attack_graph_v2.html, 1600×900, fizik yerleşimi durduktan sonra, ölçek 2` | - | `bdea64101715dfca…` |
| `report/img/graf-sonra.png` | Rapor görseli | tarayıcı ekran görüntüsü | `attack_graph_after.html, 1600×900, fizik yerleşimi durduktan sonra, ölçek 2` | - | `258256e376e4de70…` |
| `inventory/onlem_katalogu.csv` | Aday önlemler: etki, efor, kesinti, gerekçe | elle (ek savunma) | `-` | 15 | `c9afdf0fa016b3fe…` |
| `ai/onlem_tekil.csv` | Önlemler tek başına | ai/onlem_secimi.py | `python ai/onlem_secimi.py` | 15 | `74f712c599ccb121…` |
| `ai/onlem_secimi.json` | Bütçeye göre en iyi bileşim | ai/onlem_secimi.py | `python ai/onlem_secimi.py` | 4 | `89269720875f6825…` |
| `docs/onlem-secimi.md` | Önlem seçimi özeti | ai/onlem_secimi.py | `python ai/onlem_secimi.py` | - | `8a7e83831f01d72e…` |
| `report/img/onlem-butce.png` | Rapor grafiği | ai/onlem_secimi.py | `python ai/onlem_secimi.py` | - | `359df9fffa32b273…` |
| `inventory/raw/statik_kanitlar.json` | Statik kod, bağımlılık erişilebilirliği ve kural doğrulaması | tools/kanit_dogrula.py | `python tools/kanit_dogrula.py` | 36 | `77695dbb52636960…` |
| `docs/kanit-dogrulama.md` | Statik doğrulama ve izlenebilirlik raporu | tools/kanit_dogrula.py | `python tools/kanit_dogrula.py` | - | `744213d54e177e50…` |

Tam özetler (`sha256sum` çıktısıyla karşılaştırmak için; satır sonları LF):

```
92630def8c83e8c979f96c83e57d26cc0623d967865fc0751c452177290115a4  inventory/inventory_v1.0.csv
f01b2a891c01afc34e922edc30ab99a00d2f30e08379363c286d55614f04acbd  inventory/control_mapping.csv
9d4f8d02b287a94576a9a8d7d844344a4f83f0de7cba9152342537f2ea25c85f  inventory/after_controls.csv
134c568bc94611bc4fcac40c6405a8aec2488b776348cd80c9fb178566c1f211  ai/results_v2_llm.csv
6b12cc2f7aa793197a56895ffe5796f2cbbd484a4f67f09cf8caef5475f5e63e  ai/residual_risk.csv
8bbd22423299b837408dcacdb9b703c4640ade535d50466b9bc7e721a950b52b  ai/before_after.csv
8ffab5f3deddac8fa86eb57346e668f3961d591250bfb9a149356bf51c1f5372  graph/edges.json
fa8ee4e998668b1e1c000d895b45a8a0b6b44f8e0f3efc1be3aa79b685c59cce  graph/paths.json
bb75efbb9744c90d5b59e0ea4c935f60cac57cc029f8e6e482658c68cce190b3  graph/edges_after.json
6517799f9b8907401be1b2252727c3c01a4acc47bc86a3dd45e11f6ebb00662b  graph/paths_after.json
b4d46fc51d3a08c03c2576a97de5c600d42ba6f25b4845130495279478480691  docs/once-sonra-ozet.md
d2a41555a49f6aff860da150348a7c9830a65bad5b7e7a6d3f7aeb6d25d4e102  report/img/once-sonra.png
b00e3998cc06bbf4ca05350ab385dcfd7af90211cec476560d8bb679f45bf7d9  graph/attack_graph_v2.html
0de9042c184e0849798f1d514acfa26e5c82668c4d3f10540f1a5ae3bd53e37a  graph/attack_graph_after.html
bdea64101715dfca3d0d14c7589f0364174399a8a4f5be03065738d38cb5f242  report/img/graf-once.png
258256e376e4de707c2462f00d9de37f2da1b2409403e8a79c3097bee92e80b1  report/img/graf-sonra.png
c9afdf0fa016b3fecd566f62df19c44f793ef65d0d60a440423392bf7d54f80c  inventory/onlem_katalogu.csv
74f712c599ccb1219a82ed763ef485bdf07d6b0734c744605f5a41b0c1386d92  ai/onlem_tekil.csv
89269720875f6825af20152c201445365bab54cf8057b2113a0aafd242ada4cf  ai/onlem_secimi.json
8a7e83831f01d72ec4ba7fee7404fd0c1c063e6228749de09ff3fbc5e6f11125  docs/onlem-secimi.md
359df9fffa32b273eef9a20344318387982650d0509f4e5faa2b14564614d36e  report/img/onlem-butce.png
77695dbb52636960e5c6d20d825d4d3f1f0a5667ee394a4e362ffa016d1beda5  inventory/raw/statik_kanitlar.json
744213d54e177e507191eedebc5f4b3a3b921497b2e743cf38bf8fffe557616b  docs/kanit-dogrulama.md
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
- Önlem seçimi: 15 aday, bütün önlemlerle (48 sa) yol riski 154.85 -> 64.34
- Tutarsızlık yok.
