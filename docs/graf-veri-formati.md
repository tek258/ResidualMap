# Saldırı Grafiği Veri Formatı (`graph/*.json`)

Bu belge, `graph/` dizininde üretilen ve arayüz (`app/server/`) ile önlem motoru (`ai/onlem_secimi.py`) tarafından tüketilen dört JSON dosyasının şemasını tanımlar.

---

## 1. Düğüm Adlandırma Kuralları

| Düğüm Türü | Biçim / Örnekler | Kaynak |
|---|---|---|
| **Giriş noktası** | `node_entry_login`, `node_entry_api`, `node_entry_search`, `node_entry_web`, `node_entry_dependency` | `inventory/inventory_v1.0.csv` (`entry_point`) |
| **Zafiyet** | `V001` .. `V036` | `inventory/inventory_v1.0.csv` (`vuln_id`) |
| **Hedef varlık** | `node_target_admin`, `node_target_rce`, `node_target_account_takeover`, `node_target_leak`, `node_target_dos` | `graph/find_paths.py` (`TARGET_CRITICALITIES`) |

---

## 2. `graph/edges.json` (Savunma Öncesi Kenarlar)

Üreten: `python graph/generate_edges.py` · Referans kayıt sayısı: **72**

```json
{
  "source": "node_entry_login",
  "target": "V001",
  "relation": "Entry Point",
  "technique_name": "Access via login"
}
```

| Alan | Tür | Açıklama |
|---|---|---|
| `source` | `string` | Kaynak düğüm kimliği (`node_entry_*` veya `V0xx`) |
| `target` | `string` | Hedef düğüm kimliği (`V0xx` veya `node_target_*`) |
| `relation` | `string` | Kenar ilişkisi (`Entry Point`, `Exploit`, `Privilege Escalation` vb.) |
| `technique_name` | `string` | Kenarı açıklayan teknik / erişim etiketi |

---

## 3. `graph/edges_after.json` (Savunma Sonrası Kenarlar)

Üreten: `python graph/cut_edges.py` · Referans kayıt sayısı: **72**

`edges.json` alanlarına ek olarak her kenar için iki alan eklenir:

| Alan | Tür | Değerler / Açıklama |
|---|---|---|
| `status` | `string` | `"kesildi"` (etkinlik ≥ 0.9), `"zayifladi"` (0 < etkinlik < 0.9) veya `"acik"` (etkinlik = 0) |
| `cutting_control` | `string \| null` | Kenarı kesen veya zayıflatan birincil savunma kontrolü (`"waf"`, `"sanal_yama"`, `"iam"`, `"segmentasyon"`, `"ids"` ya da `null`) |

---

## 4. `graph/paths.json` (Savunma Öncesi Saldırı Yolları)

Üreten: `python graph/find_paths.py` · Referans kayıt sayısı: **36**

```json
{
  "source": "node_entry_login",
  "target": "node_target_admin",
  "target_name": "node_target_admin",
  "target_criticality": 10.0,
  "path": ["node_entry_login", "V001", "node_target_admin"],
  "length": 2,
  "path_risk": 10.0,
  "secondary_v2_score": 9.5
}
```

| Alan | Tür | Açıklama |
|---|---|---|
| `source` | `string` | Yolun başladığı `node_entry_*` düğümü |
| `target` / `target_name` | `string` | Yolun ulaştığı `node_target_*` düğümü |
| `target_criticality` | `float` | Hedef varlık kritiklik puanı (`10.0`, `8.0`, `7.0`, `6.0`) |
| `path` | `string[]` | Sıralı düğüm listesi (`[giriş, V..., hedef]`) |
| `length` | `int` | Yoldaki kenar sayısı (`len(path) - 1`) |
| `path_risk` | `float` | `Π (P_cvss(i) × erisilebilirlik_carpani(i)) × C_hedef` |
| `secondary_v2_score` | `float` | Eşit `path_risk` durumunda ikincil sıralama için kullanılan AI v2 skoru |

---

## 5. `graph/paths_after.json` (Savunma Sonrası Saldırı Yolları)

Üreten: `python graph/paths_after.py` · Referans kayıt sayısı: **36**

`paths.json` alanlarına ek olarak kontrol etkilerini taşır:

| Alan | Tür | Açıklama |
|---|---|---|
| `status` | `string` | `"kesildi"`, `"zayifladi"` veya `"acik"` |
| `path_risk_after` | `float` | `Π (P_etkin(i) × (1 − e_i)) × C_hedef` |
| `kontroller` | `string[]` | Yoldaki zafiyetlere etki eden aktif savunma kontrollerinin listesi |
| `etkinlik` | `object` | Yoldaki her `vuln_id` için birleşik kontrol etkinliği (`{"V001": 0.99, ...}`) |

---

## 6. Çoklu Ön Koşul (`VE / AND` Kapısı) Düğümleri

Bir saldırı adımının gerçekleşmesi için birden fazla yetkinliğin **aynı anda** gerektiği durumlarda envanterin `requires_capability` sütununda koşullar `;` veya `+` ile ayrılır (ör. `password_hashes;internal_access`).

- **Düğüm kimliği:** `node_and_<vuln_id>`
- **Gelen kenarlar (`Requires (AND)`):** Her ön koşulu sağlayan zafiyet düğümünden `node_and_<vuln_id>` düğümüne gider (`capability` alanını taşır).
- **Çıkan kenar (`Enables (AND)`):** `node_and_<vuln_id>` düğümünden hedef zafiyete gider (`required_capabilities` listesini taşır).
- **Yol ve savunma semantiği (`find_paths.py`, `cut_edges.py`, `paths_after.py`):**
  - Tüm ön koşul kolları aynı anda erişilebilir değilse saldırı yolu **oluşmaz**.
  - Birleşik olasılık tüm kollardaki tekil zafiyetlerin olasılıklarının çarpımıdır (`and_preconditions.all_vulnerabilities`).
  - Ön koşul kollarından **herhangi biri** bir savunma kontrolüyle kesilirse (`etkinlik ≥ 0.9`) tüm `AND` yolu `"kesildi"` durumuna geçer.
