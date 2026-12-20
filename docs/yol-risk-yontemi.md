# Yol Riski Yönetimi (Path-Based Risk Ranking)

Bu doküman, `graph/find_paths.py` ve `graph/paths.json` çıktıları üzerinde yol bazlı risk sıralamasının nasıl yapıldığını açıklar. Yöntem, statik kaynak kodu ve bağımlılık tarayıcı bulgularını, kod içi veri akışı grafiği üzerinde saldırı yollarına dönüştürerek sıralar.

## Yöntemin Özeti

1. **Grafik kurulumu:** Servis, uç nokta, girdi kaynağı, savunma (control) ve hedef düğümlerinden oluşan yönlü bir grafik kurulur (`graph/find_paths.py`).
2. **Yol çıkarımı:** Her güvenlik açığı için tetikleyen yol(lar) bulunur; her yol için etki olasılığı çarpımsal olarak hesaplanır (`graph/paths.json`).
3. **Yol riski puanı:** Yolun her düğümündeki etkin olasılık, hedef önem derecesi (criticality) ile çarpılır.
4. **Sıralama:** Yol riskine göre azalan sıralama yapılır; yüksek riskli yollar önce ele alınır.

## Formül

Her $i$ düğümü için **etkin olasılık**:

$$P_{etkin}(i) = P_{cvss}(i) \times C_{erişilebilirlik}(i)$$

Burada:

- $P_{cvss}(i)$: düğümün açığaatanmış CVSS skoru normalize edilmiş olasılık değeri ($0..1$).
- $C_{erişilebilirlik}(i)$: düğümün erişilebilirlik sınıfına göre yol sömürülme olasılığı çarpanı (aşağıdaki tablo).

Bir $y$ saldırı yolunun **yol riski** puanı:

$$R(y) = \left(\prod_{i \in y} P_{etkin}(i)\right) \times C_{hedef}$$

Hedef düğümünün criticality değeri son çarpımla ölçeklenir; böylece aynı açığı hedefleyen yollar arasında hedefin önemi fark yaratır. Savunma uygulanmış yol için her açık düğümde $e_i$ azaltma katsayısı devreye girer:

$$R_{\text{savunmalı}}(y) = \left(\prod_{i \in y} P_{etkin}(i) \times (1 - e_i)\right) \times C_{hedef}$$

## Hedef Önem Dereceleri

| Hedef düğümü | Criticality | Açıklama |
|---|---|---|
| `node_target_admin` | 10.0 | Uygulama yönetim yetkisi ele geçirme |
| `node_target_rce` | 10.0 | Uzaktan kod çalıştırma |
| `node_target_account_takeover` | 8.0 | Hesap ele geçirme |
| `node_target_leak` | 7.0 | Hassas veri sızıntısı |
| `node_target_dos` | 6.0 | Hizmet reddi |

## Erişilebilirlik Çarpanı

Açık bir düğümün teorik olarak sömürülebilmesi, o açığa fiilen erişilebilir olmasıyla sınırlıdır. `graph/find_paths.py` ile aynı tablo, erişilebilirlik sınıfına göre yol sömürülme olasılığı çarpanını tanımlar:

| Erişilebilirlik sınıfı | Çarpan | Açıklama |
|---|---|---|
| `uygulama` / `yapilandirma` / `istemci` | 1.0 | Doğrudan saldırı yüzeyi |
| `dogrudan_calisma_zamani` | 1.0 | Doğrudan çalışma zamanı (`import`/`require`) |
| `dolayli_calisma_zamani` | 0.6 | Dolaylı çalışma zamanı (alt paket) |
| `dolayli_kisitli` | 0.25 | Dolaylı / kısıtlı (açıklı fonksiyon çağrılmıyor) |
| `isletim_sistemi_paketi` | 0.25 | İşletim sistemi taban paketi (`dpkg`) |
| `kurulum_bagimliligi` | 0.1 | Kurulum / derleme alt bağımlılığı |
| *(tanımsız sınıf)* | 1.0 | Varsayılan |

Çarpan, açığın erişim koşullarını yol riskine taşır: doğrudan erişilebilen bir açık 1.0 ile tam sayılırken, yalnızca kurulum zamanında çalışan bir alt bağımlılık 0.1'e iner. Bu, aynı açığı içeren yolların gerçek saldırı yüzeyine göre ayrışmasını sağlar.

## Hesaplanmış Örnek Yollar

`graph/paths.json` içindeki gerçek yollar:

### Yol 1: `node_entry_login -> V001 -> node_target_admin`

| Düğüm | Rol | P_cvss | Çarpan | P_etkin |
|---|---|---|---|---|
| `V001` | açık | 1.0 | 1.0 | 1.0 |

$$R = (1.0 \times 1.0) \times 10.0 = 10.0$$

Not: Çarpan 1.0, açık doğrudan çalışma zamanında erişilebilir (`dogrudan_calisma_zamani`); tüm olasılık çarpımı 1.0'dan yüksek olamaz, bu yol maksimum risk puanını verir.

### Yol 2: `node_entry_api -> V008 -> node_target_admin`

| Düğüm | Rol | P_cvss | Çarpan | P_etkin |
|---|---|---|---|---|
| `V008` | açık | 1.0 | 1.0 | 1.0 |

$$R = (1.0 \times 1.0) \times 10.0 = 10.0$$

### Yol 3: `node_entry_search -> V002 -> V025 -> node_target_admin`

| Düğüm | Rol | P_cvss | Çarpan | P_etkin |
|---|---|---|---|---|
| `V002` | açık | 1.0 | 1.0 | 1.0 |
| `V025` | açık | 1.0 | 0.6 | 0.6 |

$$R = (1.0 \times 0.6) \times 10.0 = 6.0$$

Not: `V025` dolaylı çalışma zamanı sınıfındadır (alt paket üzerinden erişilir); erişilebilirlik çarpanı 0.6 yol riskini 10.0'dan 6.0'a düşürür. Doğrudan erişilebilen `V002` tam sayılır.

## Tasarım Sürecinde Nasıl Kullanılır

- **Önceliklendirme:** Yol riski puanı en yüksek olan yollar önce kapatılır; bir açığı kapatmak birden fazla yolu etkilediği için müdahale maliyeti en düşük yol tercih edilir.
- **Savunma planlaması:** $e_i$ değerleri, savunmanın hangi düğümde uygulanacağının kararını verir.
- **Doğrulama:** Yol çıktısı, statik kaynak kodu incelemesi ve dinamik test ile çapraz doğrulanır.
- **İzleme:** Yeni bir bağımlılık veya uç nokta eklendiğinde grafik yeniden kurulur ve yol riskleri yeniden hesaplanır.

## Sınırlar

- Yol çıkarımı statik analizle yapılır; çalışma zamanındaki dallanma ve koşullu erişim tam olarak yakalanmayabilir.
- $P_{cvss}$ değerleri CVSS v3.1 temel skorlarından normalize edilir; çevresel metrikler ve tehdit istihbaratı dahil değildir.
- Çarpan tablosu erişilebilirlik sınıfına kabaca bakar; aynı sınıftaki açık yoğunluğu dikkate alınmaz.