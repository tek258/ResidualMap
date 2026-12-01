import { useState } from "react";
import { Link } from "react-router-dom";
import { useApi, type Durum, type Zafiyet } from "../api";
import { useAnalizAdresi } from "../analiz";
import { DURUM_ROZET, Durumlu, Haplar, Kart, Metrik, Nokta, Rozet, SayfaBasligi, Sayfalama, Secici, birlestir, sayfala } from "../bilesenler/ortak";

const DURUM_AD: Record<Durum, string> = { acik: "Açık", zayifladi: "Zayıfladı", kesildi: "Korunuyor" };
const SINIF_RENK: Record<string, string> = { Kritik: "#B42318", "Yüksek": "#F04438", Orta: "#FDB022", "Düşük": "#A3A9B8" };
const AYRISMA = 1.5;
const fark = (z: Zafiyet) => (z.ai === null || z.cvss === null ? 0 : z.ai - z.cvss);

export default function Zafiyetler() {
  const { veri, hata } = useApi<Zafiyet[]>(useAnalizAdresi("/api/zafiyetler"));
  const [durum, setDurum] = useState<"hepsi" | Durum>("hepsi");
  const [kaynak, setKaynak] = useState("hepsi");
  const [sira, setSira] = useState<"ai" | "cvss">("ai");
  const [sayfa, setSayfa] = useState(0);
  const [secili, setSecili] = useState("V035");

  return (
    <>
      <SayfaBasligi baslik="Zafiyetler" aciklama="Üç kaynaktan gelen bütün zafiyetler. Sıralama AI risk skoruna göre: model yalnızca CVSS'e değil, kanıtın türüne ve etkisine de bakıyor. CVSS'ten belirgin ayrıldığı yerleri işaretledik." />
      <Durumlu veri={veri} hata={hata}>
        {(v) => {
          const sayDurum = (d: Durum) => v.filter((z) => z.durum.bugun === d).length;
          const sayKaynak = (k: string) => v.filter((z) => z.kaynak === k).length;
          const sinif = (s: string) => v.filter((z) => z.ai_sinif === s).length;
          const liste = v.filter((z) => (durum === "hepsi" || z.durum.bugun === durum) && (kaynak === "hepsi" || z.kaynak === kaynak))
            .sort((a, b) => sira === "ai" ? (b.ai ?? 0) - (a.ai ?? 0) || (b.cvss ?? 0) - (a.cvss ?? 0) : (b.cvss ?? 0) - (a.cvss ?? 0) || (b.ai ?? 0) - (a.ai ?? 0));
          const s = sayfala(liste, sayfa, 10);
          const z = v.find((x) => x.id === secili) ?? v[0];
          const f = fark(z);
          return (
            <>
              <section aria-label="Özet" className="grid grid-cols-[repeat(auto-fit,minmax(240px,1fr))] gap-5">
                <div className="rounded-kart border border-cizgi bg-yuzey px-6 py-6">
                  <div className="text-sm text-ikincil">AI risk sınıfı</div>
                  <div aria-hidden className="mt-4 flex h-2 gap-0.5 overflow-hidden rounded-full">
                    {["Kritik", "Yüksek", "Orta", "Düşük"].map((k) => <span key={k} style={{ flex: sinif(k), background: SINIF_RENK[k] }} />)}
                  </div>
                  <div className="mt-3 text-[13px] text-ikincil">{sinif("Kritik")} kritik · {sinif("Yüksek")} yüksek · {sinif("Orta")} orta · {sinif("Düşük")} düşük</div>
                </div>
                <Metrik etiket="Bugünkü durum" deger={<>{sayDurum("acik")} <span className="text-[15px] font-medium text-ikincil">açık</span></>}
                  alt={`${sayDurum("zayifladi")} zayıfladı · ${sayDurum("kesildi")} kontrolle korunuyor`} />
                <Metrik etiket="Kaynak" deger="3" alt={`${sayKaynak("Challenge")} challenge · ${sayKaynak("Trivy")} Trivy · ${sayKaynak("ZAP")} ZAP`} />
                <Metrik tur="vurgu" etiket="AI ile CVSS ayrışıyor" deger={v.filter((x) => Math.abs(fark(x)) >= AYRISMA).length}
                  alt={`en az 1.5 puan fark${v.some((x) => x.ai === null) ? ` · ${v.filter((x) => x.ai === null).length} kayıtta AI skoru yok` : " · uzman uyumu AI 24/33, CVSS 19/33"}`} />
              </section>

              <div className="flex flex-wrap items-center gap-x-7 gap-y-3">
                <Haplar etiket="Duruma göre" secili={durum} sec={(k) => { setDurum(k); setSayfa(0); }}
                  secenekler={[{ k: "hepsi", ad: "Tümü", sayi: v.length }, { k: "acik", ad: "Açık", sayi: sayDurum("acik") },
                    { k: "zayifladi", ad: "Zayıfladı", sayi: sayDurum("zayifladi") }, { k: "kesildi", ad: "Korunuyor", sayi: sayDurum("kesildi") }]} />
                <Haplar etiket="Kaynağa göre" secili={kaynak} sec={(k) => { setKaynak(k); setSayfa(0); }}
                  secenekler={[{ k: "hepsi", ad: "Bütün kaynaklar" }, { k: "Challenge", ad: "Challenge" }, { k: "Trivy", ad: "Trivy" }, { k: "ZAP", ad: "ZAP" }]} />
                <div className="ml-auto">
                  <Secici etiket="Sıralama" secili={sira} sec={(k) => { setSira(k); setSayfa(0); }}
                    secenekler={[{ k: "ai", ad: "AI skoruna göre" }, { k: "cvss", ad: "CVSS'e göre" }]} />
                </div>
              </div>

              <div className="flex flex-wrap items-start gap-7">
                <Kart aria-label="Zafiyet listesi" className="min-w-0 flex-[999_1_620px] overflow-x-auto px-2.5 py-2">
                  <div className="min-w-[560px]">
                    <div className="grid grid-cols-[54px_minmax(0,1fr)_150px_56px_52px] gap-3.5 px-4 py-3 text-[13px] text-ikincil">
                      <span>Kayıt</span><span>Zafiyet</span><span>AI risk skoru</span><span className="text-right">CVSS</span><span className="text-right">Yol</span>
                    </div>
                    {s.parca.map((x) => {
                      const fx = fark(x);
                      return (
                        <button key={x.id} type="button" onClick={() => setSecili(x.id)}
                          className={birlestir("grid w-full grid-cols-[54px_minmax(0,1fr)_150px_56px_52px] items-center gap-3.5 rounded-[14px] px-4 py-3 text-left text-sm",
                            x.id === z.id ? "bg-vurgu-acik" : "hover:bg-zemin")}>
                          <span className="flex items-center gap-2 text-[13px] font-semibold"><Nokta durum={x.durum.bugun} />{x.id}</span>
                          <span className="min-w-0"><span className="block truncate font-medium">{x.ad}</span>
                            <span className="block text-xs text-ikincil">{x.kaynak} · {x.cwe} · {x.ai_sinif ?? "AI skoru yok"}{x.yeni && " · yeni"}</span></span>
                          <span className="flex items-center gap-2">
                            <span aria-hidden className="h-1.5 flex-1 overflow-hidden rounded-full bg-cizgi-acik">
                              <span className="block h-full rounded-full" style={{ width: `${(x.ai ?? 0) * 10}%`, background: SINIF_RENK[x.ai_sinif ?? "Düşük"] }} />
                            </span>
                            <span className="rakam w-7 text-right font-semibold">{x.ai?.toFixed(1) ?? "—"}</span>
                          </span>
                          <span className="rakam text-right text-ikincil">{x.cvss?.toFixed(1) ?? "—"}
                            {Math.abs(fx) >= AYRISMA && <span className="block text-[11px] font-semibold text-vurgu-koyu">AI {fx > 0 ? "+" : ""}{fx.toFixed(1)}</span>}
                          </span>
                          <span className="rakam text-right">{x.yol}</span>
                        </button>
                      );
                    })}
                    <Sayfalama sayfa={s.sayfa} toplam={s.toplam} git={setSayfa} bilgi={s.bilgi("zafiyet")} />
                  </div>
                </Kart>

                <Kart as="aside" aria-label="Seçili zafiyet" className="flex min-w-0 flex-[1_1_400px] flex-col gap-5 px-8 py-7">
                  <div>
                    <div className="flex items-center gap-2.5 text-[13px] text-ikincil">
                      Zafiyet {z.id} · {z.kaynak} · {z.cwe}
                      <span className="ml-auto"><Rozet className={DURUM_ROZET[z.durum.bugun]}>{DURUM_AD[z.durum.bugun]}</Rozet></span>
                    </div>
                    <h2 className="mt-1.5 mb-0 text-[22px] leading-snug font-semibold">{z.ad}</h2>
                  </div>
                  {z.emin_degil && <p className="m-0 rounded-xl bg-zayif-zemin px-4 py-2.5 text-[13px] text-zayif-metin">Ekip bu kaydı "emin değil" olarak işaretledi; etkisi ve bağlantısı doğrulanmadı.</p>}
                  <div className="grid grid-cols-2 gap-3">
                    <div className="rounded-[14px] bg-vurgu-acik px-4 py-3.5 text-vurgu-koyu"><div className="text-[13px]">AI risk skoru</div>
                      <div className="rakam text-[26px] font-semibold">{z.ai?.toFixed(1) ?? "—"}</div><div className="text-xs">{z.ai_sinif ?? "Skorlanmadı"}</div></div>
                    <div className="rounded-[14px] bg-zemin px-4 py-3.5"><div className="text-[13px] text-ikincil">CVSS</div>
                      <div className="rakam text-[26px] font-semibold">{z.cvss?.toFixed(1) ?? "—"}</div>
                      <div className="text-xs text-ikincil">{Math.abs(f) < 0.05 ? "AI ile aynı" : `AI ${f > 0 ? "daha yüksek" : "daha düşük"} (${f > 0 ? "+" : ""}${f.toFixed(1)})`}</div></div>
                  </div>
                  <div>
                    <h3 className="mt-0 mb-1.5 text-[15px] font-semibold">Model ne düşündü?</h3>
                    <blockquote lang="en" className="m-0 rounded-xl bg-zemin px-4 py-3 text-sm">{z.ai_gerekce ?? "Bu kayıt için gerekçe yok."}</blockquote>
                    <p className="mt-1.5 mb-0 text-xs text-ikincil">Modelin kendi cümlesi (qwen2.5:7b, yerel). Hesap yapmaz; kanıtın türüne ve etkisine bakıp bir risk bandı seçer.</p>
                  </div>
                  <div className="flex flex-col gap-3.5 text-sm">
                    <div><div className="font-semibold">Nasıl ulaşılıyor?</div><div>{z.nasil}</div></div>
                    <div><div className="font-semibold">Saldırgan ne elde ediyor?</div><div>{z.kazanim}</div></div>
                    <div><div className="font-semibold">Ne durduruyor?</div><div>{z.durdur}</div></div>
                  </div>
                  <div className="flex flex-wrap gap-x-5 gap-y-2 border-t border-cizgi-acik pt-3.5 text-sm font-medium">
                    <Link to="/yollar/grafik">{z.yol} saldırı yolunda · grafikte göster →</Link>
                    <Link to="/plan">Önlem planı →</Link>
                  </div>
                </Kart>
              </div>
            </>
          );
        }}
      </Durumlu>
    </>
  );
}
