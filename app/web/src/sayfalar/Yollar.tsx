import { useMemo } from "react";
import { Link } from "react-router-dom";
import { useApi, type Durum, type Plan, type Yol } from "../api";
import YolBasligi from "../bilesenler/YolBasligi";
import { useAnaliz, useAnalizAdresi } from "../analiz";
import { useKalici } from "../kalici";
import { DURUM_ROZET, Durumlu, Haplar, Kart, Nokta, Rozet, Sayfalama, birlestir, sayfala } from "../bilesenler/ortak";

type Filtre = "hepsi" | Durum;
const r = (x: number | null) => (x === null ? "—" : x.toFixed(1));
const ACIKLAMA: Record<Durum, [string, string]> = {
  acik: ["Açık", "Yoldaki zafiyetleri hiçbir kontrol engellemiyor; saldırgan bu yolu bugün kullanabilir."],
  zayifladi: ["Zayıfladı", "Kontroller riski azaltıyor ama yolu tamamen kesmiyor."],
  kesildi: ["Kesildi", "Yoldaki en az bir zafiyet, testle doğrulanmış bir kontrolle engelleniyor."],
};

export default function Yollar() {
  const { veri, hata } = useApi<Yol[]>(useAnalizAdresi("/api/yollar"));
  const plan = useApi<Plan>(useAnalizAdresi("/api/plan")).veri;
  const { analiz } = useAnaliz();
  const [filtre, setFiltre] = useKalici<Filtre>(`yollar.filtre.${analiz}`, "acik");
  const [sayfa, setSayfa] = useKalici(`yollar.sayfa.${analiz}`, 0);
  const [secili, setSecili] = useKalici<number | null>(`yollar.secili.${analiz}`, null);

  const sirali = useMemo(() => [...(veri ?? [])].sort((a, b) => (b.risk_bugun ?? -1) - (a.risk_bugun ?? -1) || (b.risk_once ?? -1) - (a.risk_once ?? -1) || a.id - b.id), [veri]);
  const liste = sirali.filter((y) => filtre === "hepsi" || y.durum.bugun === filtre);
  const s = sayfala(liste, sayfa, 12);
  const yol = veri?.find((y) => y.id === (secili ?? sirali[0]?.id));
  const onlemler = yol && plan ? Object.values(plan.onlemler).filter((o) => o.zafiyetler.some((z) => yol.zafiyetler.some((yz) => yz.id === z))) : [];
  const say = (f: Filtre) => (veri ?? []).filter((y) => f === "hepsi" || y.durum.bugun === f).length;

  return (
    <>
      <YolBasligi gorunum="liste" aciklama="Bir saldırganın giriş noktasından kritik bir varlığa ulaşabileceği her yol. Bir yolu seçin; hangi zafiyetlerden geçtiğini, onu neyin durdurduğunu ve hangi önlemin işe yarayacağını görün." />
      <Haplar etiket="Duruma göre filtrele" secili={filtre} sec={(k) => { setFiltre(k); setSayfa(0); }}
        secenekler={[{ k: "hepsi", ad: "Tümü", sayi: say("hepsi") }, { k: "acik", ad: "Açık", sayi: say("acik") },
          { k: "zayifladi", ad: "Zayıfladı", sayi: say("zayifladi") }, { k: "kesildi", ad: "Kesildi", sayi: say("kesildi") }]} />
      <Durumlu veri={veri} hata={hata}>
        {() => (
          <div className="flex flex-wrap items-start gap-7">
            <Kart aria-label="Yol listesi" className="min-w-0 flex-[999_1_560px] px-2.5 py-2">
              <div className="grid grid-cols-[minmax(0,1fr)_120px] gap-4 px-4 py-3 text-[13px] text-ikincil">
                <span>Yol</span><span className="text-right">Risk önce → bugün</span>
              </div>
              {s.parca.map((y) => (
                <button key={y.id} type="button" onClick={() => setSecili(y.id)}
                  className={birlestir("grid w-full grid-cols-[minmax(0,1fr)_120px] items-center gap-4 rounded-[14px] px-4 py-3.5 text-left text-sm",
                    y.id === yol?.id ? "bg-vurgu-acik" : "hover:bg-zemin")}>
                  <span className="flex min-w-0 flex-wrap items-center gap-2.5">
                    <Nokta durum={y.durum.bugun} boyut={9} />
                    <span className="text-ikincil">{y.giris}</span><span aria-hidden className="text-soluk">→</span>
                    <span className="font-medium">{y.zafiyetler.map((z) => z.id).join(" → ")}</span>
                    <span aria-hidden className="text-soluk">→</span><span className="font-semibold">{y.hedef}</span>
                  </span>
                  <span className="rakam text-right whitespace-nowrap"><span className="text-ikincil">{r(y.risk_once)}</span> → <span className="font-semibold">{r(y.risk_bugun)}</span></span>
                </button>
              ))}
              <Sayfalama sayfa={s.sayfa} toplam={s.toplam} git={setSayfa} bilgi={s.bilgi("yol")} />
            </Kart>

            {yol && (
              <Kart as="aside" aria-label="Seçili yol" className="flex min-w-0 flex-[1_1_380px] flex-col gap-5 px-8 py-7">
                <div>
                  <Rozet className={DURUM_ROZET[yol.durum.bugun]}>{ACIKLAMA[yol.durum.bugun][0]}</Rozet>
                  <h2 className="mt-3 mb-1 text-[22px] leading-snug font-semibold">{yol.giris} → {yol.hedef}</h2>
                  <p className="m-0 text-sm text-ikincil">{ACIKLAMA[yol.durum.bugun][1]}</p>
                </div>
                <div className="grid grid-cols-2 gap-3">
                  <div className="rounded-[14px] bg-zemin px-4 py-3.5"><div className="text-[13px] text-ikincil">Kontroller öncesi</div><div className="rakam text-2xl font-semibold">{r(yol.risk_once)}</div></div>
                  <div className="rounded-[14px] bg-zemin px-4 py-3.5"><div className="text-[13px] text-ikincil">Bugün</div><div className="rakam text-2xl font-semibold">{r(yol.risk_bugun)}</div></div>
                </div>
                <div>
                  <h3 className="mt-0 mb-3 text-[15px] font-semibold">Yolun adımları</h3>
                  <ol className="m-0 flex list-none flex-col gap-2.5 p-0">
                    {[{ tur: "Giriş noktası", ad: yol.giris, alt: "", renk: "bg-cizgi-acik text-kesik-metin" },
                      ...yol.zafiyetler.map((z) => ({ tur: `Zafiyet ${z.id}`, ad: z.ad, alt: yol.kontroller.length ? `Kontroller: ${yol.kontroller.join(", ")}` : "", renk: "bg-vurgu-acik text-vurgu-koyu" })),
                      { tur: "Kritik varlık", ad: yol.hedef, alt: "", renk: "bg-acik-zemin text-acik-metin" }].map((a, i) => (
                      <li key={i} className="flex items-start gap-3.5">
                        <span className={birlestir("grid size-7 flex-none place-items-center rounded-full text-[13px] font-semibold", a.renk)}>{i + 1}</span>
                        <div className="min-w-0"><div className="text-xs text-ikincil">{a.tur}</div><div className="font-medium">{a.ad}</div>{a.alt && <div className="text-[13px] text-savunma">{a.alt}</div>}</div>
                      </li>
                    ))}
                  </ol>
                </div>
                <div>
                  <h3 className="mt-0 mb-2.5 text-[15px] font-semibold">Bu yolu zayıflatan önlemler</h3>
                  {onlemler.length ? (
                    <>
                      {onlemler.map((o) => (
                        <div key={o.id} className="flex justify-between gap-3 border-t border-cizgi-acik py-2.5 text-sm">
                          <span><span className="mr-2 font-semibold text-vurgu-koyu">{o.id}</span>{o.ad}</span>
                          <span className="whitespace-nowrap text-ikincil">{o.zorluk}</span>
                        </div>
                      ))}
                      <Link to="/plan" className="mt-2 inline-block text-sm font-medium">Önlem planında aç →</Link>
                    </>
                  ) : <p className="m-0 text-sm text-ikincil">Katalogda bu yoldaki zafiyetler için ek önlem yok; mevcut kontroller yolu koruyor.</p>}
                </div>
              </Kart>
            )}
          </div>
        )}
      </Durumlu>
    </>
  );
}
