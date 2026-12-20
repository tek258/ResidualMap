import { Link } from "react-router-dom";
import { useApi, type Grafik as GrafikVeri, type Mod, type Zafiyet } from "../api";
import KanitPaneli from "../bilesenler/KanitPaneli";
import YolBasligi from "../bilesenler/YolBasligi";
import { useAnaliz, useAnalizAdresi } from "../analiz";
import { useKalici } from "../kalici";
import { DURUM_AD, DURUM_CIZGI, DURUM_ROZET, Durumlu, Haplar, Kart, Nokta, Rozet, birlestir } from "../bilesenler/ortak";

const MOD_AD: Record<Mod, string> = { once: "Kontroller öncesi", bugun: "Uyguladığımız savunma", plan: "Koda dokunulsaydı" };
const ADIM_RENK = ["bg-cizgi-acik text-kesik-metin", "bg-vurgu-acik text-vurgu-koyu", "bg-acik-zemin text-acik-metin", "bg-savunma-acik text-savunma"];

export default function Grafik() {
  const { veri, hata } = useApi<GrafikVeri>(useAnalizAdresi("/api/grafik"));
  const zaf = useApi<Zafiyet[]>(useAnalizAdresi("/api/zafiyetler")).veri;
  const { analiz } = useAnaliz();
  const [mod, setMod] = useKalici<Mod>("grafik.mod", "bugun");
  const [secim, setSecili] = useKalici(`grafik.secili.${analiz}`, "V002");

  return (
    <>
      <YolBasligi gorunum="grafik" aciklama="Soldan sağa okuyun: giriş noktası, zafiyet, kritik varlık. Bir zafiyete tıklayın; nasıl ulaşıldığını ve neden bu varlığa gittiğini görün." />
      <Durumlu veri={veri} hata={hata}>
        {(g) => {
          const say = (m: Mod) => g.yollar.filter((y) => y.durum[m] === "acik").length;
          const secili = g.dugumler.some((d) => d.id === secim) ? secim : (g.dugumler.find((d) => d.tur === "zafiyet")?.id ?? g.dugumler[0]?.id);
          if (!secili) return <p className="text-ikincil">Bu analizde saldırı yolu yok.</p>;
          const ilgili = new Set(g.kenarlar.filter((k) => k.dugumler.includes(secili)).flatMap((k) => k.dugumler));
          const dugum = g.dugumler.find((d) => d.id === secili)!;
          const z = zaf?.find((x) => x.id === secili);
          const yollar = g.yollar.filter((y) => dugum.tur === "zafiyet" ? y.zafiyetler.includes(secili)
            : dugum.tur === "giris" ? y.giris_id === secili : y.hedef_id === secili);
          return (
            <>
              <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
                <Haplar etiket="Zaman" secili={mod} sec={setMod}
                  secenekler={(["once", "bugun", "plan"] as Mod[]).map((m) => ({ k: m, ad: MOD_AD[m], sayi: say(m) }))} />
                <span className="text-[13px] text-ikincil">sayı: açık yol</span>
                <div className="ml-auto flex gap-[18px] text-[13px] text-ikincil">
                  <span className="flex items-center gap-1.5"><span aria-hidden className="inline-block h-[3px] w-[18px] bg-acik" />Açık</span>
                  <span className="flex items-center gap-1.5"><span aria-hidden className="inline-block h-[3px] w-[18px] bg-zayif-cizgi" />Zayıfladı</span>
                  <span className="flex items-center gap-1.5"><span aria-hidden className="inline-block w-[18px] border-t-2 border-dashed border-[#b8becc]" />Kesildi</span>
                </div>
              </div>

              <div className="flex flex-wrap items-start gap-7">
                <Kart aria-label="Saldırı grafiği" className="min-w-0 flex-[0_1_858px] overflow-x-auto px-7 py-6">
                  <div className="mb-2 flex text-xs font-semibold tracking-wide text-ikincil" style={{ width: g.genislik }}>
                    <span className="w-[190px]">GİRİŞ NOKTASI</span><span className="w-[270px]">ZAFİYET</span>
                    <span className="w-[180px]">ZİNCİR</span><span>KRİTİK VARLIK</span>
                  </div>
                  <div className="relative" style={{ width: g.genislik, height: g.yukseklik }}>
                    <svg aria-hidden width={g.genislik} height={g.yukseklik} className="absolute inset-0 overflow-visible">
                      {g.kenarlar.map((k, i) => {
                        const st = k.durum[mod]; const on = k.dugumler.includes(secili);
                        return <path key={i} d={k.d} fill="none" stroke={DURUM_CIZGI[st]} strokeWidth={on ? 2.6 : 1.4}
                          opacity={on ? 1 : 0.22} strokeDasharray={st === "kesildi" ? "5 4" : undefined} />;
                      })}
                    </svg>
                    {g.dugumler.map((d) => {
                      const sec = d.id === secili;
                      const zemin = sec ? "bg-vurgu text-white border-vurgu"
                        : d.tur === "hedef" ? "bg-acik-zemin text-acik-metin border-[#fbd5d0]"
                        : d.tur === "giris" ? "bg-cizgi-acik border-cizgi-koyu" : "bg-yuzey border-cizgi-koyu hover:border-vurgu";
                      return (
                        <button key={d.id} type="button" title={d.ad} aria-pressed={sec} onClick={() => setSecili(d.id)}
                          className={birlestir("absolute flex h-6 items-center gap-1.5 rounded-lg border px-2.5 text-left text-xs", zemin,
                            d.tur === "zafiyet" ? "font-medium" : "font-semibold", !(ilgili.has(d.id) || sec) && "opacity-55")}
                          style={{ left: d.x, top: d.y, width: d.w }}>
                          {d.durum && <Nokta durum={d.durum[mod]} boyut={7} />}
                          <span className="truncate">{d.tur === "zafiyet" ? `${d.id} · ${d.ad}` : d.ad}</span>
                        </button>
                      );
                    })}
                  </div>
                </Kart>

                <Kart as="aside" aria-label="Seçili düğüm" className="flex min-w-0 flex-[1_1_380px] flex-col gap-5 px-8 py-7">
                  <div>
                    <div className="flex items-center gap-2.5 text-[13px] text-ikincil">
                      {dugum.tur === "zafiyet" ? `Zafiyet ${dugum.id}` : dugum.tur === "giris" ? "Giriş noktası" : "Kritik varlık"}
                      {dugum.durum && <Rozet className={DURUM_ROZET[dugum.durum[mod]]}>{DURUM_AD[dugum.durum[mod]]}</Rozet>}
                    </div>
                    <h2 className="mt-1.5 mb-0 text-[22px] leading-snug font-semibold">{dugum.ad}</h2>
                  </div>
                  {z ? (
                    <>
                      {z.emin_degil && <p className="m-0 rounded-xl bg-zayif-zemin px-4 py-2.5 text-[13px] text-zayif-metin">Ekip bu kaydı "emin değil" olarak işaretledi; etkisi ve bağlantısı doğrulanmadı.</p>}
                      <ol className="m-0 list-none rounded-2xl bg-zemin px-5 py-1.5">
                        {[["Nasıl ulaşılıyor?", z.nasil], ["Saldırgan ne elde ediyor?", z.kazanim], ["Neden bu varlığa gidiyor?", null], ["Ne durduruyor?", z.durdur]].map(([baslik, metin], i) => (
                          <li key={i} className={birlestir("flex gap-3.5 py-4", i > 0 && "border-t border-cizgi")}>
                            <span aria-hidden className={birlestir("grid size-[26px] flex-none place-items-center rounded-full text-[13px] font-semibold", ADIM_RENK[i])}>{i + 1}</span>
                            <div className="min-w-0 text-sm">
                              <h3 className="mt-0 mb-1 text-[15px] font-semibold">{baslik}</h3>
                              {metin && <p className="m-0">{metin}</p>}
                              {i === 0 && <p className="mt-1.5 mb-0 font-mono text-xs break-words text-ikincil">Kanıt: {z.kanit}</p>}
                              {i === 2 && z.neden.map((n) => (
                                <p key={n.hedef} className="mt-0 mb-2.5"><span className="font-semibold text-acik-metin">→ {n.hedef}</span><br />{n.metin}</p>
                              ))}
                            </div>
                          </li>
                        ))}
                      </ol>
                      <KanitPaneli z={z} />
                      <div className="flex gap-6 text-sm text-ikincil">
                        <span>AI risk skoru <strong className="text-metin">{z.ai?.toFixed(1) ?? "—"}</strong> {z.ai_sinif && `(${z.ai_sinif})`}</span>
                        <span>CVSS <strong className="text-metin">{z.cvss?.toFixed(1) ?? "—"}</strong></span><span>{z.cwe}</span>
                      </div>
                    </>
                  ) : (
                    <div>
                      <h3 className="mt-0 mb-2 text-[15px] font-semibold">Geçen yollar ({yollar.length})</h3>
                      {yollar.map((y, i) => (
                        <div key={i} className="flex items-start gap-2.5 border-t border-cizgi-acik py-2.5 text-sm">
                          <span className="mt-1.5"><Nokta durum={y.durum[mod]} /></span>
                          <div><div>{y.giris} → {y.zafiyetler.join(" → ")} → {y.hedef}</div>
                            <div className="text-xs text-ikincil">{DURUM_AD[y.durum[mod]]} · risk {y.risk === null ? "—" : y.risk.toFixed(1)}</div></div>
                        </div>
                      ))}
                      <p className="mt-2.5 mb-0 text-[13px] text-ikincil">Bir zafiyete tıklayın; nasıl ulaşıldığını ve neden bu varlığa gittiğini görün.</p>
                    </div>
                  )}
                  <Link to="/plan" className="text-sm font-medium">Bu yolları kapatan önlemler →</Link>
                </Kart>
              </div>
              <p className="m-0 text-[13px] text-ikincil">"Koda dokunulsaydı", Önlem planındaki kaynak kodu düzeltmeleri ve bağımlılık güncellemelerinin birlikte uygulanmasının grafiğe etkisini gösterir. {g.kenarlar.length} kenar, {g.yollar.length} yol.</p>
            </>
          );
        }}
      </Durumlu>
    </>
  );
}
