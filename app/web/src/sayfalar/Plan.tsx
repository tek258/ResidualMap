import { useApi, type Plan as PlanVeri } from "../api";
import { useAnalizAdresi } from "../analiz";
import { useKalici } from "../kalici";
import PlanAciklamasi from "../bilesenler/PlanAciklamasi";
import { Durumlu, Kart, Metrik, SayfaBasligi, birlestir } from "../bilesenler/ortak";

const ZORLUK_RENK = { Kolay: "bg-[#ecfdf3] text-[#067647]", Orta: "bg-vurgu-acik text-vurgu-koyu", Zor: "bg-acik-zemin text-acik-metin" };
const etiket = "rounded-full px-2.5 py-0.5 text-xs font-medium";

export default function Plan() {
  const [kesintisiz, setKesintisiz] = useKalici("plan.kesintisiz", false);
  const [hedef, setHedef] = useKalici("plan.hedef", 2);       // planlar dizisinde sıra: %10, %20, %30, %40, %50, en fazla
  const { veri, hata } = useApi<PlanVeri>(useAnalizAdresi(`/api/plan?kesintisiz=${kesintisiz}`));

  return (
    <>
      <SayfaBasligi baslik="Önlem planı" aciklama="Hedefinizi seçin; oraya en az işle ulaşan önlemleri, uygulama sırasıyla gösterelim. Hiçbir şey lab'a uygulanmaz, bu bir senaryodur." />
      <Durumlu veri={veri} hata={hata}>
        {(v) => {
          const p = v.planlar[hedef];
          const T = v.taban_yol_riski;
          return (
            <>
              <Kart className="flex flex-col gap-6 px-8 py-7.5">
                <div className="flex flex-wrap items-center justify-between gap-x-8 gap-y-4">
                  <h2 id="hedef-baslik" className="m-0 text-xl font-semibold">Kalan riski ne kadar azaltmak istiyorsunuz?</h2>
                  <label className="flex min-h-11 items-center gap-2.5 text-sm">
                    <input type="checkbox" checked={kesintisiz} onChange={(e) => setKesintisiz(e.target.checked)} className="size-[18px] accent-vurgu" />
                    Yalnızca hizmet kesintisi gerektirmeyenler
                  </label>
                </div>
                <div role="group" aria-labelledby="hedef-baslik" className="grid grid-cols-[repeat(auto-fit,minmax(150px,1fr))] gap-3">
                  {v.planlar.map((x, i) => (
                    <button key={i} type="button" aria-pressed={i === hedef} onClick={() => setHedef(i)}
                      className={birlestir("min-h-[84px] rounded-2xl border px-4.5 py-4 text-left",
                        i === hedef ? "border-vurgu bg-vurgu text-white" : x.ulasilabilir ? "border-cizgi-koyu bg-yuzey hover:border-vurgu" : "border-dashed border-kesik bg-zemin text-soluk")}>
                      <span className="block text-[22px] font-semibold">{x.hedef === null ? "En fazla" : `%${x.hedef}`}</span>
                      <span className="mt-0.5 block text-[13px]">
                        {!x.ulasilabilir ? "ulaşılamaz" : `${x.hedef === null ? `−%${v.en_fazla_yuzde}, ` : ""}${x.adimlar.length} önlem`}
                      </span>
                    </button>
                  ))}
                </div>
                {!p.ulasilabilir ? (
                  <p className="m-0 rounded-2xl bg-zayif-zemin px-5 py-4 text-zayif-metin">
                    Yalnızca kesintisiz önlemlerle kalan risk en fazla %{v.en_fazla_yuzde} azalabiliyor. Daha düşük bir hedef seçin ya da kesinti gerektiren önlemlere izin verin.
                  </p>
                ) : (
                  <>
                    <p className="m-0 max-w-[900px] text-xl leading-normal">
                      {p.hedef === null ? "Katalogdaki önlemlerle ulaşılabilecek en düşük risk için " : `Kalan riski %${p.hedef} azaltmak için `}
                      {p.adimlar.length} önlem yeterli. Yol riski {T.toFixed(1)} → {p.yol_riski.toFixed(1)} (−%{p.azalma_yuzde}),
                      açık yol {v.taban_acik} → {p.adimlar.at(-1)!.acik}.
                    </p>
                    <div className="grid grid-cols-[repeat(auto-fit,minmax(200px,1fr))] gap-4">
                      <Metrik tur="gri" etiket="Kalan yol riski" deger={<>{p.yol_riski.toFixed(1)} <span className="text-[15px] text-savunma">−%{p.azalma_yuzde}</span></>} />
                      <Metrik tur="gri" etiket="Açık yol" deger={`${v.taban_acik} → ${p.adimlar.at(-1)!.acik}`} />
                      <Metrik tur="gri" etiket="Önlem" deger={p.adimlar.length} />
                      <Metrik tur="gri" etiket="İş yükü" deger={<span className="text-[17px]">
                        {(["Kolay", "Orta", "Zor"] as const).map((z) => [z, p.adimlar.filter((a) => v.onlemler[a.onlem].zorluk === z).length] as const)
                          .filter(([, n]) => n).map(([z, n]) => `${n} ${z.toLowerCase()}`).join(" · ")}
                      </span>} />
                    </div>
                  </>
                )}
              </Kart>

              {p.ulasilabilir && <PlanAciklamasi kesintisiz={kesintisiz} sira={hedef} />}
              {p.ulasilabilir && (
                <Kart className="px-8 py-7">
                  <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-2">
                    <h2 className="m-0 text-xl font-semibold">Yol haritası</h2>
                    <span className="text-[13px] text-ikincil">Her adım, kalan önlemler içinde riski en çok düşüreni. İstediğiniz adımda durabilirsiniz.
                      {v.yontem === "açgözlü" && " Önlem sayısı fazla olduğu için bileşim açgözlü seçimle bulundu (en iyisi olmayabilir)."}</span>
                  </div>
                  <ol className="mt-5 mb-0 flex list-none flex-col p-0">
                    {p.adimlar.map((a, i) => {
                      const o = v.onlemler[a.onlem];
                      const onceki = i === 0 ? T : p.adimlar[i - 1].yol_riski;
                      return (
                        <li key={a.onlem} className="grid grid-cols-[44px_minmax(0,1fr)_minmax(160px,260px)] items-start gap-5 border-t border-cizgi-acik py-4.5">
                          <span className="grid size-9 place-items-center rounded-full bg-vurgu-acik font-semibold text-vurgu-koyu">{i + 1}</span>
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-semibold">{o.ad}</span>
                              <span className={birlestir(etiket, ZORLUK_RENK[o.zorluk])}>{o.zorluk}</span>
                              {o.otomatik && <span className={birlestir(etiket, "bg-cizgi-acik text-kesik-metin")} title={o.gerekce}>Otomatik öneri</span>}
                              <span className={birlestir(etiket, o.kesinti === "var" ? "bg-zayif-zemin text-zayif-metin" : "bg-cizgi-acik text-kesik-metin")}>
                                {o.kesinti === "var" ? "Kesinti gerekir" : "Kesintisiz"}
                              </span>
                            </div>
                            <div className="mt-0.5 text-[13px] text-ikincil">{o.id} · {o.tur} · zafiyetler: {o.zafiyetler.join(", ")}</div>
                          </div>
                          <div>
                            <div className="flex justify-between text-[13px] text-ikincil"><span>Kalan yol riski</span>
                              <span className="rakam font-semibold text-metin">{a.yol_riski.toFixed(1)}</span></div>
                            <div aria-hidden className="mt-1.5 h-2 overflow-hidden rounded-full bg-cizgi-acik">
                              <div className="h-full rounded-full bg-vurgu" style={{ width: `${Math.round((100 * a.yol_riski) / T)}%` }} />
                            </div>
                            <div className="mt-1 text-xs text-savunma">−{(onceki - a.yol_riski).toFixed(1)} risk</div>
                          </div>
                        </li>
                      );
                    })}
                  </ol>
                  {(() => {
                    const plandaki = new Set(p.adimlar.map((a) => a.onlem));
                    const disarida = Object.values(v.onlemler).filter((o) => !plandaki.has(o.id) && (!kesintisiz || o.kesinti !== "var"));
                    return disarida.length > 0 && (
                      <p className="mt-2 mb-0 border-t border-cizgi-acik pt-4 text-sm text-ikincil">
                        Bu hedef için gerekmeyen önlemler: {disarida.map((o) => `${o.id} ${o.ad}`).join(", ")}
                      </p>
                    );
                  })()}
                </Kart>
              )}
            </>
          );
        }}
      </Durumlu>
    </>
  );
}
