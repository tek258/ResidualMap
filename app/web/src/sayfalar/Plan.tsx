import { Link } from "react-router-dom";
import { useApi, type Plan as PlanVeri } from "../api";
import { useAnalizAdresi } from "../analiz";
import { useKalici } from "../kalici";
import PlanAciklamasi from "../bilesenler/PlanAciklamasi";
import { DurumCubugu, Durumlu, Kart, Lejant, Metrik, SayfaBasligi, birlestir } from "../bilesenler/ortak";

type Senaryo = "savunma" | "kod";
const ZORLUK_RENK = { Kolay: "bg-[#ecfdf3] text-[#067647]", Orta: "bg-vurgu-acik text-vurgu-koyu", Zor: "bg-acik-zemin text-acik-metin" };
const etiket = "rounded-full px-2.5 py-0.5 text-xs font-medium";

export default function Plan() {
  const [secili, setSecili] = useKalici<Senaryo>("plan.senaryo", "savunma");
  const [kesintisiz, setKesintisiz] = useKalici("plan.kesintisiz", false);
  const [butceSira, setButceSira] = useKalici("plan.butce_sira", 3);   // 0: 8 sa, 1: 16 sa, 2: 24 sa, 3: Tümü
  const { veri, hata } = useApi<PlanVeri>(useAnalizAdresi(`/api/plan?kesintisiz=${kesintisiz}`));

  return (
    <>
      <SayfaBasligi
        baslik="Önlem planı"
        aciklama="Uygulama koduna dokunmadan kurduğumuz savunma mimarisi ile kaynak koduna ve bağımlılıklara müdahale edilseydi (bakım süresi ve hizmet sürekliliği kısıtları altında) elde edilecek risk düşüşünü karşılaştırın."
      />
      <Durumlu veri={veri} hata={hata}>
        {(v) => {
          const b = v.baslangic;
          const s = v.savunma;
          const tamKod = v.kod;
          const idx = Math.max(0, Math.min(butceSira, tamKod.butceler.length - 1));
          const k = tamKod.butceler[idx];
          const kt = k.test_sonrasi;
          const T0 = b.yol_riski;
          const T = v.taban_yol_riski;
          const seciliSet = new Set(k.adimlar.map((a) => a.onlem));
          const disarida = Object.values(v.onlemler).filter((o) => !seciliSet.has(o.id));

          return (
            <>
              <Kart className="flex flex-col gap-6 px-8 py-7.5">
                <div>
                  <h2 id="senaryo-baslik" className="m-0 text-xl font-semibold">Hangi senaryoyu incelemek istiyorsunuz?</h2>
                  <p className="mt-1 mb-0 text-sm text-ikincil">
                    Başlangıç (kontrolsüz): yol riski <strong className="text-metin">{T0.toFixed(1)}</strong> · {b.toplam_yol} açık saldırı yolu · zafiyet riski {b.zafiyet_riski.toFixed(1)}.
                  </p>
                </div>

                <div role="group" aria-labelledby="senaryo-baslik" className="grid grid-cols-1 gap-4 md:grid-cols-2">
                  <button
                    type="button"
                    aria-pressed={secili === "savunma"}
                    onClick={() => setSecili("savunma")}
                    className={birlestir(
                      "flex flex-col gap-2 rounded-2xl border px-6 py-5 text-left transition-colors",
                      secili === "savunma"
                        ? "border-vurgu bg-vurgu text-white"
                        : "border-cizgi-koyu bg-yuzey hover:border-vurgu"
                    )}
                  >
                    <span className={birlestir("text-xs font-semibold uppercase tracking-wide", secili === "savunma" ? "text-white/80" : "text-savunma")}>
                      Seçenek 1 · Lab&apos;da uygulandı
                    </span>
                    <span className="text-xl font-semibold">{s.ad}</span>
                    <span className={birlestir("text-sm", secili === "savunma" ? "text-white/85" : "text-ikincil")}>
                      {s.alt}
                    </span>
                    <div className={birlestir("mt-2 flex flex-wrap items-baseline gap-x-4 gap-y-1 border-t pt-3 text-sm", secili === "savunma" ? "border-white/20" : "border-cizgi-acik")}>
                      <span className="rakam text-lg font-semibold">
                        {T0.toFixed(1)} → {s.yol_riski.toFixed(1)} (−%{s.azalma_yuzde.toFixed(1)})
                      </span>
                      <span className={secili === "savunma" ? "text-white/85" : "text-ikincil"}>
                        {s.kesildi}/{b.toplam_yol} yol kesildi · {s.acik} açık
                      </span>
                    </div>
                  </button>

                  <button
                    type="button"
                    aria-pressed={secili === "kod"}
                    onClick={() => setSecili("kod")}
                    className={birlestir(
                      "flex flex-col gap-2 rounded-2xl border px-6 py-5 text-left transition-colors",
                      secili === "kod"
                        ? "border-vurgu bg-vurgu text-white"
                        : "border-cizgi-koyu bg-yuzey hover:border-vurgu"
                    )}
                  >
                    <span className={birlestir("text-xs font-semibold uppercase tracking-wide", secili === "kod" ? "text-white/80" : "text-vurgu-koyu")}>
                      Seçenek 2 · Kısıtlı savunma optimizasyonu
                    </span>
                    <span className="text-xl font-semibold">{tamKod.ad}</span>
                    <span className={birlestir("text-sm", secili === "kod" ? "text-white/85" : "text-ikincil")}>
                      {tamKod.alt}
                    </span>
                    <div className={birlestir("mt-2 flex flex-wrap items-baseline gap-x-4 gap-y-1 border-t pt-3 text-sm", secili === "kod" ? "border-white/20" : "border-cizgi-acik")}>
                      <span className="rakam text-lg font-semibold">
                        {T.toFixed(1)} → {k.yol_riski.toFixed(1)} (−%{k.azalma_yuzde.toFixed(1)})
                      </span>
                      <span className={secili === "kod" ? "text-white/85" : "text-ikincil"}>
                        {k.onlem_sayisi} önlem ({k.efor_saat} sa) · testle {kt.yol_riski.toFixed(1)}
                      </span>
                    </div>
                  </button>
                </div>

                {secili === "savunma" ? (
                  <>
                    <p className="m-0 max-w-[920px] text-lg leading-normal">
                      Uygulamanın kaynak koduna dokunmadan kurulan dış savunma katmanları, yol riskini{" "}
                      <strong>{T0.toFixed(1)} → {s.yol_riski.toFixed(1)}</strong> (−%{s.azalma_yuzde.toFixed(1)}) seviyesine indirdi ve{" "}
                      <strong>{s.kesildi}</strong> saldırı yolunu tamamen kesti; <strong>{s.zayifladi}</strong> yol zayıfladı,{" "}
                      <strong>{s.acik}</strong> yol ise dış katmanla kapatılamadığı için açık kaldı.
                    </p>
                    <div className="grid grid-cols-[repeat(auto-fit,minmax(200px,1fr))] gap-4">
                      <Metrik tur="gri" etiket="Yol riski (önce → bugün)" deger={<>{s.yol_riski.toFixed(1)} <span className="text-[15px] text-savunma">−%{s.azalma_yuzde.toFixed(1)}</span></>} alt={`Başlangıç: ${T0.toFixed(1)}`} />
                      <Metrik tur="gri" etiket="Zafiyet riski" deger={<>{s.zafiyet_riski.toFixed(1)} <span className="text-[15px] text-savunma">−%{s.zafiyet_azalma_yuzde.toFixed(1)}</span></>} alt={`Başlangıç: ${b.zafiyet_riski.toFixed(1)}`} />
                      <Metrik tur="gri" etiket="Kesilen / zayıflayan yol" deger={`${s.kesildi} kesildi · ${s.zayifladi} zayıf`} alt={`${b.toplam_yol} saldırı yolundan`} />
                      <Metrik tur="gri" etiket="Açık kalan yol" deger={`${s.acik}`} alt="Koda veya bağımlılığa müdahale gerektirir" />
                    </div>
                    <div>
                      <DurumCubugu acik={s.acik} zayifladi={s.zayifladi} kesildi={s.kesildi} kalinlik={12} />
                      <div className="mt-2"><Lejant /></div>
                    </div>
                  </>
                ) : (
                  <>
                    <div className="flex flex-col gap-3 rounded-2xl border border-cizgi bg-zemin px-5 py-4">
                      <div className="flex flex-wrap items-center justify-between gap-4">
                        <div>
                          <div className="text-sm font-semibold">Bakım süresi ve hizmet sürekliliği kısıtları</div>
                          <div className="text-xs text-ikincil">
                            Seçilen kaynak bütçesi içinde kalan yol riskini en çok azaltan önlem bileşimi ({tamKod.yontem === "kesin" ? "kesin alt küme optimizasyonu" : "açgözlü verim sıralaması"}).
                          </div>
                        </div>
                        <label className="flex min-h-9 items-center gap-2 text-sm font-medium">
                          <input
                            type="checkbox"
                            checked={kesintisiz}
                            onChange={(e) => setKesintisiz(e.target.checked)}
                            className="size-4 accent-vurgu"
                          />
                          Yalnızca hizmet kesintisi gerektirmeyenler
                        </label>
                      </div>
                      <div role="group" aria-label="Bakım süresi bütçesi" className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                        {tamKod.butceler.map((bp, i) => (
                          <button
                            key={bp.butce_saat ?? "tumu"}
                            type="button"
                            aria-pressed={i === idx}
                            onClick={() => setButceSira(i)}
                            className={birlestir(
                              "rounded-xl border px-3.5 py-2.5 text-left transition-colors",
                              i === idx
                                ? "border-vurgu bg-vurgu text-white"
                                : "border-cizgi-koyu bg-yuzey hover:border-vurgu"
                            )}
                          >
                            <span className="block text-base font-semibold">
                              {bp.butce_saat === null ? "Tümü (sınırsız)" : `En fazla ${bp.butce_saat} saat`}
                            </span>
                            <span className={birlestir("mt-0.5 block text-xs", i === idx ? "text-white/85" : "text-ikincil")}>
                              −%{bp.azalma_yuzde.toFixed(1)} · {bp.onlem_sayisi} önlem ({bp.efor_saat} sa)
                            </span>
                          </button>
                        ))}
                      </div>
                    </div>

                    <p className="m-0 max-w-[920px] text-lg leading-normal">
                      {k.butce_saat === null
                        ? (kesintisiz ? "Kesintisiz uygulanabilen " : "Katalogdaki tüm ")
                        : `En fazla ${k.butce_saat} saatlik bakım bütçesi${kesintisiz ? " ve kesintisiz hizmet kısıtı" : ""} altında seçilen `}
                      <strong>{k.onlem_sayisi}</strong> önlem ({k.efor_saat} saat), kalan yol riskini{" "}
                      <strong>{T.toFixed(1)} → {k.yol_riski.toFixed(1)}</strong> (−%{k.azalma_yuzde.toFixed(1)},
                      başlangıca göre −%{k.toplam_azalma_yuzde.toFixed(1)}) seviyesine indirir.
                      Önlemler uygulanıp testle doğrulandığında yol riski <strong>{kt.yol_riski.toFixed(1)}</strong> olur ve{" "}
                      <strong>{kt.kesildi}/{b.toplam_yol}</strong> saldırı yolu kesilir (başlangıca göre toplam −%{kt.toplam_azalma_yuzde.toFixed(1)}).
                    </p>
                    <div className="grid grid-cols-[repeat(auto-fit,minmax(200px,1fr))] gap-4">
                      <Metrik tur="gri" etiket="Planlanan yol riski (gerekçe)" deger={<>{k.yol_riski.toFixed(1)} <span className="text-[15px] text-savunma">−%{k.azalma_yuzde.toFixed(1)}</span></>} alt={`${k.acik} açık · ${k.zayifladi} zayıf · ${k.kesildi} kesildi`} />
                      <Metrik tur="gri" etiket="Testle doğrulanınca" deger={<>{kt.yol_riski.toFixed(1)} <span className="text-[15px] text-savunma">−%{kt.toplam_azalma_yuzde.toFixed(1)}</span></>} alt={`${kt.kesildi}/${b.toplam_yol} yol kesilir · ${kt.acik} açık`} />
                      <Metrik tur="gri" etiket="Seçilen önlem ve efor" deger={`${k.onlem_sayisi} önlem`} alt={`Toplam efor: ${k.efor_saat} saat${k.butce_saat !== null ? ` / ${k.butce_saat} sa bütçe` : ""}`} />
                      <Metrik tur="gri" etiket="İş yükü dağılımı" deger={<span className="text-[17px]">
                        {(["Kolay", "Orta", "Zor"] as const).map((z) => [z, k.adimlar.filter((a) => v.onlemler[a.onlem].zorluk === z).length] as const)
                          .filter(([, n]) => n).map(([z, n]) => `${n} ${z.toLowerCase()}`).join(" · ") || "—"}
                      </span>} />
                    </div>
                    <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                      <div className="rounded-2xl bg-zemin px-5 py-4">
                        <div className="mb-2 flex justify-between text-xs font-medium text-ikincil">
                          <span>Plan aşaması (gerekçe güveni · e = 0.63)</span>
                          <span>{k.kesildi} kesildi · {k.zayifladi} zayıfladı · {k.acik} açık</span>
                        </div>
                        <DurumCubugu acik={k.acik} zayifladi={k.zayifladi} kesildi={k.kesildi} kalinlik={10} />
                      </div>
                      <div className="rounded-2xl bg-zemin px-5 py-4">
                        <div className="mb-2 flex justify-between text-xs font-medium text-ikincil">
                          <span>Uygulanıp test edildiğinde (test güveni · e = 0.90)</span>
                          <span>{kt.kesildi} kesildi · {kt.zayifladi} zayıfladı · {kt.acik} açık</span>
                        </div>
                        <DurumCubugu acik={kt.acik} zayifladi={kt.zayifladi} kesildi={kt.kesildi} kalinlik={10} />
                      </div>
                    </div>
                  </>
                )}
              </Kart>

              {secili === "savunma" ? (
                <Kart className="flex flex-col gap-5 px-8 py-7">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <h2 className="m-0 text-xl font-semibold">Uygulanan savunma katmanlarının tekil katkısı</h2>
                    <span className="text-[13px] text-ikincil">O katman kapatılsaydı kalan yol riskinin ne kadar artacağı</span>
                  </div>
                  <ol className="m-0 flex list-none flex-col p-0">
                    {s.katmanlar.map((kat, i) => (
                      <li key={kat.id} className="grid grid-cols-[36px_minmax(0,1fr)_minmax(160px,240px)] items-start gap-4 border-t border-cizgi-acik py-4">
                        <span className="grid size-8 place-items-center rounded-full bg-savunma-acik text-sm font-semibold text-savunma">{i + 1}</span>
                        <div className="min-w-0">
                          <div className="font-semibold">{kat.ad}</div>
                          <div className="mt-0.5 text-sm text-ikincil">{kat.aciklama}</div>
                          <div className="mt-1 text-xs text-ikincil">Etki ettiği zafiyetler ({kat.zafiyet_sayisi}): {kat.zafiyetler.join(", ")}</div>
                        </div>
                        <div className="text-right">
                          <div className="rakam text-base font-semibold text-savunma">−{kat.yol_katki.toFixed(2)} yol riski</div>
                          <div className="mt-0.5 text-xs text-ikincil">−{kat.zafiyet_katki.toFixed(2)} zafiyet riski</div>
                        </div>
                      </li>
                    ))}
                  </ol>
                  <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl bg-zemin px-5 py-4 text-sm">
                    <p className="m-0 max-w-[740px] text-ikincil">
                      <strong className="text-metin">Neden {s.acik} yol hâlâ açık?</strong> İş mantığı hataları (IDOR), istemci tarafı DOM XSS,
                      ön yüz paketindeki gömülü kimlik bilgisi ve üçüncü parti kütüphane zafiyetleri ağ/WAF katmanından ayırt edilemez;
                      bunları kapatmak için uygulama koduna ve bağımlılıklara müdahale gerekir.
                    </p>
                    <div className="flex flex-wrap gap-3">
                      <Link to="/savunma" className="rounded-xl border border-cizgi-koyu bg-yuzey px-4 py-2 font-medium text-metin hover:border-vurgu">
                        Savunma testlerini gör →
                      </Link>
                      <button
                        type="button"
                        onClick={() => setSecili("kod")}
                        className="rounded-xl bg-vurgu px-4 py-2 font-medium text-white hover:bg-vurgu-koyu"
                      >
                        Koda dokunulsaydı →
                      </button>
                    </div>
                  </div>
                </Kart>
              ) : (
                <>
                  {k.gruplar.map((g) => g.onlemler.length > 0 && (
                    <Kart key={g.id} className="px-8 py-7">
                      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
                        <div>
                          <h2 className="m-0 text-xl font-semibold">{g.ad}</h2>
                          <p className="mt-1 mb-0 text-sm text-ikincil">{g.alt}</p>
                        </div>
                        <div className="text-right text-sm">
                          <div className="rakam font-semibold text-savunma">
                            −{g.yol_riski_dusus.toFixed(1)} yol riski <span className="font-normal text-ikincil">(testle −{g.test_yol_riski_dusus.toFixed(1)}, +{g.test_kesilen_yol} kesilen yol)</span>
                          </div>
                          <div className="text-xs text-ikincil">{g.onlemler.length} önlem · toplam {g.efor_saat} saat</div>
                        </div>
                      </div>
                      <ul className="mt-4 mb-0 flex list-none flex-col p-0">
                        {g.onlemler.map((oid) => {
                          const o = v.onlemler[oid];
                          return (
                            <li key={oid} className="grid grid-cols-[minmax(0,1fr)_minmax(140px,220px)] items-start gap-4 border-t border-cizgi-acik py-3.5">
                              <div className="min-w-0">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="font-semibold">{o.id} · {o.ad}</span>
                                  <span className={birlestir(etiket, ZORLUK_RENK[o.zorluk])}>{o.zorluk} ({o.efor_saat} sa)</span>
                                  {o.otomatik && <span className={birlestir(etiket, "bg-cizgi-acik text-kesik-metin")}>Otomatik öneri</span>}
                                  <span className={birlestir(etiket, o.kesinti === "var" ? "bg-zayif-zemin text-zayif-metin" : "bg-cizgi-acik text-kesik-metin")}>
                                    {o.kesinti === "var" ? "Kesinti gerekir" : "Kesintisiz"}
                                  </span>
                                </div>
                                <div className="mt-0.5 text-[13px] text-ikincil">Zafiyetler: {o.zafiyetler.join(", ")} · {o.gerekce}</div>
                              </div>
                              <div className="text-right">
                                <div className="rakam text-sm font-semibold text-savunma">−{o.tek_basina_dusus.toFixed(2)} yol riski</div>
                                <div className="text-xs text-ikincil">tek başına etki</div>
                              </div>
                            </li>
                          );
                        })}
                      </ul>
                    </Kart>
                  ))}

                  <PlanAciklamasi kesintisiz={kesintisiz} butceSira={idx} />

                  <Kart className="px-8 py-7">
                    <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-2">
                      <h2 className="m-0 text-xl font-semibold">Kümülatif uygulama sırası</h2>
                      <span className="text-[13px] text-ikincil">Her adım, seçilen bileşim içinde yol riskini en çok düşüren sıradaki önlemi gösterir.</span>
                    </div>
                    <ol className="mt-5 mb-0 flex list-none flex-col p-0">
                      {k.adimlar.map((a, i) => {
                        const o = v.onlemler[a.onlem];
                        const onceki = i === 0 ? T : k.adimlar[i - 1].yol_riski;
                        return (
                          <li key={a.onlem} className="grid grid-cols-[44px_minmax(0,1fr)_minmax(160px,260px)] items-start gap-5 border-t border-cizgi-acik py-4">
                            <span className="grid size-9 place-items-center rounded-full bg-vurgu-acik font-semibold text-vurgu-koyu">{i + 1}</span>
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-semibold">{o.ad}</span>
                                <span className={birlestir(etiket, ZORLUK_RENK[o.zorluk])}>{o.zorluk}</span>
                              </div>
                              <div className="mt-0.5 text-[13px] text-ikincil">{o.id} · {o.tur} · zafiyetler: {o.zafiyetler.join(", ")}</div>
                            </div>
                            <div>
                              <div className="flex justify-between text-[13px] text-ikincil">
                                <span>Kalan yol riski</span>
                                <span className="rakam font-semibold text-metin">{a.yol_riski.toFixed(1)}</span>
                              </div>
                              <div aria-hidden className="mt-1.5 h-2 overflow-hidden rounded-full bg-cizgi-acik">
                                <div className="h-full rounded-full bg-vurgu" style={{ width: `${T > 0 ? Math.round((100 * a.yol_riski) / T) : 0}%` }} />
                              </div>
                              <div className="mt-1 text-xs text-savunma">−{(onceki - a.yol_riski).toFixed(1)} risk</div>
                            </div>
                          </li>
                        );
                      })}
                    </ol>
                    {disarida.length > 0 && (
                      <p className="mt-3 mb-0 border-t border-cizgi-acik pt-4 text-sm text-ikincil">
                        Seçilen kısıtlar nedeniyle dışarıda kalan önlemler ({disarida.length}):{" "}
                        {disarida.map((o) => `${o.id} ${o.ad} (${o.efor_saat} sa${o.kesinti === "var" ? ", kesintili" : ""})`).join(" · ")}
                      </p>
                    )}
                  </Kart>
                </>
              )}
            </>
          );
        }}
      </Durumlu>
    </>
  );
}
