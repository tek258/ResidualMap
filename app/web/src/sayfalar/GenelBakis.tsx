import { Link } from "react-router-dom";
import { useApi, type Ozet } from "../api";
import { REFERANS, useAnaliz, useAnalizAdresi } from "../analiz";
import { iyelik } from "../turkce";
import { DurumCubugu, Durumlu, Kart, Lejant, Metrik, Rozet } from "../bilesenler/ortak";

const sayi = (x: number) => x.toFixed(1);

export default function GenelBakis() {
  const { veri, hata } = useApi<Ozet>(useAnalizAdresi("/api/ozet"));
  const { analiz } = useAnaliz();
  return (
    <Durumlu veri={veri} hata={hata}>
      {(o) => (
        <div className="flex flex-col gap-12">
          <section className="flex max-w-[860px] flex-col gap-3">
            <div className="text-[13px] text-ikincil">OWASP Juice Shop lab · {o.zafiyet} zafiyet, {o.kaynak_sayisi} kaynak · {analiz === REFERANS ? "referans analiz" : `analiz ${analiz}`}</div>
            <h1 className="m-0 text-[40px] leading-tight font-semibold tracking-tight">
              {o.en_fazla.tam_kapanmayan > 0 ? <>
                Bütün önlemler alınsa bile{" "}
                <span className="text-acik">{o.en_fazla.tam_kapanmayan} zafiyet tam kapanmıyor.</span>
              </> : "Bütün önlemler alınınca tam kapanmayan zafiyet kalmıyor."}
            </h1>
            <p className="m-0 text-lg text-ikincil">
              Bugün {o.varlik} kritik varlığa giden {o.yol} yolun {iyelik(o.durum.acik)} açık; kontroller {o.durum.kesildi} yolu
              kesiyor, {o.durum.zayifladi} yolu zayıflatıyor. Katalogdaki {o.en_fazla.onlem} önlemin hepsi alınınca
              {o.en_fazla.acik ? ` ${o.en_fazla.acik} zafiyet açık kalıyor, ${o.en_fazla.zayifladi} zafiyet` : ` açık zafiyet kalmıyor; ${o.en_fazla.zayifladi} zafiyet`} yalnızca
              zayıflıyor: önlemler uygulanıp testle doğrulanana kadar kapanmış sayılmaz. Yol riski {sayi(o.yol_riski)} → {sayi(o.en_fazla.yol_riski)} olur
              {o.plan30 ? `; ${o.plan30.onlem} önlemlik bir plan riski %${o.plan30.azalma_yuzde} azaltır` : ""}.
            </p>
          </section>

          <section aria-label="Özet" className="grid grid-cols-[repeat(auto-fit,minmax(220px,1fr))] gap-5">
            <Metrik etiket="Yolların durumu" deger={<>{o.durum.acik} <span className="text-base font-medium text-ikincil">açık</span></>}
              alt={`${o.durum.zayifladi} zayıf · ${o.durum.kesildi} kesildi`}>
              <div className="mt-3"><DurumCubugu {...o.durum} /></div>
              {o.kesilenler_testle && (
                <Link to="/savunma" className="mt-3 inline-block rounded-full bg-savunma-acik px-2.5 py-0.5 text-xs font-semibold text-savunma hover:text-savunma-koyu">
                  Kesilenlerin hepsi testle kanıtlandı →
                </Link>
              )}
            </Metrik>
            <Metrik etiket="Artık zafiyet riski" deger={<span className="text-savunma">−%{o.zafiyet_riski.azalma_yuzde}</span>}
              alt={`${Math.round(o.zafiyet_riski.once)} → ${Math.round(o.zafiyet_riski.sonra)}, kontroller açıkken`} />
            <Metrik etiket="Kalan yol riski" deger={sayi(o.yol_riski)} alt={`${o.yol} yolun toplam riski`} />
            {o.plan30 && <Link to="/plan" className="block rounded-kart border border-vurgu-cizgi bg-vurgu-acik px-6 py-6 text-vurgu-koyu hover:text-vurgu-koyu">
              <div className="text-sm">{o.plan30.hedef ? `%${o.plan30.hedef} hedefli plan ile` : "En kapsamlı plan ile"}</div>
              <div className="rakam mt-1 text-[34px] font-semibold">{o.plan30.onlem} önlem</div>
              <div className="mt-2 text-[13px]">yol riski {sayi(o.yol_riski)} → {sayi(o.plan30.yol_riski)} · Planı aç →</div>
            </Link>}
          </section>

          <div className="flex flex-wrap items-start gap-7">
            <Kart className="min-w-0 flex-[999_1_560px] px-8 py-7">
              <div className="flex items-baseline justify-between gap-4">
                <h2 className="m-0 text-xl font-semibold">Kritik varlıklar</h2>
                <span className="text-[13px] text-ikincil">yol riskine göre</span>
              </div>
              <div className="mt-3">
                {o.hedefler.map((h) => (
                  <div key={h.ad} className="grid grid-cols-[minmax(0,1.3fr)_minmax(0,2fr)_64px] items-center gap-5 border-t border-cizgi-acik py-4">
                    <div>
                      <div className="font-medium">{h.ad}</div>
                      <div className="text-[13px] text-ikincil">{h.acik + h.zayifladi + h.kesildi} yol · {h.acik} açık</div>
                    </div>
                    <DurumCubugu acik={h.acik} zayifladi={h.zayifladi} kesildi={h.kesildi} kalinlik={10} />
                    <div className="rakam text-right font-semibold">{sayi(h.risk)}</div>
                  </div>
                ))}
              </div>
              <div className="mt-2"><Lejant /></div>
            </Kart>

            <Kart className="min-w-0 flex-[1_1_360px] px-8 py-7">
              <h2 className="m-0 text-xl font-semibold">Önce bunları yap</h2>
              <p className="mt-1 mb-2 text-sm text-ikincil">Tek başına yol riskini en çok düşüren önlemler.</p>
              {o.onlemler.map((n) => (
                <div key={n.id} className="flex items-start gap-3.5 border-t border-cizgi-acik py-4">
                  <Rozet className="bg-vurgu-acik text-vurgu-koyu">{n.id}</Rozet>
                  <div className="min-w-0 flex-1">
                    <div className="font-medium">{n.ad}</div>
                    <div className="text-[13px] text-ikincil">
                      {n.tur} · {n.tek_basina_zayiflatan} yol zayıflar{n.kesinti === "var" ? " · kesinti gerekir" : ""}
                    </div>
                  </div>
                  <div className="flex-none text-right">
                    <div className="rakam font-semibold text-savunma">−{sayi(n.tek_basina_dusus)}</div>
                    <div className="text-xs text-ikincil">{n.zorluk}</div>
                  </div>
                </div>
              ))}
              <Link to="/plan" className="mt-2 inline-block font-medium">Önlem planına git →</Link>
            </Kart>
          </div>

          <section className="flex flex-col gap-4">
            <div className="flex items-baseline justify-between gap-4">
              <h2 className="m-0 text-xl font-semibold">En riskli açık yollar</h2>
              <Link to="/yollar" className="font-medium">Tüm yollar →</Link>
            </div>
            <div className="grid grid-cols-[repeat(auto-fit,minmax(320px,1fr))] gap-5">
              {o.acik_yollar.map((y) => (
                <Kart key={y.id} as="div" className="flex flex-col gap-3.5 px-6 py-6">
                  <div className="flex items-center justify-between">
                    <Rozet className="bg-acik-zemin text-acik-metin">Açık · risk {y.risk_bugun === null ? "—" : sayi(y.risk_bugun)}</Rozet>
                    <span className="text-[13px] text-ikincil">{y.kontroller.length ? y.kontroller.join(", ") : "Kontrol yok"}</span>
                  </div>
                  <div className="flex flex-col gap-1.5 text-sm">
                    <div className="text-ikincil">{y.giris}</div>
                    {y.zafiyetler.map((z) => (
                      <div key={z.id} className="border-l-2 border-cizgi-acik pl-3.5 font-medium">↓ {z.id} · {z.ad}</div>
                    ))}
                    <div className="font-semibold text-acik-metin">→ {y.hedef}</div>
                  </div>
                </Kart>
              ))}
            </div>
          </section>
        </div>
      )}
    </Durumlu>
  );
}
