import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { gonder, useApi, type Ortam, type Ozet, type Savunma as SavunmaVeri, type SavunmaTesti } from "../api";
import CanliSomuru from "../bilesenler/CanliSomuru";
import { Durumlu, Kart, Metrik, SayfaBasligi, birlestir } from "../bilesenler/ortak";
import { useKalici } from "../kalici";

const TUR: Record<SavunmaTesti["tur"], [string, string]> = {
  saldiri: ["bg-savunma text-white", "bg-savunma-acik text-savunma"],
  sinir: ["bg-savunma text-white", "bg-savunma-acik text-savunma"],
  kontrol: ["bg-vurgu-acik text-vurgu-koyu", "bg-vurgu-acik text-vurgu-koyu"],
  dogrulama: ["bg-cizgi-acik text-kesik-metin", "bg-cizgi-acik text-kesik-metin"],
};

export default function Savunma() {
  const { veri, hata, yenile } = useApi<SavunmaVeri>("/api/savunma");
  const ozet = useApi<Ozet>("/api/ozet").veri;
  const ortam = useApi<Ortam>("/api/ortam").veri;
  const [goster, setGoster] = useState<number | null>(null);    // null: hepsi görünür
  const [uyari, setUyari] = useKalici<string | null>("savunma.uyari", null);
  const onceki = useRef(veri?.calisma.durum);
  const calisiyor = veri?.calisma.durum === "calisiyor";
  const [somuruSuruyor] = useKalici<boolean>("savunma.somuru.suruyor", false);   // gösterim WAF modunu değiştiriyor
  const [istek, setIstek] = useState(false);   // sıfırlama isteği sürerken butonu kapat

  // Test sürerken durumu sor; bitince sonuçları satır satır göster
  useEffect(() => {
    if (!calisiyor) return;
    const t = setInterval(yenile, 2000);
    return () => clearInterval(t);
  }, [calisiyor]);   // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    const d = veri?.calisma.durum;
    if (onceki.current === "calisiyor" && d === "bitti") setGoster(0);
    if (onceki.current === "calisiyor" && d === "hata") setUyari(veri!.calisma.mesaj);
    onceki.current = d;
  }, [veri]);
  useEffect(() => {
    if (goster === null || !veri) return;
    if (goster >= veri.toplam) { setGoster(null); return; }
    const t = setTimeout(() => setGoster(goster + 1), 90);
    return () => clearTimeout(t);
  }, [goster, veri]);

  const calistir = async () => {
    setUyari(null);
    try { await gonder("/api/savunma/calistir"); yenile(); } catch (e) { setUyari((e as Error).message); }
  };

  const sifirla = async () => {
    setUyari(null);
    setIstek(true);
    try {
      const r = await fetch("/api/savunma/canli", { method: "DELETE" });
      if (!r.ok) throw new Error(`Sunucu hatası (${r.status})`);
      yenile();
    } catch (e) {
      setUyari((e as Error).message);
    } finally {
      setIstek(false);
    }
  };

  return (
    <>
      <SayfaBasligi baslik="Savunma"
        aciklama="Grafikteki zafiyetlere kendi lab hedefimizde gerçekten saldırı deniyoruz. Her saldırının yanında aynı adrese zararsız bir kontrol isteği gider: kontrol saldırıyı durdurmalı, normal kullanımı durdurmamalı."
        sag={
          <div className="flex items-center gap-3">
            {ortam && <a href={ortam.pano_url} target="_blank" rel="noreferrer" className="px-2 py-3 font-medium">Panoda gör ↗</a>}
            <button type="button" onClick={calistir} disabled={somuruSuruyor}
              title={somuruSuruyor ? "Canlı sömürü gösterimi sürüyor" : undefined}
              className="rounded-xl bg-vurgu px-5 py-3 font-semibold text-white hover:bg-vurgu-koyu disabled:opacity-60 disabled:hover:bg-vurgu">
              {calisiyor ? "Çalışıyor…" : "Testi çalıştır"}
            </button>
          </div>
        } />
      {uyari && <p role="alert" className="m-0 rounded-2xl bg-zayif-zemin px-5 py-3.5 text-zayif-metin">{uyari} Aşağıda son sonuçlar görünüyor.</p>}
      <Durumlu veri={veri} hata={hata}>
        {(v) => {
          let sira = 0;
          const gorunen = goster ?? v.toplam;
          const bitti = goster === null && !calisiyor;
          const temiz = v.beklenmeyen === 0;
          return (
            <>
              <Kart className="flex flex-col gap-6 rounded-3xl px-9 py-8">
                <div className="flex flex-wrap items-center gap-x-6 gap-y-4">
                  <span aria-hidden className={birlestir("grid size-14 flex-none place-items-center rounded-[18px] text-[26px] font-semibold",
                    !bitti ? "bg-vurgu-acik text-vurgu-koyu" : temiz ? "bg-savunma-acik text-savunma" : "bg-zayif-zemin text-zayif-metin")}>
                    {!bitti ? "…" : temiz ? "✓" : "!"}
                  </span>
                  <div className="min-w-0 flex-[1_1_520px]" aria-live="polite">
                    <p className="m-0 text-[26px] leading-snug font-semibold tracking-tight">
                      {calisiyor ? "Test çalışıyor… istekler yalnızca lab hedefine gönderiliyor."
                        : !bitti ? `Sonuçlar geliyor… ${gorunen} / ${v.toplam} istek`
                        : temiz ? `${v.toplam} test isteğinin hepsi beklendiği gibi sonuçlandı: ${v.engellenen} saldırı engellendi, normal kullanımın hiçbiri engellenmedi.`
                        : `${v.toplam} test isteğinden ${v.beklenmeyen} tanesi beklenmeyen sonuç verdi.`}
                    </p>
                    <p className="mt-1.5 mb-0 text-sm text-ikincil">Kaynak: {v.kaynak}.</p>
                  </div>
                  {v.canli_sonuc && (
                    <button type="button" onClick={sifirla} disabled={calisiyor || istek}
                      className="rounded-xl border border-cizgi-koyu bg-yuzey px-4 py-2 text-sm font-medium text-metin hover:border-vurgu disabled:opacity-50">
                      Kayıtlı referans çıktısına dön
                    </button>
                  )}
                </div>
                <div aria-hidden className="h-2 overflow-hidden rounded-full bg-cizgi-acik">
                  <div className={birlestir("h-full rounded-full transition-all", bitti ? "bg-savunma" : "bg-vurgu")}
                    style={{ width: calisiyor ? "35%" : `${Math.round((100 * gorunen) / Math.max(1, v.toplam))}%` }} />
                </div>
                <div className="grid grid-cols-[repeat(auto-fit,minmax(200px,1fr))] gap-4">
                  <Metrik tur="savunma" etiket="Saldırı engellendi" deger={v.engellenen} alt="WAF ve sanal yamalar, 403" />
                  <Metrik tur="gri" etiket="Normal istek geçti" deger={v.normal} alt="yanlış alarm yok" />
                  <Metrik tur="gri" etiket="Yapılandırma doğrulandı" deger={v.dogrulanan} alt="başlıklar, CORS, hata sayfası, hız sınırı" />
                  <Metrik tur="gri" etiket="Beklenmeyen sonuç" deger={v.beklenmeyen} alt={`${v.toplam} istekte`} />
                </div>
                {ozet?.kesilenler_testle && (
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-cizgi-acik pt-4.5 text-[15px]">
                    <span className="rounded-full bg-savunma-acik px-2.5 py-0.5 text-xs font-semibold text-savunma">Testle kanıtlandı</span>
                    <span>Kesilen {ozet.durum.kesildi} saldırı yolunun hepsi bu testlerin doğruladığı kontrollere dayanıyor.</span>
                    <Link to="/yollar" className="ml-auto font-medium">Kesilen yolları gör →</Link>
                  </div>
                )}
              </Kart>

              <CanliSomuru labHazir={ortam?.lab_hazir} testSuruyor={calisiyor} />

              {v.kategoriler.map((k) => (
                <section key={k.id} className="flex flex-col gap-3.5">
                  <div><h2 className="m-0 text-xl font-semibold">{k.ad}</h2><p className="mt-0.5 mb-0 text-sm text-ikincil">{k.alt}</p></div>
                  <div className="grid grid-cols-[repeat(auto-fill,minmax(400px,1fr))] gap-4">
                    {k.gruplar.map((g) => (
                      <Kart key={g.ad} as="div" className="flex flex-col gap-2.5 rounded-[18px] px-5.5 py-5">
                        <div><div className="font-semibold">{g.ad}</div><div className="text-[13px] text-ikincil">{g.alt}</div></div>
                        {g.testler.map((t) => {
                          sira += 1;
                          const acik = sira <= gorunen;
                          return (
                            <div key={t.ad} className="flex items-center gap-3 border-t border-cizgi-acik py-2 text-sm">
                              <span aria-hidden className={birlestir("grid size-[22px] flex-none place-items-center rounded-full text-xs font-semibold",
                                acik ? (t.beklenmeyen ? "bg-zayif text-white" : TUR[t.tur][0]) : "border-[1.5px] border-dashed border-kesik")}>
                                {acik ? (t.beklenmeyen ? "!" : "✓") : ""}
                              </span>
                              <span className="min-w-0 flex-1">{t.ad}</span>
                              <span className={birlestir("flex-none rounded-full px-2.5 py-0.5 text-xs font-semibold",
                                acik ? (t.beklenmeyen ? "bg-zayif-zemin text-zayif-metin" : TUR[t.tur][1]) : "bg-zemin font-normal text-soluk")}>
                                {acik ? t.sonuc : "bekliyor"}
                              </span>
                            </div>
                          );
                        })}
                      </Kart>
                    ))}
                  </div>
                </section>
              ))}
              <p className="m-0 text-[13px] text-ikincil">Test en sonda hız sınırını dener; ardından ~2 dakika giriş istekleri 429 alabilir.</p>
            </>
          );
        }}
      </Durumlu>
    </>
  );
}
