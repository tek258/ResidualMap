import { useState } from "react";
import { Link } from "react-router-dom";
import { useApi, type Analiz, type Ortam, type Savunma } from "../api";
import { Durumlu, Kart, SayfaBasligi, birlestir } from "../bilesenler/ortak";

const ADIMLAR = [["Hedef", "Juice Shop"], ["Tarama", "ZAP, Trivy, challenge"], ["Bulgular", "Grafiğe girecekler"], ["Grafik ve skor", "Yollar ve AI skoru"]];
const KAYNAKLAR = [["ZAP baseline", "Web arayüzünün pasif taraması · birkaç dakika"], ["Trivy", "Konteyner imajındaki paket açıkları"], ["Juice Shop challenge listesi", "Uygulamada doğrulanmış zafiyetler"]];
const anaDugme = "rounded-xl bg-vurgu px-5 py-3 font-semibold text-white hover:bg-vurgu-koyu";

export default function Analizler() {
  const [ortamAdres, setOrtamAdres] = useState("/api/ortam");
  const ortam = useApi<Ortam>(ortamAdres);
  const analizler = useApi<Analiz[]>("/api/analizler");
  const savunma = useApi<Savunma>("/api/savunma").veri;
  const [adim, setAdim] = useState(0);
  const [secim, setSecim] = useState<"kural" | "envanter">("kural");
  const o = ortam.veri;

  return (
    <>
      <SayfaBasligi baslik="Analizler" aciklama="Yeni bir tarama başlatın ya da önceki bir analize dönün. Hangi analiz açıksa diğer sekmeler onun sonuçlarını gösterir." />

      <Kart aria-label="Ortam" className="flex flex-wrap items-center gap-x-9 gap-y-4 px-6.5 py-5.5">
        <div className="font-semibold">Ortam</div>
        {o ? o.bilesenler.map((b) => (
          <span key={b.id} className="flex items-center gap-2 text-sm" title={b.mesaj}>
            <span aria-hidden className={birlestir("size-2 rounded-full", b.ok ? "bg-[#12b76a]" : "bg-soluk")} />
            {b.ad}<span className="text-ikincil">· {b.mesaj}</span>
          </span>
        )) : <span className="text-sm text-ikincil">Denetleniyor…</span>}
        <span className="ml-auto flex gap-5 text-sm font-medium">
          <button type="button" className="text-vurgu hover:text-vurgu-koyu" onClick={() => setOrtamAdres(`/api/ortam?yenile=true&t=${Date.now()}`)}>Durumu yenile</button>
          {o && <a href={o.pano_url} target="_blank" rel="noreferrer">Savunma panosu ↗</a>}
        </span>
      </Kart>

      <Kart className="flex flex-col gap-6.5 px-8 py-7.5">
        <div className="flex flex-wrap items-baseline justify-between gap-3">
          <h2 className="m-0 text-xl font-semibold">Yeni analiz</h2>
          <span className="rounded-full bg-zayif-zemin px-3 py-1 text-xs font-semibold text-zayif-metin">
            Önizleme · bu akış bir sonraki adımda bağlanacak; şimdilik <code>streamlit run app/main.py</code>
          </span>
        </div>
        <ol aria-label="Adımlar" className="m-0 grid list-none grid-cols-[repeat(auto-fit,minmax(180px,1fr))] gap-3 p-0">
          {ADIMLAR.map(([ad, alt], i) => (
            <li key={ad}>
              <button type="button" aria-current={i === adim ? "step" : undefined} onClick={() => setAdim(i)}
                className={birlestir("flex w-full items-center gap-3 rounded-[14px] border px-4 py-3.5 text-left",
                  i === adim ? "border-[#c7ccf5] bg-vurgu-acik" : "border-cizgi bg-yuzey hover:border-cizgi-koyu")}>
                <span className={birlestir("grid size-[30px] flex-none place-items-center rounded-full text-sm font-semibold",
                  i < adim ? "bg-savunma text-white" : i === adim ? "bg-vurgu text-white" : "bg-cizgi-acik text-ikincil")}>{i < adim ? "✓" : i + 1}</span>
                <span><span className="block font-semibold">{ad}</span><span className="block text-[13px] text-ikincil">{alt}</span></span>
              </button>
            </li>
          ))}
        </ol>

        {adim === 0 && o && (
          <div className="flex flex-col gap-4">
            <p className="m-0 text-ikincil">Yalnızca kendi lab ağınızdaki, izin listesine eklenmiş hedefler taranabilir. Adres yazma alanı bilerek yok.</p>
            <div className="flex flex-wrap items-center gap-x-8 gap-y-3 rounded-2xl border-2 border-vurgu px-5.5 py-5">
              <div className="flex-[1_1_320px]"><div className="text-[17px] font-semibold">{o.hedef.ad}</div><div className="text-sm text-ikincil">{o.hedef.aciklama}</div></div>
              <div className="font-mono text-[13px] text-ikincil">{o.hedef.adres.replace("http://", "")} · {o.hedef.imaj.split("/").at(-1)}</div>
              <span className={birlestir("rounded-full px-3 py-1 text-[13px] font-semibold", o.lab_hazir ? "bg-[#ecfdf3] text-[#067647]" : "bg-cizgi-acik text-kesik-metin")}>
                {o.lab_hazir ? "Çalışıyor" : "Kapalı"}
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-3"><button type="button" className={anaDugme} onClick={() => setAdim(1)}>Devam et</button>
              <span className="text-sm text-ikincil">Lab kapalıysa ekibin tarama dosyalarıyla örnek veri modunda da ilerleyebilirsiniz.</span></div>
          </div>
        )}
        {adim === 1 && (
          <div className="flex flex-col gap-4">
            <div className="grid grid-cols-[repeat(auto-fit,minmax(280px,1fr))] gap-4">
              {KAYNAKLAR.map(([ad, alt]) => (
                <div key={ad} className="rounded-2xl border border-cizgi px-5.5 py-5"><div className="font-semibold">{ad}</div><div className="text-[13px] text-ikincil">{alt}</div>
                  <div className="mt-3 flex rounded-[10px] bg-[#edeff5] p-[3px] text-[13px]">
                    {["Canlı", "Repodaki dosya", "Atla"].map((y, i) => <span key={y} className={birlestir("flex-1 rounded-lg py-1.5 text-center", i === 0 ? "bg-yuzey font-semibold" : "text-ikincil")}>{y}</span>)}
                  </div></div>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-3"><button type="button" className={anaDugme} onClick={() => setAdim(2)}>Taramayı başlat</button>
              <span className="text-sm text-ikincil">Arka planda çalışır; başka sekmelere geçebilirsiniz. ZAP pasif taramadır, hedefe saldırı isteği göndermez.</span></div>
          </div>
        )}
        {adim === 2 && (
          <div className="flex flex-col gap-4.5">
            <p className="m-0 text-[17px]">Repodaki tarama dosyaları <strong>290 aday bulgu</strong> getiriyor: 165 Trivy, 116 challenge, 9 ZAP. Hangileri grafiğe girsin?</p>
            <div className="grid grid-cols-[repeat(auto-fit,minmax(300px,1fr))] gap-4">
              {([["kural", "Kurala göre seç · 61 bulgu", "Trivy'de kritik ve yüksek, ZAP'ta orta ve üstü. 15'i envanterde var, 46'sı yeni."],
                ["envanter", "Ekibin envanteri · 36 bulgu", "Rapordaki sonuçlarla aynı seçim. Yeni bulgu eklenmez."]] as const).map(([k, ad, alt]) => (
                <button key={k} type="button" aria-pressed={secim === k} onClick={() => setSecim(k)}
                  className={birlestir("rounded-2xl bg-yuzey px-5 py-4.5 text-left", secim === k ? "border-2 border-vurgu" : "border border-cizgi-koyu")}>
                  <span className="block text-base font-semibold">{ad}</span><span className="mt-1 block text-sm text-ikincil">{alt}</span>
                </button>
              ))}
            </div>
            {secim === "kural" && (
              <div className="flex flex-col gap-3 rounded-2xl bg-zemin px-5.5 py-5">
                <div className="font-semibold">46 yeni bulgu envanterde yok; grafikteki yerleri önerildi</div>
                <div aria-hidden className="flex h-2.5 gap-0.5 overflow-hidden rounded-full"><span className="bg-vurgu" style={{ flex: 21 }} /><span className="bg-[#8c95e8]" style={{ flex: 21 }} /><span className="bg-zayif" style={{ flex: 4 }} /></div>
                <div className="flex flex-wrap gap-x-6 gap-y-2 text-sm"><span>21 ekip kuralıyla</span><span>21 MITRE CWE etkisiyle</span><span className="text-zayif-metin">4 belirsiz</span></div>
              </div>
            )}
            <div><button type="button" className={anaDugme} onClick={() => setAdim(3)}>Seçimi kaydet ve devam et</button></div>
          </div>
        )}
        {adim === 3 && (
          <div className="flex flex-col gap-4">
            <p className="m-0 text-[17px]">Saldırı grafiği üretilir ve zafiyetler AI ile skorlanır.</p>
            <div className="grid grid-cols-[repeat(auto-fit,minmax(180px,1fr))] gap-4">
              {(secim === "envanter"
                ? [["Zafiyet", "36", "envanterden"], ["Kenar", "72", "repodaki grafikle aynı"], ["Saldırı yolu", "36", "5 kritik varlığa"], ["AI skoru", "36", "hazır sonuçtan"]]
                : [["Zafiyet", "61", "15 envanterden, 46 yeni"], ["AI skoru gereken", "46", "yeni kayıtlar, ~3 sn/kayıt"], ["Hedefi belirsiz", "4", "AI önerisi ya da elle"], ["Kenar ve yol", "—", "grafik üretilince"]]
              ).map(([ad, d, alt]) => (
                <div key={ad} className="rounded-2xl bg-zemin px-5 py-4.5"><div className="text-[13px] text-ikincil">{ad}</div><div className="text-[26px] font-semibold">{d}</div><div className="text-xs text-ikincil">{alt}</div></div>
              ))}
            </div>
            <div><Link to="/" className={birlestir(anaDugme, "inline-block text-white hover:text-white")}>Sonuçları aç</Link></div>
          </div>
        )}
      </Kart>

      <div className="flex flex-wrap items-start gap-7">
        <Kart className="min-w-0 flex-[999_1_620px] overflow-x-auto px-7 py-6.5">
          <h2 className="mt-0 mb-2 text-xl font-semibold">Geçmiş analizler</h2>
          <Durumlu veri={analizler.veri} hata={analizler.hata}>
            {(liste) => (
              <div className="min-w-[560px]">
                <div className="grid grid-cols-[minmax(0,1.6fr)_120px_80px_60px] gap-3.5 py-2.5 text-[13px] text-ikincil"><span>Analiz</span><span>Tarih</span><span>Zafiyet</span><span>Yol</span></div>
                {liste.map((a) => (
                  <div key={a.id} className="grid grid-cols-[minmax(0,1.6fr)_120px_80px_60px] items-center gap-3.5 border-t border-cizgi-acik py-3.5 text-sm">
                    <div><div className="font-semibold">{a.ad}{a.acik && <span className="ml-1.5 rounded-full bg-vurgu-acik px-2 py-0.5 text-xs font-semibold text-vurgu-koyu">Açık</span>}</div>
                      <div className="text-[13px] text-ikincil">{a.aciklama}</div></div>
                    <span>{a.tarih ? new Date(a.tarih).toLocaleDateString("tr-TR", { day: "numeric", month: "short", year: "numeric" }) : "—"}</span>
                    <span className="rakam">{a.zafiyet ?? "—"}</span><span className="rakam">{a.yol ?? "—"}</span>
                  </div>
                ))}
              </div>
            )}
          </Durumlu>
        </Kart>
        <Link to="/savunma" className="flex min-w-0 flex-[1_1_360px] flex-col gap-2.5 rounded-kart border border-[#c5e6df] bg-savunma-acik px-7 py-6.5 text-savunma hover:text-savunma">
          <span className="text-sm font-semibold">Savunma testi</span>
          <span className="text-[22px] leading-snug font-semibold text-savunma-koyu">
            {savunma ? `${savunma.engellenen} saldırı engellendi, normal kullanımın hiçbiri engellenmedi` : "Sonuçlar yükleniyor…"}
          </span>
          {savunma && <span className="text-sm">{savunma.toplam} istek · {savunma.beklenmeyen} beklenmeyen sonuç · Savunma sekmesinde aç →</span>}
        </Link>
      </div>
    </>
  );
}
