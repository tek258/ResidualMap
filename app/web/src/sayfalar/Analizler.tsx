import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { gonder, useApi, type Analiz, type AnalizDurumu, type Baglanti, type BulguOzeti, type IsDurumu, type Ortam, type Savunma } from "../api";
import { REFERANS, useAnaliz } from "../analiz";
import { useKalici, yaz } from "../kalici";
import IsIzleyici, { useIs } from "../bilesenler/IsIzleyici";
import { Durumlu, Kart, SayfaBasligi, Secici, birlestir } from "../bilesenler/ortak";

const ADIMLAR = [["Hedef", "Juice Shop"], ["Tarama", "ZAP, Trivy, challenge"], ["Bulgular", "Grafiğe girecekler"], ["Grafik ve skor", "Yollar ve AI skoru"]];
const KAYNAKLAR: [string, string, string][] = [
  ["zap", "ZAP baseline", "Web arayüzünün pasif taraması · birkaç dakika; ilk seferde imaj iner (~1.5 GB)"],
  ["trivy", "Trivy", "Konteyner imajındaki paket açıkları; ilk seferde veritabanı iner"],
  ["challenges", "Juice Shop challenge listesi", "Uygulamada doğrulanmış zafiyetler"],
];
type Yontem = "canli" | "repo" | "atla";
const TASLAK = "residualmap.taslak_analiz";
const anaDugme = "rounded-xl bg-vurgu px-5 py-3 font-semibold text-white hover:bg-vurgu-koyu disabled:opacity-60";
const ikinciDugme = "rounded-xl border border-cizgi-koyu bg-yuzey px-5 py-3 font-medium hover:border-ikincil";

function taslakOku() { try { return localStorage.getItem(TASLAK); } catch { return null; } }
function taslakYaz(id: string | null) { try { if (id) localStorage.setItem(TASLAK, id); else localStorage.removeItem(TASLAK); } catch { /* yok say */ } }

function adimTahmini(d: AnalizDurumu | null) {
  if (!d) return 0;
  if (d.grafik_var) return 3;
  if (d.envanter_var) return 3;
  if (d.ham_veri.length && d.isler.tarama?.durum !== "calisiyor") return 2;
  return 1;
}

export default function Analizler() {
  const git = useNavigate();
  const { analiz, sec } = useAnaliz();
  const [ortamAdres, setOrtamAdres] = useState("/api/ortam");
  const ortam = useApi<Ortam>(ortamAdres).veri;
  const gecmis = useApi<Analiz[]>("/api/analizler");
  const savunma = useApi<Savunma>("/api/savunma").veri;
  const [taslak, setTaslak] = useState<string | null>(taslakOku);
  const durum = useApi<AnalizDurumu>(taslak ? `/api/analizler/${taslak}` : null);
  const d = taslak ? durum.veri : null;
  const [adim, setAdim] = useKalici<number | null>(`analiz.adim.${taslak}`, null);
  const [hata, setHata] = useState<string | null>(null);
  const [mesgul, setMesgul] = useState(false);
  const aktifAdim = adim ?? adimTahmini(d);
  // "Ortamı başlat" sürerken sayfadan çıkılıp dönülürse ilerleme yeniden görünsün
  const [acilis] = useState(() => Date.now());
  const ortamIsi = useApi<IsDurumu>(`/api/isler/ortam?t=${acilis}`).veri;
  const [ortamIs_, setOrtamIs] = useIs(ortamIsi, () => setOrtamAdres(`/api/ortam?yenile=true&t=${Date.now()}`));
  const tazele = () => { durum.yenile(); gecmis.yenile(); };

  useEffect(() => { setHata(null); }, [taslak]);

  const taslakSec = (id: string | null, a: number | null = null) => {
    taslakYaz(id); setTaslak(id);
    if (id) yaz(`analiz.adim.${id}`, a);
  };
  const calistir = async (f: () => Promise<unknown>) => {
    setHata(null); setMesgul(true);
    try { await f(); } catch (e) { setHata((e as Error).message); } finally { setMesgul(false); }
  };
  const baslat = (ornek: boolean) => calistir(async () => {
    const { id } = await gonder<{ id: string }>("/api/analizler", { ornek });
    taslakSec(id, ornek ? 2 : 1);
    gecmis.yenile();
  });

  return (
    <>
      <SayfaBasligi baslik="Analizler" aciklama="Yeni bir tarama başlatın ya da önceki bir analizi açın. Açık analiz bütün sonuç sekmelerine yansır." />

      <Kart aria-label="Ortam" className="flex flex-wrap items-center gap-x-9 gap-y-4 px-6.5 py-5.5">
        <div className="font-semibold">Ortam</div>
        {ortam ? ortam.bilesenler.map((b) => (
          <span key={b.id} className="flex items-center gap-2 text-sm" title={b.mesaj}>
            <span aria-hidden className={birlestir("size-2 rounded-full", b.ok ? "bg-[#12b76a]" : "bg-soluk")} />
            {b.ad}<span className="text-ikincil">· {b.mesaj}</span>
          </span>
        )) : <span className="text-sm text-ikincil">Denetleniyor…</span>}
        <span className="ml-auto flex flex-wrap items-center gap-x-5 gap-y-2 text-sm font-medium">
          <button type="button" className="text-vurgu hover:text-vurgu-koyu" onClick={() => setOrtamAdres(`/api/ortam?yenile=true&t=${Date.now()}`)}>Durumu yenile</button>
          {ortam && <a href={ortam.pano_url} target="_blank" rel="noreferrer">Savunma panosu ↗</a>}
          {ortam?.lab_hazir && <button type="button" className="text-acik-metin" disabled={mesgul}
            onClick={() => calistir(async () => { await gonder("/api/ortam/durdur"); setOrtamAdres(`/api/ortam?yenile=true&t=${Date.now()}`); })}>Lab'ı durdur</button>}
          {ortam && !(ortam.lab_hazir && ortam.ai_hazir) && <button type="button" className={anaDugme} disabled={ortamIs_?.durum === "calisiyor"}
            onClick={() => calistir(async () => setOrtamIs(await gonder<IsDurumu>("/api/ortam/baslat")))}>Ortamı başlat</button>}
        </span>
        {ortamIs_ && <div className="basis-full"><IsIzleyici is_={ortamIs_} gunluk /></div>}
      </Kart>

      <Kart className="flex flex-col gap-6 px-8 py-7.5">
        <div className="flex flex-wrap items-baseline justify-between gap-3">
          <h2 className="m-0 text-xl font-semibold">Yeni analiz</h2>
          {taslak && <span className="text-sm text-ikincil">Çalıştırma <span className="font-mono">{taslak}</span>
            <button type="button" className="ml-3 font-medium text-vurgu" onClick={() => taslakSec(null)}>Baştan başla</button></span>}
        </div>
        <ol aria-label="Adımlar" className="m-0 grid list-none grid-cols-[repeat(auto-fit,minmax(180px,1fr))] gap-3 p-0">
          {ADIMLAR.map(([ad, alt], i) => {
            const acik = i === 0 || (!!taslak && i <= adimTahmini(d) + (i === 1 ? 1 : 0));
            return (
              <li key={ad}>
                <button type="button" aria-current={i === aktifAdim ? "step" : undefined} disabled={!acik} onClick={() => setAdim(i)}
                  className={birlestir("flex w-full items-center gap-3 rounded-[14px] border px-4 py-3.5 text-left disabled:cursor-default",
                    i === aktifAdim ? "border-[#c7ccf5] bg-vurgu-acik" : "border-cizgi bg-yuzey", acik && i !== aktifAdim && "hover:border-cizgi-koyu", !acik && "opacity-60")}>
                  <span className={birlestir("grid size-[30px] flex-none place-items-center rounded-full text-sm font-semibold",
                    i < aktifAdim ? "bg-savunma text-white" : i === aktifAdim ? "bg-vurgu text-white" : "bg-cizgi-acik text-ikincil")}>{i < aktifAdim ? "✓" : i + 1}</span>
                  <span><span className="block font-semibold">{ad}</span><span className="block text-[13px] text-ikincil">{alt}</span></span>
                </button>
              </li>
            );
          })}
        </ol>
        {hata && <p role="alert" className="m-0 rounded-2xl bg-acik-zemin px-5 py-3.5 text-sm whitespace-pre-wrap text-acik-metin">{hata}</p>}

        {aktifAdim === 0 && ortam && (
          <div className="flex flex-col gap-4">
            <p className="m-0 text-ikincil">Yalnızca kendi lab ağınızdaki, izin listesine eklenmiş hedefler taranabilir. Adres yazma alanı bilerek yok.</p>
            <div className="flex flex-wrap items-center gap-x-8 gap-y-3 rounded-2xl border-2 border-vurgu px-5.5 py-5">
              <div className="flex-[1_1_320px]"><div className="text-[17px] font-semibold">{ortam.hedef.ad}</div><div className="text-sm text-ikincil">{ortam.hedef.aciklama}</div></div>
              <div className="font-mono text-[13px] text-ikincil">{ortam.hedef.adres.replace("http://", "")} · {ortam.hedef.imaj.split("/").at(-1)}</div>
              <span className={birlestir("rounded-full px-3 py-1 text-[13px] font-semibold", ortam.lab_hazir ? "bg-[#ecfdf3] text-[#067647]" : "bg-cizgi-acik text-kesik-metin")}>
                {ortam.lab_hazir ? "Çalışıyor" : "Kapalı"}
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <button type="button" className={anaDugme} disabled={mesgul} onClick={() => baslat(false)}>Yeni analiz başlat</button>
              <button type="button" className={ikinciDugme} disabled={mesgul} onClick={() => baslat(true)}>Örnek veriyle başlat</button>
              <span className="text-sm text-ikincil">Örnek veri: ekibin repodaki tarama dosyaları; Docker gerekmez.</span>
            </div>
          </div>
        )}

        {aktifAdim === 1 && d && <TaramaAdimi d={d} labHazir={!!ortam?.lab_hazir} sonraki={() => { tazele(); setAdim(2); }} tazele={tazele} calistir={calistir} mesgul={mesgul} />}
        {aktifAdim === 2 && d && <BulguAdimi d={d} sonraki={() => { tazele(); setAdim(3); }} tazele={tazele} calistir={calistir} mesgul={mesgul} />}
        {aktifAdim === 3 && d && (
          <GrafikAdimi d={d} yenile={tazele} calistir={calistir} mesgul={mesgul}
            ac={() => { sec(d.id); gecmis.yenile(); git("/"); }} />
        )}
      </Kart>

      <div className="flex flex-wrap items-start gap-7">
        <Kart className="min-w-0 flex-[999_1_620px] overflow-x-auto px-7 py-6.5">
          <h2 className="mt-0 mb-2 text-xl font-semibold">Analizler</h2>
          <Durumlu veri={gecmis.veri} hata={gecmis.hata}>
            {(liste) => (
              <div className="min-w-[600px]">
                <div className="grid grid-cols-[minmax(0,1.6fr)_110px_70px_50px_110px] gap-3.5 py-2.5 text-[13px] text-ikincil"><span>Analiz</span><span>Tarih</span><span>Zafiyet</span><span>Yol</span><span /></div>
                {liste.map((a) => (
                  <div key={a.id} className="grid grid-cols-[minmax(0,1.6fr)_110px_70px_50px_110px] items-center gap-3.5 border-t border-cizgi-acik py-3.5 text-sm">
                    <div><div className="font-semibold">{a.ad}{a.id === analiz && <span className="ml-1.5 rounded-full bg-vurgu-acik px-2 py-0.5 text-xs font-semibold text-vurgu-koyu">Açık</span>}</div>
                      <div className="text-[13px] text-ikincil">{a.aciklama}</div></div>
                    <span>{a.tarih ? new Date(a.tarih).toLocaleDateString("tr-TR", { day: "numeric", month: "short", year: "numeric" }) : "—"}</span>
                    <span className="rakam">{a.zafiyet ?? "—"}</span><span className="rakam">{a.yol ?? "—"}</span>
                    <span className="text-right font-medium">
                      {a.acilabilir
                        ? <span className="flex justify-end gap-3">
                            <a href={`/api/analizler/${a.id}/rapor`}>Rapor</a>
                            {a.id !== analiz && <button type="button" className="text-vurgu" onClick={() => { sec(a.id); git("/"); }}>Aç</button>}
                          </span>
                        : <button type="button" className="text-vurgu" onClick={() => { taslakSec(a.id); window.scrollTo({ top: 0, behavior: "smooth" }); }}>Devam et</button>}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </Durumlu>
          {analiz !== REFERANS && <p className="mt-3 mb-0 text-[13px] text-ikincil">Rapordaki sayılar referans analizdir; diğer analizler kendi seçimlerinizle üretilir.</p>}
        </Kart>
        <Link to="/savunma" className="flex min-w-0 flex-[1_1_340px] flex-col gap-2.5 rounded-kart border border-[#c5e6df] bg-savunma-acik px-7 py-6.5 text-savunma hover:text-savunma">
          <span className="text-sm font-semibold">Savunma testi</span>
          <span className="text-[22px] leading-snug font-semibold text-savunma-koyu">
            {savunma ? `${savunma.engellenen} saldırı engellendi, ${savunma.beklenmeyen ? `${savunma.beklenmeyen} beklenmeyen sonuç` : "normal kullanımın hiçbiri engellenmedi"}` : "Sonuçlar yükleniyor…"}
          </span>
          {savunma && <span className="text-sm">{savunma.toplam} istek · Savunma sekmesinde aç →</span>}
        </Link>
      </div>
    </>
  );
}

type AdimOrtak = { d: AnalizDurumu; calistir: (f: () => Promise<unknown>) => void; mesgul: boolean };
const KISA_AD: Record<string, string> = { zap: "ZAP", trivy: "Trivy", challenges: "challenge" };

function TaramaAdimi({ d, labHazir, sonraki, tazele, calistir, mesgul }: AdimOrtak & { labHazir: boolean; sonraki: () => void; tazele: () => void }) {
  const [yontem, setYontem] = useKalici<Record<string, Yontem>>(`analiz.yontem.${d.id}`,
    Object.fromEntries(KAYNAKLAR.map(([k]) => [k, labHazir ? "canli" : "repo"])));
  const [is_, setIs] = useIs(d.isler.tarama, () => sonraki());
  const suruyor = is_?.durum === "calisiyor";
  const sonuc = Object.entries(d.tarama);
  return (
    <div className="flex flex-col gap-4">
      {!labHazir && <p className="m-0 text-sm text-ikincil">Lab ortamı kapalı: canlı toplama başarısız olur. Repodaki dosyalarla devam edebilir ya da ortamı başlatıp "Durumu yenile"ye basabilirsiniz.</p>}
      <div className="grid grid-cols-[repeat(auto-fit,minmax(280px,1fr))] gap-4">
        {KAYNAKLAR.map(([k, ad, alt]) => (
          <div key={k} className="flex flex-col gap-3 rounded-2xl border border-cizgi px-5.5 py-5">
            <div><div className="font-semibold">{ad}</div><div className="text-[13px] text-ikincil">{alt}</div></div>
            <Secici etiket={`${ad} yöntemi`} secili={yontem[k]} sec={(y) => setYontem({ ...yontem, [k]: y })}
              secenekler={[{ k: "canli", ad: "Canlı" }, { k: "repo", ad: "Repodaki dosya" }, { k: "atla", ad: "Atla" }]} />
            {d.tarama[k] && <div className={birlestir("text-[13px]", d.tarama[k].ok ? "text-savunma" : "text-acik-metin")}>{d.tarama[k].ok ? "✓ " : "✗ "}{d.tarama[k].mesaj}</div>}
          </div>
        ))}
      </div>
      {is_ && <IsIzleyici is_={is_} gunluk />}
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" className={anaDugme} disabled={mesgul || suruyor}
          onClick={() => calistir(async () => { setIs(await gonder<IsDurumu>(`/api/analizler/${d.id}/tarama`, { yontemler: yontem })); tazele(); })}>
          {suruyor ? "Tarama sürüyor…" : sonuc.length ? "Yeniden tara" : "Taramayı başlat"}
        </button>
        {d.ham_veri.length > 0 && !suruyor && <button type="button" className={ikinciDugme} onClick={sonraki}>Devam et</button>}
        <span className="text-sm text-ikincil">ZAP pasif taramadır; hedefe saldırı isteği göndermez.</span>
      </div>
    </div>
  );
}

function BulguAdimi({ d, sonraki, tazele, calistir, mesgul }: AdimOrtak & { sonraki: () => void; tazele: () => void }) {
  const ozet = useApi<BulguOzeti>(`/api/analizler/${d.id}/bulgular`).veri;
  const bag = useApi<Baglanti>(`/api/analizler/${d.id}/baglanti`);
  const [secim, setSecim] = useKalici<"kural" | "envanter">(`analiz.secim.${d.id}`, (d.bulgular?.secim as "kural" | "envanter") ?? "kural");
  const [is_, setIs] = useIs(d.isler.baglanti, () => bag.yenile());
  const [hepsi, setHepsi] = useState(false);
  if (!ozet) return <p className="m-0 text-ikincil" role="status">Ham veri okunuyor…</p>;
  const b = bag.veri;
  const belirsiz = b?.dagilim.belirsiz ?? 0;
  return (
    <div className="flex flex-col gap-4.5">
      <p className="m-0 text-[17px]">Taramalar <strong>{ozet.aday} aday bulgu</strong> getirdi: {Object.entries(ozet.kaynaklar).map(([k, x]) => `${x.aday} ${KISA_AD[k] ?? k}`).join(", ")}. Hangileri grafiğe girsin?</p>
      <div className="grid grid-cols-[repeat(auto-fit,minmax(300px,1fr))] gap-4">
        {([["kural", `Kurala göre seç · ${ozet.kural.toplam} bulgu`, `Trivy'de kritik ve yüksek, ZAP'ta orta ve üstü. ${ozet.kural.envanterde} tanesi envanterde var, ${ozet.kural.yeni} tanesi yeni.`],
          ["envanter", `Ekibin envanteri · ${ozet.envanter.bulunan} bulgu`, `Rapordaki seçimle aynı. ${ozet.envanter.bulunamayan ? `${ozet.envanter.bulunamayan} kayıt bu taramada bulunamadı.` : "Yeni bulgu eklenmez."}`]] as const).map(([k, ad, alt]) => (
          <button key={k} type="button" aria-pressed={secim === k} onClick={() => setSecim(k)}
            className={birlestir("rounded-2xl bg-yuzey px-5 py-4.5 text-left", secim === k ? "border-2 border-vurgu" : "border border-cizgi-koyu")}>
            <span className="block text-base font-semibold">{ad}</span><span className="mt-1 block text-sm text-ikincil">{alt}</span>
          </button>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" className={anaDugme} disabled={mesgul || is_?.durum === "calisiyor"}
          onClick={() => calistir(async () => { await gonder(`/api/analizler/${d.id}/bulgular`, { secim }); bag.yenile(); tazele(); })}>
          Seçimi kaydet
        </button>
        {d.envanter_var && <button type="button" className={ikinciDugme} onClick={sonraki} disabled={is_?.durum === "calisiyor"}>Devam et</button>}
        {d.bulgular && <span className="text-sm text-ikincil">Kayıtlı: {d.bulgular.kayit} bulgu ({d.bulgular.envanterden} envanterden, {d.bulgular.yeni} yeni)</span>}
      </div>

      {b && b.yeniler.length > 0 && (
        <div className="flex flex-col gap-3 rounded-2xl bg-zemin px-5.5 py-5">
          <div className="font-semibold">{b.yeniler.length} yeni bulgu envanterde yok; grafikteki yerleri önerildi</div>
          <div aria-hidden className="flex h-2.5 gap-0.5 overflow-hidden rounded-full">
            {[["ekip kuralı", "bg-vurgu"], ["MITRE CWE etkisi", "bg-[#8c95e8]"], ["AI önerisi", "bg-savunma"], ["elle", "bg-ikincil"], ["belirsiz", "bg-zayif"]].map(([k, renk]) =>
              (b.dagilim[k] ?? 0) > 0 && <span key={k} className={renk} style={{ flex: b.dagilim[k] }} />)}
          </div>
          <div className="flex flex-wrap gap-x-6 gap-y-1 text-sm">
            <span>{b.dagilim["ekip kuralı"] ?? 0} ekip kuralıyla</span><span>{b.dagilim["MITRE CWE etkisi"] ?? 0} MITRE CWE etkisiyle</span>
            {(b.dagilim["AI önerisi"] ?? 0) > 0 && <span>{b.dagilim["AI önerisi"]} AI önerisiyle</span>}
            <span className={belirsiz ? "text-zayif-metin" : ""}>{belirsiz} belirsiz (hiçbir yola girmez)</span>
          </div>
          {belirsiz > 0 && (
            <div className="flex flex-wrap items-center gap-3">
              <button type="button" className={ikinciDugme} disabled={!d.ai.hazir || mesgul || is_?.durum === "calisiyor"}
                onClick={() => calistir(async () => setIs(await gonder<IsDurumu>(`/api/analizler/${d.id}/baglanti-ai`)))}>
                Belirsiz {belirsiz} kaydı AI'ya sor
              </button>
              <span className="text-[13px] text-ikincil">{d.ai.hazir ? "Model kapalı bir listeden hedef, giriş ve yetkinlik seçip gerekçesini yazar; kayıt başına ~3-5 sn." : d.ai.mesaj}</span>
            </div>
          )}
          {is_ && <IsIzleyici is_={is_} />}
          <div className="flex flex-col">
            {(hepsi ? b.yeniler : b.yeniler.slice(0, 6)).map((y) => (
              <div key={y.id} className="grid grid-cols-[52px_minmax(0,1fr)_minmax(220px,320px)] items-center gap-3 border-t border-cizgi py-2 text-[13px]">
                <span className="font-semibold">{y.id}</span>
                <span className="min-w-0">
                  <span className="block truncate">{y.ad}</span>
                  <span className="block truncate text-ikincil" title={y.gerekce}>{y.gerekce || "Hedef seçilmedi (elle veya AI ile bağlanabilir)"}</span>
                </span>
                <div className="flex flex-wrap items-center justify-end gap-1.5">
                  <select aria-label={`${y.id} hedefi`} value={y.hedef_id ?? ""} disabled={mesgul || is_?.durum === "calisiyor"}
                    onChange={(e) => calistir(async () => {
                      await gonder(`/api/analizler/${d.id}/baglanti`, { vuln_id: y.id, hedef: e.target.value, entry_point: y.entry_point || undefined }, "PUT");
                      bag.yenile(); tazele();
                    })}
                    className={birlestir("max-w-[180px] rounded-lg border border-cizgi-koyu bg-yuzey px-2 py-1 text-xs", !y.hedef_id && "text-zayif-metin")}>
                    <option value="">belirsiz (yola girmez)</option>
                    {Object.entries(b.secenekler?.hedefler ?? {}).map(([k, ad]) => <option key={k} value={k}>{ad}</option>)}
                  </select>
                  {b.secenekler?.girisler && (
                    <select aria-label={`${y.id} giriş noktası`} value={y.entry_point ?? ""} disabled={mesgul || is_?.durum === "calisiyor"}
                      onChange={(e) => calistir(async () => {
                        await gonder(`/api/analizler/${d.id}/baglanti`, { vuln_id: y.id, hedef: y.hedef_id ?? "", entry_point: e.target.value }, "PUT");
                        bag.yenile(); tazele();
                      })}
                      className="rounded-lg border border-cizgi-koyu bg-yuzey px-2 py-1 text-xs text-ikincil">
                      {b.secenekler.girisler.map((g) => <option key={g} value={g}>{g}</option>)}
                    </select>
                  )}
                  {y.kaynak && <span className="text-[11px] text-ikincil">{y.kaynak}</span>}
                </div>
              </div>
            ))}
            {b.yeniler.length > 6 && <button type="button" className="mt-1 self-start text-sm font-medium text-vurgu" onClick={() => setHepsi(!hepsi)}>{hepsi ? "Daha az göster" : `Hepsini göster (${b.yeniler.length})`}</button>}
          </div>
        </div>
      )}
    </div>
  );
}

function GrafikAdimi({ d, yenile, calistir, mesgul, ac }: AdimOrtak & { yenile: () => void; ac: () => void }) {
  const [ozet, setOzet] = useKalici<{ zafiyet: number; kenar: number; yol: number; hedefsiz: number; ai: { hazir: number; model: number; eksik: number } } | null>(`analiz.grafik.${d.id}`, null);
  const [is_, setIs] = useIs(d.isler.skorla, () => yenile());
  const eksik = ozet?.ai.eksik ?? 0;
  const g = ozet ?? (d.grafik && { ...d.grafik, hedefsiz: 0, ai: null });
  return (
    <div className="flex flex-col gap-4">
      <p className="m-0 text-[17px]">{d.grafik_var ? "Saldırı grafiği hazır." : "Seçilen bulgulardan kenarlar, saldırı yolları ve grafik üretilir; AI skorları hazır sonuçtan alınır."}</p>
      {g && (
        <div className="grid grid-cols-[repeat(auto-fit,minmax(170px,1fr))] gap-4">
          {[["Zafiyet", g.zafiyet], ["Kenar", g.kenar], ["Saldırı yolu", g.yol], ...(ozet ? [["AI skoru yok", eksik]] : [])].map(([ad, v]) => (
            <div key={ad as string} className="rounded-2xl bg-zemin px-5 py-4.5"><div className="text-[13px] text-ikincil">{ad}</div><div className="rakam text-[26px] font-semibold">{v}</div></div>
          ))}
        </div>
      )}
      {ozet && eksik > 0 && (
        <div className="flex flex-wrap items-center gap-3">
          <button type="button" className={ikinciDugme} disabled={!d.ai.hazir || mesgul || is_?.durum === "calisiyor"}
            onClick={() => calistir(async () => setIs(await gonder<IsDurumu>(`/api/analizler/${d.id}/skorla`, { hepsi: false })))}>
            {eksik} kaydı modelle skorla (~{Math.max(1, Math.round((eksik * 3) / 60))} dk)
          </button>
          <span className="text-[13px] text-ikincil">{d.ai.hazir ? "Bitince grafik yeni skorlarla yeniden üretilir." : `${d.ai.mesaj} Skoru olmayan kayıtlarda CVSS kullanılır.`}</span>
        </div>
      )}
      {is_ && <IsIzleyici is_={is_} />}
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" className={d.grafik_var ? ikinciDugme : anaDugme} disabled={mesgul || is_?.durum === "calisiyor"}
          onClick={() => calistir(async () => { setOzet(await gonder(`/api/analizler/${d.id}/grafik`)); yenile(); })}>
          {d.grafik_var ? "Grafiği yeniden oluştur" : "Grafiği oluştur"}
        </button>
        {d.grafik_var && <button type="button" className={anaDugme} onClick={ac} disabled={is_?.durum === "calisiyor"}>Sonuçları aç</button>}
      </div>
    </div>
  );
}
