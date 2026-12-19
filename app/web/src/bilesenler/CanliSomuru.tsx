// Savunma sekmesindeki canlı sömürü gösterimi (#140): V001 önce savunmasız, sonra savunmalı.
// Hesap ve WAF modu değişimi arka uçta (app/server/somuru.py → defense/canli-somuru.py); burada yalnızca gösterilir.
import { useEffect, useState, type ReactNode } from "react";
import { gonder, useApi, type IsDurumu, type Somuru, type SomuruFazi, type SomuruSonucu } from "../api";
import { useKalici } from "../kalici";
import IsIzleyici, { useIs } from "./IsIzleyici";
import { Kart, Rozet, birlestir } from "./ortak";

const KONTROL_IKON: Record<"ok" | "hata" | "uyari", [string, string]> = {
  ok: ["bg-savunma text-white", "✓"],
  hata: ["bg-acik text-white", "!"],
  uyari: ["bg-zayif text-white", "?"],
};

function zamanYaz(z: string | null) {
  if (!z) return null;
  const t = new Date(z);
  return isNaN(t.getTime()) ? z : t.toLocaleString("tr-TR", { dateStyle: "medium", timeStyle: "short" });
}

/** Bir fazın satırı: etiket solda, değer sağda. */
function Satir({ etiket, children }: { etiket: string; children: ReactNode }) {
  return (
    <div className="flex items-center gap-3 border-t border-cizgi-acik py-2 text-sm">
      <span className="min-w-0 flex-1 text-ikincil">{etiket}</span>
      <span className="flex-none text-right">{children}</span>
    </div>
  );
}

function FazKarti({ faz, sira, bos }: { faz?: SomuruFazi; sira: number; bos?: { ad: string; alt: string } }) {
  const basarili = faz?.oturum?.rol === "admin";          // saldırı uygulamaya ulaştı ve admin oldu
  const engellendi = faz?.saldiri_http === 403;
  const ad = faz?.ad ?? bos!.ad;
  return (
    <Kart as="div" className={birlestir("flex flex-col gap-2.5 rounded-[18px] px-5.5 py-5",
      !faz && "border-dashed")}>
      <div className="flex items-start gap-3">
        <span aria-hidden className={birlestir("grid size-9 flex-none place-items-center rounded-xl text-sm font-semibold",
          !faz ? "bg-zemin text-soluk" : basarili ? "bg-acik-zemin text-acik-metin" : engellendi ? "bg-savunma-acik text-savunma" : "bg-zayif-zemin text-zayif-metin")}>
          {sira}
        </span>
        <div className="min-w-0 flex-1">
          <div className="font-semibold">{ad}</div>
          <div className="text-[13px] text-ikincil">{faz?.alt ?? bos!.alt}</div>
        </div>
        {faz ? (
          <Rozet className={basarili ? "bg-acik-zemin text-acik-metin" : engellendi ? "bg-savunma-acik text-savunma" : "bg-zayif-zemin text-zayif-metin"}>
            {faz.sonuc}
          </Rozet>
        ) : <Rozet className="bg-zemin font-normal text-soluk">bekliyor</Rozet>}
      </div>
      {faz && (
        <div className="flex flex-col">
          <Satir etiket="WAF modu"><span className="font-mono text-[13px]">{faz.waf_modu ?? "?"}</span></Satir>
          <Satir etiket="Saldırı isteği">
            <span className={birlestir("rakam font-semibold", basarili ? "text-acik-metin" : engellendi ? "text-savunma" : "")}>
              HTTP {faz.saldiri_http ?? "?"}
            </span>
          </Satir>
          <Satir etiket="Kontrol isteği (yanlış şifre)">
            <span className="rakam">HTTP {faz.kontrol_http ?? "?"}</span>
            {faz.kontrol_http === 401 && <span className="ml-1.5 text-[13px] text-ikincil">uygulamaya ulaştı</span>}
          </Satir>
          <Satir etiket="IDS alarmı (ön / arka bacak)">
            {faz.ids ? <span className="rakam">{faz.ids.on} / {faz.ids.arka}</span> : <span className="text-soluk">okunamadı</span>}
          </Satir>
          {faz.oturum ? (
            <div className="mt-2 flex flex-col gap-1 rounded-xl bg-acik-zemin px-4 py-3 text-sm text-acik-metin">
              <span className="font-semibold">Şifre bilinmeden alınan oturum</span>
              <span>{faz.oturum.email ?? "?"} · rol: <strong>{faz.oturum.rol ?? "?"}</strong></span>
              {faz.oturum.token_kisa && <span className="font-mono text-xs break-all opacity-80">token {faz.oturum.token_kisa}</span>}
            </div>
          ) : engellendi ? (
            <div className="mt-2 rounded-xl bg-savunma-acik px-4 py-3 text-sm text-savunma">
              İstek WAF'ta durdu, uygulamaya ulaşmadı. Oturum alınamadı.
            </div>
          ) : null}
        </div>
      )}
    </Kart>
  );
}

function Sonuc({ s }: { s: SomuruSonucu }) {
  const [ayrinti, setAyrinti] = useState(false);
  const faz = (id: SomuruFazi["id"]) => s.fazlar.find((f) => f.id === id);
  return (
    <>
      {s.waf_geri_alinamadi && (
        <p role="alert" className="m-0 rounded-2xl bg-acik-zemin px-5 py-3.5 font-medium text-acik-metin">
          WAF engelleme moduna geri alınamadı (son mod: {s.son_waf_modu ?? "bilinmiyor"}); lab şu an savunmasız olabilir.
          Düzeltmek için: <code className="font-mono text-[13px]">docker restart waf-nginx</code>, ardından{" "}
          <code className="font-mono text-[13px]">docker restart lab-suricata</code>.
        </p>
      )}
      <div className={birlestir("flex flex-wrap items-center gap-x-3 gap-y-1 rounded-2xl px-5 py-3.5",
        s.ok ? "bg-savunma-acik text-savunma" : "bg-zayif-zemin text-zayif-metin")}>
        <span aria-hidden className="font-semibold">{s.ok ? "✓" : "!"}</span>
        <span className="font-semibold">{s.mesaj || (s.ok ? "Gösterim beklendiği gibi sonuçlandı." : "Gösterim beklenen sonucu vermedi.")}</span>
        <span className="ml-auto text-[13px] opacity-80">
          {[zamanYaz(s.zaman), s.sure_sn != null && `${Math.round(s.sure_sn)} sn`].filter(Boolean).join(" · ")}
        </span>
      </div>
      <div className="grid grid-cols-[repeat(auto-fit,minmax(360px,1fr))] gap-4">
        <FazKarti faz={faz("savunmasiz")} sira={1} bos={{ ad: "Savunmasız", alt: "çalışmadı" }} />
        <FazKarti faz={faz("savunmali")} sira={2} bos={{ ad: "Savunmalı", alt: "çalışmadı" }} />
      </div>
      {s.kontroller.length > 0 && (
        <div className="flex flex-col">
          <h3 className="m-0 mb-1 text-base font-semibold">Doğrulamalar</h3>
          {s.kontroller.map((k) => (
            <div key={k.ad} className="flex items-center gap-3 border-t border-cizgi-acik py-2 text-sm">
              <span aria-hidden className={birlestir("grid size-[22px] flex-none place-items-center rounded-full text-xs font-semibold", KONTROL_IKON[k.durum][0])}>
                {KONTROL_IKON[k.durum][1]}
              </span>
              <span className="min-w-0 flex-1">{k.ad}{k.durum === "uyari" && <span className="text-ikincil"> (zorunlu değil)</span>}</span>
              {k.detay && <span className="flex-none text-[13px] text-ikincil">{k.detay}</span>}
            </div>
          ))}
        </div>
      )}
      {s.cikti && (
        <>
          <button type="button" className="self-start text-sm font-medium text-vurgu hover:text-vurgu-koyu" onClick={() => setAyrinti(!ayrinti)}>
            {ayrinti ? "Betik çıktısını gizle" : "Betik çıktısı"}
          </button>
          {ayrinti && <pre className="m-0 max-h-72 overflow-auto rounded-xl bg-zemin px-3.5 py-2.5 font-mono text-xs whitespace-pre-wrap text-ikincil">{s.cikti}</pre>}
        </>
      )}
    </>
  );
}

/** labHazir: ortam durumu; testSuruyor: savunma testi çalışıyorsa gösterim başlatılmaz (ikisi aynı lab'a istek gönderir). */
export default function CanliSomuru({ labHazir, testSuruyor }: { labHazir: boolean | undefined; testSuruyor: boolean }) {
  const { veri, hata: yuklemeHatasi, yenile } = useApi<Somuru>("/api/savunma/somuru");
  const [hata, setHata] = useKalici<string | null>("savunma.somuru.hata", null);
  const [, setSuruyor] = useKalici<boolean>("savunma.somuru.suruyor", false);
  const [is_, setIs] = useIs(veri?.calisma ?? null, () => yenile());
  const calisiyor = is_?.durum === "calisiyor";
  useEffect(() => { setSuruyor(calisiyor); }, [calisiyor]);   // eslint-disable-line react-hooks/exhaustive-deps

  const baslat = async () => {
    setHata(null);
    try {
      const { is: anahtar } = await gonder<{ is: string }>("/api/savunma/somuru/calistir");
      const r = await fetch(`/api/isler/${encodeURIComponent(anahtar)}`);
      if (r.ok) { const j: IsDurumu | null = await r.json(); if (j) setIs(j); }
    } catch (e) { setHata((e as Error).message); }
  };

  const z = veri?.zafiyet;
  const pasif = calisiyor || testSuruyor || labHazir === false;
  return (
    <Kart aria-label="Canlı sömürü gösterimi" className="flex flex-col gap-5 rounded-3xl px-9 py-8">
      <div className="flex flex-wrap items-start gap-x-8 gap-y-4">
        <div className="flex min-w-0 flex-[1_1_520px] flex-col gap-1.5">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="m-0 text-xl font-semibold">Canlı sömürü gösterimi</h2>
            {z && <Rozet className="bg-cizgi-acik text-kesik-metin">{z.id}</Rozet>}
          </div>
          <p className="m-0 text-[15px] text-ikincil">
            Tek bir zafiyeti lab'da gerçekten sömürüyoruz. WAF birkaç saniye gözlem moduna alınır ve saldırı uygulamaya ulaşır; ardından
            engelleme moduna döner ve aynı saldırı tekrar gönderilir. Hedef yalnızca kendi lab'ımız.
          </p>
        </div>
        <button type="button" onClick={baslat} disabled={pasif}
          className="rounded-xl bg-vurgu px-5 py-3 font-semibold text-white hover:bg-vurgu-koyu disabled:opacity-60 disabled:hover:bg-vurgu">
          {calisiyor ? "Çalışıyor…" : veri?.sonuc ? "Yeniden çalıştır" : "Sömürüyü çalıştır"}
        </button>
      </div>

      {z && (
        <dl className="m-0 grid grid-cols-[repeat(auto-fit,minmax(220px,1fr))] gap-3">
          {([["Zafiyet", z.ad], ["Yük", z.yuk], ["Alan", z.alan], ["Savunma", z.savunma]] as const).map(([e, d]) => (
            <div key={e} className="rounded-2xl bg-zemin px-5 py-3.5">
              <dt className="text-[13px] text-ikincil">{e}</dt>
              <dd className={birlestir("m-0 mt-0.5 text-sm font-medium", e === "Yük" && "font-mono")}>{d}</dd>
            </div>
          ))}
        </dl>
      )}

      {labHazir === false && !calisiyor && (
        <p className="m-0 text-sm text-ikincil">Lab ortamı kapalı; gösterim canlı hedef gerektirir. Analizler sekmesinden ortamı başlatın.{veri?.sonuc && " Son sonuç aşağıda."}</p>
      )}
      {testSuruyor && <p className="m-0 text-sm text-ikincil">Savunma testi çalışıyor; gösterim test bitince başlatılabilir.</p>}
      {hata && <p role="alert" className="m-0 rounded-xl bg-zayif-zemin px-4 py-2.5 text-sm text-zayif-metin">{hata}</p>}
      {yuklemeHatasi && <p className="m-0 text-sm text-acik-metin">Gösterim durumu alınamadı: {yuklemeHatasi}</p>}
      {is_ && (calisiyor || is_.durum === "hata") && (
        <IsIzleyici iptal={false} gunluk={is_.durum === "hata"}
          is_={{ ...is_, ilerleme: is_.ilerleme ?? Math.min(0.95, is_.sure_sn / 20) }} />
      )}
      {is_?.durum === "hata" && (
        <p className="m-0 text-sm text-zayif-metin">
          Son çalıştırma yarıda kaldı; WAF'ın engelleme modunda olduğundan emin olmak için savunma testini çalıştırın
          ya da <code className="font-mono text-[13px]">docker restart waf-nginx</code>.{veri?.sonuc && " Aşağıdaki, önceki başarılı gösterimin sonucu."}
        </p>
      )}

      {veri?.sonuc ? <Sonuc s={veri.sonuc} /> : veri && !calisiyor && (
        <div className="grid grid-cols-[repeat(auto-fit,minmax(360px,1fr))] gap-4">
          <FazKarti sira={1} bos={{ ad: "Savunmasız", alt: "WAF gözlem modunda: saldırı uygulamaya ulaşır" }} />
          <FazKarti sira={2} bos={{ ad: "Savunmalı", alt: "WAF engelleme modunda: aynı saldırı 403 almalı" }} />
        </div>
      )}

      <p className="m-0 text-[13px] text-ikincil">
        Gösterimi savunma testinden önce çalıştırın: test sonunda hız sınırı denendiği için ~2 dakika giriş istekleri 429 alır ve gösterim WAF'a dokunmadan durur.
        Gösterim nerede durursa dursun WAF engelleme moduna geri alınır.
      </p>
    </Kart>
  );
}
