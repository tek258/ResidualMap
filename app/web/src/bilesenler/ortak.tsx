// Ekranların ortak parçaları. Görünüm buradan değişir; ekranlar bu parçaları birleştirir.
import type { ReactNode } from "react";
import type { Durum } from "../api";

export const DURUM_AD: Record<Durum, string> = { acik: "Açık", zayifladi: "Zayıfladı", kesildi: "Kesildi" };
export const DURUM_NOKTA: Record<Durum, string> = { acik: "bg-acik", zayifladi: "bg-zayif", kesildi: "bg-kesik" };
export const DURUM_ROZET: Record<Durum, string> = {
  acik: "bg-acik-zemin text-acik-metin",
  zayifladi: "bg-zayif-zemin text-zayif-metin",
  kesildi: "bg-cizgi-acik text-kesik-metin",
};
export const DURUM_CIZGI: Record<Durum, string> = { acik: "#D92D20", zayifladi: "#F5A524", kesildi: "#B8BECC" };

const birlestir = (...s: (string | false | undefined)[]) => s.filter(Boolean).join(" ");

export function Kart({ children, className, as: Etiket = "section", ...p }:
  { children: ReactNode; className?: string; as?: "section" | "div" | "aside"; "aria-label"?: string }) {
  return <Etiket className={birlestir("rounded-kart border border-cizgi bg-yuzey", className)} {...p}>{children}</Etiket>;
}

export function SayfaBasligi({ baslik, aciklama, sag }: { baslik: string; aciklama: ReactNode; sag?: ReactNode }) {
  return (
    <header className="flex flex-wrap items-end justify-between gap-x-8 gap-y-4">
      <div className="flex max-w-3xl flex-col gap-2.5">
        <h1 className="m-0 text-4xl leading-tight font-semibold tracking-tight">{baslik}</h1>
        <p className="m-0 text-[17px] text-ikincil">{aciklama}</p>
      </div>
      {sag}
    </header>
  );
}

export function Metrik({ etiket, deger, alt, tur = "duz", children }:
  { etiket: string; deger: ReactNode; alt?: ReactNode; tur?: "duz" | "vurgu" | "savunma" | "gri"; children?: ReactNode }) {
  const renk = {
    duz: "bg-yuzey border border-cizgi rounded-kart px-6 py-6",
    gri: "bg-zemin rounded-2xl px-5 py-4",
    vurgu: "bg-vurgu-acik border border-vurgu-cizgi rounded-kart px-6 py-6 text-vurgu-koyu",
    savunma: "bg-savunma-acik rounded-2xl px-5 py-4 text-savunma",
  }[tur];
  const etiketRenk = tur === "duz" || tur === "gri" ? "text-ikincil" : "";
  return (
    <div className={renk}>
      <div className={birlestir("text-sm", etiketRenk)}>{etiket}</div>
      <div className={birlestir("rakam mt-1 font-semibold", tur === "gri" || tur === "savunma" ? "text-[28px]" : "text-[34px]")}>{deger}</div>
      {alt && <div className={birlestir("mt-2 text-[13px]", etiketRenk)}>{alt}</div>}
      {children}
    </div>
  );
}

export function Rozet({ children, className }: { children: ReactNode; className: string }) {
  return <span className={birlestir("inline-block rounded-full px-2.5 py-0.5 text-xs font-semibold whitespace-nowrap", className)}>{children}</span>;
}

export function Nokta({ durum, boyut = 8 }: { durum: Durum; boyut?: number }) {
  return <span aria-hidden className={birlestir("inline-block flex-none rounded-full", DURUM_NOKTA[durum])} style={{ width: boyut, height: boyut }} />;
}

/** Hap şeklinde seçim düğmeleri (filtreler). */
export function Haplar<K extends string>({ secenekler, secili, sec, etiket }:
  { secenekler: { k: K; ad: string; sayi?: number }[]; secili: K; sec: (k: K) => void; etiket: string }) {
  return (
    <div role="group" aria-label={etiket} className="flex flex-wrap gap-2">
      {secenekler.map((s) => (
        <button key={s.k} type="button" aria-pressed={s.k === secili} onClick={() => sec(s.k)}
          className={birlestir("rounded-full border px-4 py-2 text-sm font-medium",
            s.k === secili ? "border-metin bg-metin text-white" : "border-cizgi-koyu bg-yuzey text-metin hover:border-ikincil")}>
          {s.ad}{s.sayi !== undefined && <span className="ml-1.5 opacity-75">{s.sayi}</span>}
        </button>
      ))}
    </div>
  );
}

/** Gri zemin üzerinde parçalı seçici (Liste | Grafik, sıralama). */
export function Secici<K extends string>({ secenekler, secili, sec, etiket }:
  { secenekler: { k: K; ad: string }[]; secili: K; sec: (k: K) => void; etiket: string }) {
  return (
    <div role="group" aria-label={etiket} className="flex rounded-xl bg-[#edeff5] p-1">
      {secenekler.map((s) => (
        <button key={s.k} type="button" aria-pressed={s.k === secili} onClick={() => sec(s.k)}
          className={birlestir("rounded-[9px] px-4 py-2 text-sm", s.k === secili ? "bg-yuzey font-semibold text-metin shadow-sm" : "font-medium text-ikincil hover:text-metin")}>
          {s.ad}
        </button>
      ))}
    </div>
  );
}

export function Sayfalama({ sayfa, toplam, git, bilgi }: { sayfa: number; toplam: number; git: (n: number) => void; bilgi: string }) {
  const ok = (on: boolean) => birlestir("size-9 rounded-[10px] border border-cizgi-koyu bg-yuzey text-[15px]", on ? "text-metin" : "text-[#c2c7d3]");
  return (
    <nav aria-label="Sayfalar" className="mt-1.5 flex flex-wrap items-center gap-2 border-t border-cizgi-acik px-4 pt-3.5 pb-2.5">
      <span className="mr-auto text-[13px] text-ikincil">{bilgi}</span>
      <button type="button" aria-label="Önceki sayfa" disabled={sayfa === 0} className={ok(sayfa > 0)} onClick={() => git(sayfa - 1)}>←</button>
      {Array.from({ length: toplam }, (_, i) => (
        <button key={i} type="button" aria-label={`${i + 1}. sayfa`} aria-current={i === sayfa ? "page" : undefined} onClick={() => git(i)}
          className={birlestir("size-9 rounded-[10px] border text-sm font-semibold", i === sayfa ? "border-metin bg-metin text-white" : "border-cizgi-koyu bg-yuzey")}>
          {i + 1}
        </button>
      ))}
      <button type="button" aria-label="Sonraki sayfa" disabled={sayfa >= toplam - 1} className={ok(sayfa < toplam - 1)} onClick={() => git(sayfa + 1)}>→</button>
    </nav>
  );
}

/** Uzun listeleri sayfalara böler. Filtre değişince ilk sayfaya dönmek için `anahtar` verilir. */
export function sayfala<T>(liste: T[], sayfa: number, boy: number) {
  const toplam = Math.max(1, Math.ceil(liste.length / boy));
  const s = Math.min(sayfa, toplam - 1);
  const bas = s * boy;
  return { parca: liste.slice(bas, bas + boy), sayfa: s, toplam, bilgi: (birim: string) =>
    liste.length ? `${bas + 1}–${Math.min(bas + boy, liste.length)} / ${liste.length} ${birim}` : `Bu filtreye uyan ${birim} yok` };
}

export function Durumlu<T>({ veri, hata, children }: { veri: T | null; hata: string | null; children: (v: T) => ReactNode }) {
  if (hata) return <Kart className="p-8"><p className="m-0 text-acik-metin">Veri alınamadı: {hata}</p></Kart>;
  if (!veri) return <p className="text-ikincil" role="status">Yükleniyor…</p>;
  return <>{children(veri)}</>;
}

export function DurumCubugu({ acik, zayifladi, kesildi, kalinlik = 8 }: { acik: number; zayifladi: number; kesildi: number; kalinlik?: number }) {
  return (
    <div aria-hidden className="flex gap-0.5 overflow-hidden rounded-full bg-cizgi-acik" style={{ height: kalinlik }}>
      {acik > 0 && <span className="bg-acik" style={{ flex: acik }} />}
      {zayifladi > 0 && <span className="bg-zayif" style={{ flex: zayifladi }} />}
      {kesildi > 0 && <span className="bg-kesik" style={{ flex: kesildi }} />}
    </div>
  );
}

export function Lejant() {
  return (
    <div className="flex gap-5 text-[13px] text-ikincil">
      {(["acik", "zayifladi", "kesildi"] as Durum[]).map((d) => (
        <span key={d} className="flex items-center gap-1.5"><span aria-hidden className={birlestir("size-2.5 rounded-[3px]", DURUM_NOKTA[d])} />{DURUM_AD[d]}</span>
      ))}
    </div>
  );
}

export { birlestir };
