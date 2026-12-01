// Arka uçla konuşan tek yer: veri tipleri ve useApi. Ekranlar sayı hesaplamaz; ne gösterecekleri buradan gelir.
import { useEffect, useState } from "react";

export type Durum = "acik" | "zayifladi" | "kesildi";
export type Mod = "once" | "bugun" | "plan";
export type DurumlarModa = Record<Mod, Durum>;

export interface Onlem {
  id: string; ad: string; tur: string; efor_saat: number; zorluk: "Kolay" | "Orta" | "Zor";
  kesinti: "var" | "dusuk" | "yok"; kesinti_ad: string; zafiyetler: string[]; gerekce: string;
  tek_basina_dusus: number; tek_basina_zayiflatan: number;
}

export interface Yol {
  id: number; giris: string; hedef: string; zafiyetler: { id: string; ad: string }[];
  risk_once: number; risk_bugun: number; durum: DurumlarModa; kontroller: string[];
}

export interface Ozet {
  zafiyet: number; yol: number; varlik: number; durum: Record<Durum, number>;
  zafiyet_riski: { once: number; sonra: number; azalma_yuzde: number };
  yol_riski: number; kesilenler_testle: boolean;
  plan30: { onlem: number; yol_riski: number; azalma_yuzde: number };
  hedefler: { ad: string; risk: number; acik: number; zayifladi: number; kesildi: number }[];
  onlemler: Onlem[]; acik_yollar: Yol[];
}

export interface Grafik {
  genislik: number; yukseklik: number;
  dugumler: { id: string; tur: "giris" | "zafiyet" | "hedef"; ad: string; x: number; y: number; w: number; durum?: DurumlarModa }[];
  kenarlar: { d: string; durum: DurumlarModa; dugumler: string[] }[];
  yollar: { giris: string; hedef: string; giris_id: string; hedef_id: string; zafiyetler: string[]; durum: DurumlarModa; risk: number }[];
}

export interface Zafiyet {
  id: string; ad: string; tam_ad: string; kaynak: string; cwe: string; cve: string | null;
  cvss: number | null; ai: number | null; ai_sinif: string | null; ai_gerekce: string | null;
  durum: DurumlarModa; yol: number; emin_degil: boolean; kanit: string;
  nasil: string; kazanim: string; neden: { hedef: string; metin: string; zincir: boolean }[]; durdur: string;
}

export interface SavunmaTesti { ad: string; tur: "saldiri" | "sinir" | "kontrol" | "dogrulama"; sonuc: string; beklenmeyen: boolean }
export interface Savunma {
  canli_sonuc: boolean; calisma: { durum: "bos" | "calisiyor" | "bitti" | "hata"; baslangic: number | null; mesaj: string };
  kaynak: string; toplam: number; engellenen: number; normal: number; dogrulanan: number; beklenmeyen: number;
  kategoriler: { id: string; ad: string; alt: string; gruplar: { ad: string; alt: string; testler: SavunmaTesti[] }[] }[];
}

export interface PlanAdimi { onlem: string; yol_riski: number; acik: number; zayifladi: number; kesildi: number }
export interface Plan {
  taban_yol_riski: number; taban_acik: number; en_fazla_yuzde: number;
  planlar: ({ hedef: number | null; ulasilabilir: false } | {
    hedef: number | null; ulasilabilir: true; efor_saat: number; yol_riski: number; azalma_yuzde: number; adimlar: PlanAdimi[];
  })[];
  onlemler: Record<string, Onlem>;
}

export interface Ortam {
  bilesenler: { id: string; ad: string; ok: boolean; mesaj: string }[];
  lab_hazir: boolean; ai_hazir: boolean; pano_url: string;
  hedef: { ad: string; aciklama: string; adres: string; imaj: string };
}

export interface Analiz { id: string; ad: string; aciklama: string; tarih: string | null; zafiyet: number | null; yol: number | null; acik: boolean }

const onbellek = new Map<string, unknown>();

/** GET isteği; aynı adres ikinci kez istenince önbellekten anında döner. `yenile` önbelleği atlar. */
export function useApi<T>(adres: string): { veri: T | null; hata: string | null; yenile: () => void } {
  const [veri, setVeri] = useState<T | null>(() => (onbellek.get(adres) as T) ?? null);
  const [hata, setHata] = useState<string | null>(null);
  const [surum, setSurum] = useState(0);
  useEffect(() => {
    let iptal = false;
    if (surum === 0 && onbellek.has(adres)) { setVeri(onbellek.get(adres) as T); return; }
    fetch(adres)
      .then(async (r) => {
        if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail ?? `HTTP ${r.status}`);
        return r.json();
      })
      .then((j) => { onbellek.set(adres, j); if (!iptal) { setVeri(j); setHata(null); } })
      .catch((e) => { if (!iptal) setHata(String(e.message ?? e)); });
    return () => { iptal = true; };
  }, [adres, surum]);
  return { veri, hata, yenile: () => setSurum((n) => n + 1) };
}

/** POST isteği. Hata varsa sunucunun mesajını fırlatır. */
export async function gonder<T = unknown>(adres: string): Promise<T> {
  const r = await fetch(adres, { method: "POST" });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.detail ?? `HTTP ${r.status}`);
  return j as T;
}
