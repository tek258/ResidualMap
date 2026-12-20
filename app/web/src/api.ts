// Arka uçla konuşan tek yer: veri tipleri ve useApi. Ekranlar sayı hesaplamaz; ne gösterecekleri buradan gelir.
import { useEffect, useState } from "react";

export type Durum = "acik" | "zayifladi" | "kesildi";
export type Mod = "once" | "bugun" | "plan";
export type DurumlarModa = Record<Mod, Durum>;

export interface Onlem {
  id: string; ad: string; tur: string; efor_saat: number; zorluk: "Kolay" | "Orta" | "Zor";
  kesinti: "var" | "dusuk" | "yok"; kesinti_ad: string; zafiyetler: string[]; gerekce: string;
  tek_basina_dusus: number; tek_basina_zayiflatan: number; otomatik: boolean;
}

export interface Yol {
  id: number; giris: string; hedef: string; zafiyetler: { id: string; ad: string }[];
  risk_once: number | null; risk_bugun: number | null; durum: DurumlarModa; kontroller: string[];
}

export interface Ozet {
  zafiyet: number; yol: number; varlik: number; kaynak_sayisi: number; risksiz_yol: number; acik_bagimlilik: number; durum: Record<Durum, number>;
  zafiyet_riski: { once: number; sonra: number; azalma_yuzde: number };
  yol_riski: number; kesilenler_testle: boolean;
  kod_plani: { onlem: number; yol_riski: number; azalma_yuzde: number; test_yol_riski: number; test_kesildi: number };
  en_fazla: { onlem: number; yol_riski: number; acik: number; zayifladi: number; kesildi: number; tam_kapanmayan: number };
  hedefler: { ad: string; risk: number; acik: number; zayifladi: number; kesildi: number }[];
  onlemler: Onlem[]; acik_yollar: Yol[];
}

export interface Grafik {
  genislik: number; yukseklik: number;
  dugumler: { id: string; tur: "giris" | "zafiyet" | "hedef"; ad: string; x: number; y: number; w: number; durum?: DurumlarModa }[];
  kenarlar: { d: string; durum: DurumlarModa; dugumler: string[] }[];
  yollar: { giris: string; hedef: string; giris_id: string; hedef_id: string; zafiyetler: string[]; durum: DurumlarModa; risk: number | null }[];
}

export interface ZafiyetDogrulama {
  tur: string; konum: string; uc_nokta: string; zincir?: string | null; erisilebilirlik?: string | null;
  kod_aciklama: string; savunma_aciklama: string; kurallar: string[]; kanit_dosyasi: string; dayanak: string;
  giris?: { nokta: string; rota: string; kanit: string; oturum: boolean } | null;
  tetikleyen_yol?: string | null; carpan?: number | null;
  hedef_kaniti?: { hedef: string; gerekce: string; cia: string } | null;
  savunma_testi?: { grup: string; toplam: number; beklenmeyen: number; ozet: string[]; kaynak: string } | null;
}

export interface Zafiyet {
  id: string; ad: string; tam_ad: string; kaynak: string; cwe: string; cve: string | null;
  cvss: number | null; ai: number | null; ai_sinif: string | null; ai_gerekce: string | null;
  durum: DurumlarModa; yol: number; emin_degil: boolean; yeni: boolean; ai_kaynak: string | null; kanit: string;
  notlar?: string; kontrol_kaniti?: string; dogrulama?: ZafiyetDogrulama | null;
  nasil: string; kazanim: string; neden: { hedef: string; metin: string; zincir: boolean }[]; durdur: string;
}

export interface SavunmaTesti { ad: string; tur: "saldiri" | "sinir" | "kontrol" | "dogrulama"; sonuc: string; beklenmeyen: boolean }
export interface Savunma {
  canli_sonuc: boolean; calisma: { durum: "bos" | "calisiyor" | "bitti" | "hata"; baslangic: number | null; mesaj: string };
  kaynak: string; toplam: number; engellenen: number; normal: number; dogrulanan: number; beklenmeyen: number;
  kategoriler: { id: string; ad: string; alt: string; gruplar: { ad: string; alt: string; testler: SavunmaTesti[] }[] }[];
}

export interface SomuruFazi {
  id: "savunmasiz" | "savunmali"; ad: string; alt: string; waf_modu: string | null;
  saldiri_http: number | null; kontrol_http: number | null; sonuc: string;
  oturum: { email: string | null; rol: string | null; token_kisa: string | null } | null;
  ids: { on: number; arka: number; imzalar: string[] } | null;
}
export interface SomuruSonucu {
  ok: boolean; mesaj: string; zaman: string | null; sure_sn: number | null; hedef: string | null;
  ilk_waf_modu: string | null; son_waf_modu: string | null; waf_geri_alinamadi: boolean;
  fazlar: SomuruFazi[]; kontroller: { ad: string; durum: "ok" | "hata" | "uyari"; detay: string }[]; cikti: string;
}
export interface Somuru {
  zafiyet: { id: string; ad: string; yuk: string; alan: string; savunma: string; challenge: string };
  sonuc: SomuruSonucu | null; calisma: IsDurumu | null;
}

export interface PlanAdimi { onlem: string; yol_riski: number; acik: number; zayifladi: number; kesildi: number }
export interface SavunmaKatmani {
  id: string; ad: string; aciklama: string; yol_katki: number; zafiyet_katki: number; zafiyet_sayisi: number; zafiyetler: string[];
}
export interface OnlemGrubu {
  id: string; ad: string; alt: string; onlemler: string[]; efor_saat: number;
  yol_riski_dusus: number; test_yol_riski_dusus: number; test_kesilen_yol: number;
}
export interface KodButcePlani {
  butce_saat: number | null; efor_saat: number; onlem_sayisi: number;
  yol_riski: number; zafiyet_riski: number; azalma_yuzde: number; toplam_azalma_yuzde: number;
  acik: number; zayifladi: number; kesildi: number;
  test_sonrasi: {
    yol_riski: number; zafiyet_riski: number; azalma_yuzde: number; toplam_azalma_yuzde: number;
    acik: number; zayifladi: number; kesildi: number;
  };
  gruplar: OnlemGrubu[];
  adimlar: PlanAdimi[];
}
export interface Plan {
  baslangic: { yol_riski: number; zafiyet_riski: number; toplam_yol: number; acik: number; zayifladi: number; kesildi: number };
  taban_yol_riski: number; taban_acik: number;
  savunma: {
    id: "savunma"; ad: string; alt: string; yol_riski: number; zafiyet_riski: number;
    azalma_yuzde: number; zafiyet_azalma_yuzde: number; acik: number; zayifladi: number; kesildi: number;
    katmanlar: SavunmaKatmani[];
  };
  kod: KodButcePlani & {
    id: "kod"; ad: string; alt: string; yontem: "kesin" | "açgözlü";
    butceler: KodButcePlani[];
  };
  onlemler: Record<string, Onlem>;
}

export interface Ortam {
  bilesenler: { id: string; ad: string; ok: boolean; mesaj: string }[];
  lab_hazir: boolean; ai_hazir: boolean; pano_url: string;
  hedef: { ad: string; aciklama: string; adres: string; imaj: string };
}

export interface Analiz { id: string; ad: string; aciklama: string; tarih: string | null; zafiyet: number | null; yol: number | null; acilabilir: boolean; son_adim?: string }

export interface IsDurumu {
  anahtar: string; baslik: string; durum: "calisiyor" | "bitti" | "hata" | "iptal"; ilerleme: number | null;
  mesaj: string; sure_sn: number; gunluk: string[]; hata: string; sonuc: unknown;
}

export interface AnalizDurumu {
  id: string; olusturma: string; ornek_veri: boolean;
  tarama: Record<string, { ad: string; yontem: string; ok: boolean; mesaj: string; ozet: Record<string, number> }>;
  ham_veri: string[]; bulgular: { secim?: string; kayit: number; envanterden: number; yeni: number } | null;
  grafik: { zafiyet: number; kenar: number; yol: number } | null;
  envanter_var: boolean; grafik_var: boolean;
  ai: { hazir: boolean; mesaj: string; model: string };
  isler: Record<"tarama" | "baglanti" | "skorla", IsDurumu | null>;
}

export interface BulguOzeti {
  aday: number; kaynaklar: Record<string, { ad: string; aday: number; kural: number }>;
  kural: { toplam: number; envanterde: number; yeni: number };
  envanter: { toplam: number; bulunan: number; bulunamayan: number; kaynagi_yok: number };
}

export interface Baglanti {
  dagilim: Record<string, number>;
  secenekler?: { hedefler: Record<string, string>; girisler: string[]; yetkinlikler: string[] };
  yeniler: {
    id: string; ad: string; cwe: string; hedef: string | null; hedef_id?: string;
    entry_point?: string; requires_capability?: string; grants_capability?: string;
    kaynak: string | null; gerekce: string;
  }[];
}

const onbellek = new Map<string, unknown>();

/** GET isteği. Aynı adres yeniden istenince önceki yanıt anında gösterilir, güncel hali arka planda gelir. */
export function useApi<T>(adres: string | null): { veri: T | null; hata: string | null; yenile: () => void } {
  const [veri, setVeri] = useState<T | null>(() => (adres ? (onbellek.get(adres) as T) ?? null : null));
  const [hata, setHata] = useState<string | null>(null);
  const [surum, setSurum] = useState(0);
  useEffect(() => {
    let iptal = false;
    if (!adres) { setVeri(null); return; }
    // Eldeki veri hemen gösterilir, güncel hali arka planda çekilir (sayfaya dönüldüğünde eski kalmasın)
    if (surum === 0 && onbellek.has(adres)) setVeri(onbellek.get(adres) as T);
    else if (surum === 0) setVeri(null);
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

/** POST/PUT isteği. Hata varsa sunucunun mesajını fırlatır. */
export async function gonder<T = unknown>(adres: string, govde?: unknown, yontem: "POST" | "PUT" = "POST"): Promise<T> {
  const r = await fetch(adres, { method: yontem, headers: { "Content-Type": "application/json" },
    body: govde === undefined ? undefined : JSON.stringify(govde) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.detail ?? `HTTP ${r.status}`);
  return j as T;
}
