import { useEffect, useState } from "react";
import { gonder, type IsDurumu } from "../api";
import { birlestir } from "./ortak";

/** Arka plan işini izler: sürerken 1.5 sn'de bir durumu sorar, bitince bitti() çağrılır. */
export function useIs(baslangic: IsDurumu | null, bitti?: (i: IsDurumu) => void) {
  const [is_, setIs] = useState<IsDurumu | null>(baslangic);
  useEffect(() => { if (baslangic) setIs(baslangic); }, [baslangic?.anahtar, baslangic?.durum]);  // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!is_ || is_.durum !== "calisiyor") return;
    const t = setTimeout(async () => {
      const r = await fetch(`/api/isler/${encodeURIComponent(is_.anahtar)}`);
      if (!r.ok) return;
      const j: IsDurumu | null = await r.json();
      if (!j) return;           // sunucu yeniden başlatıldıysa iş artık yok
      setIs(j);
      if (j.durum !== "calisiyor") bitti?.(j);
    }, 1500);
    return () => clearTimeout(t);
  }, [is_]);   // eslint-disable-line react-hooks/exhaustive-deps
  return [is_, setIs] as const;
}

/** iptal=false: yarıda kesilmemesi gereken işler için (ör. WAF modunu geri alan canlı sömürü) iptal düğmesi gösterilmez. */
export default function IsIzleyici({ is_, gunluk = false, iptal = true }: { is_: IsDurumu; gunluk?: boolean; iptal?: boolean }) {
  const suruyor = is_.durum === "calisiyor";
  const oran = is_.ilerleme ?? Math.min(0.95, is_.sure_sn / 120);
  return (
    <div className="flex flex-col gap-2.5 rounded-2xl bg-zemin px-5 py-4" aria-live="polite">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
        <span className="font-semibold">{is_.baslik}</span>
        <span className="text-ikincil">
          {suruyor ? `${is_.mesaj} · ${Math.round(is_.sure_sn)} sn` : is_.durum === "bitti" ? `Bitti · ${Math.round(is_.sure_sn)} sn`
            : is_.durum === "iptal" ? "İptal edildi" : `Hata: ${is_.hata}`}
        </span>
        {suruyor && iptal && (
          <button type="button" className="ml-auto text-sm font-medium text-acik-metin" onClick={() => gonder(`/api/isler/${encodeURIComponent(is_.anahtar)}/iptal`)}>
            İptal et
          </button>
        )}
      </div>
      <div aria-hidden className="h-2 overflow-hidden rounded-full bg-cizgi-acik">
        <div className={birlestir("h-full rounded-full transition-all", is_.durum === "hata" ? "bg-acik" : suruyor ? "bg-vurgu" : "bg-savunma")}
          style={{ width: `${Math.round((suruyor ? oran : 1) * 100)}%` }} />
      </div>
      {suruyor && <p className="m-0 text-xs text-ikincil">Arka planda çalışıyor; başka sekmelere geçebilirsiniz.</p>}
      {gunluk && is_.gunluk.length > 0 && (
        <pre className="m-0 max-h-48 overflow-auto rounded-xl bg-yuzey px-3.5 py-2.5 font-mono text-xs whitespace-pre-wrap text-ikincil">{is_.gunluk.join("\n")}</pre>
      )}
    </div>
  );
}
