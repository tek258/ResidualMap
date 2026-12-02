// Sayfa değişince kaybolmaması gereken ekran durumu: seçimler, filtreler, sayfa numarası, süren bir
// isteğin sonucu. Bileşen ekrandan kalksa da değer burada kalır; yazma işlemi bileşen yokken de
// yapılabilir (örneğin sayfadan çıkıldıktan sonra biten canlı skor). Sekme kapanana kadar sessionStorage'da tutulur.
import { useCallback, useSyncExternalStore } from "react";

const ONEK = "residualmap.ekran.";
const degerler = new Map<string, unknown>();
const dinleyiciler = new Set<() => void>();

function oku<T>(anahtar: string, varsayilan: T): T {
  if (degerler.has(anahtar)) return degerler.get(anahtar) as T;
  try {
    const ham = sessionStorage.getItem(ONEK + anahtar);
    if (ham !== null) { const v = JSON.parse(ham) as T; degerler.set(anahtar, v); return v; }
  } catch { /* depolama kapalı ya da bozuk değer */ }
  degerler.set(anahtar, varsayilan);       // aynı anahtar her okunuşta aynı nesneyi döndürsün
  return varsayilan;
}

export function yaz<T>(anahtar: string, deger: T) {
  degerler.set(anahtar, deger);
  // "sürüyor" bilgisi sayfa yenilenince geçerliliğini yitirir; yalnızca bellekte tutulur
  if (!anahtar.endsWith(".suruyor")) {
    try { sessionStorage.setItem(ONEK + anahtar, JSON.stringify(deger)); } catch { /* yok say */ }
  }
  dinleyiciler.forEach((d) => d());
}

function abone(d: () => void) { dinleyiciler.add(d); return () => { dinleyiciler.delete(d); }; }

/** useState gibi, ama değer sayfa değişince ve bileşen yeniden kurulunca korunur. */
export function useKalici<T>(anahtar: string, varsayilan: T): [T, (d: T | ((onceki: T) => T)) => void] {
  const deger = useSyncExternalStore(abone, () => oku(anahtar, varsayilan));
  const ayarla = useCallback((d: T | ((onceki: T) => T)) => {
    const yeni = typeof d === "function" ? (d as (o: T) => T)(oku(anahtar, varsayilan)) : d;
    yaz(anahtar, yeni);
  }, [anahtar]);   // eslint-disable-line react-hooks/exhaustive-deps
  return [deger, ayarla];
}
