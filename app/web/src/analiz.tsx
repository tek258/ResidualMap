// Açık analiz: bütün sonuç sekmeleri bu analizin verisini gösterir. Referans analiz ya da bir çalıştırma.
import { createContext, useContext, useState, type ReactNode } from "react";

export const REFERANS = "referans";
const ANAHTAR = "residualmap.acik_analiz";

const Baglam = createContext<{ analiz: string; sec: (id: string) => void }>({ analiz: REFERANS, sec: () => {} });

function oku() {
  try { return localStorage.getItem(ANAHTAR) || REFERANS; } catch { return REFERANS; }
}

export function AnalizSaglayici({ children }: { children: ReactNode }) {
  const [analiz, setAnaliz] = useState(oku);
  const sec = (id: string) => {
    setAnaliz(id);
    try { localStorage.setItem(ANAHTAR, id); } catch { /* tarayıcı depolamayı kapatmış olabilir */ }
  };
  return <Baglam.Provider value={{ analiz, sec }}>{children}</Baglam.Provider>;
}

export const useAnaliz = () => useContext(Baglam);

/** Sonuç uç noktasına açık analizi ekler: /api/ozet → /api/ozet?analiz=... */
export function useAnalizAdresi(adres: string) {
  const { analiz } = useAnaliz();
  return adres + (adres.includes("?") ? "&" : "?") + "analiz=" + encodeURIComponent(analiz);
}
