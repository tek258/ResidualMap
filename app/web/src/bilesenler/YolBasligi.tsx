import { useNavigate } from "react-router-dom";
import { SayfaBasligi, Secici } from "./ortak";

/** Saldırı yollarının liste ve grafik görünümlerinde ortak başlık. */
export default function YolBasligi({ gorunum, aciklama }: { gorunum: "liste" | "grafik"; aciklama: string }) {
  const git = useNavigate();
  return (
    <SayfaBasligi baslik="Saldırı yolları" aciklama={aciklama}
      sag={<Secici etiket="Görünüm" secili={gorunum} sec={(k) => git(k === "liste" ? "/yollar" : "/yollar/grafik")}
        secenekler={[{ k: "liste", ad: "Liste" }, { k: "grafik", ad: "Grafik" }]} />} />
  );
}
