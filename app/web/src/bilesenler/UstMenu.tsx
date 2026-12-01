import { useEffect } from "react";
import { NavLink } from "react-router-dom";
import { useApi, type Ortam } from "../api";
import { birlestir } from "./ortak";

const SEKMELER = [
  { yol: "/", ad: "Genel bakış" },
  { yol: "/yollar", ad: "Saldırı yolları" },
  { yol: "/zafiyetler", ad: "Zafiyetler" },
  { yol: "/savunma", ad: "Savunma" },
  { yol: "/plan", ad: "Önlem planı" },
  { yol: "/analizler", ad: "Analizler" },
];

export default function UstMenu() {
  const { veri, yenile } = useApi<Ortam>("/api/ortam");
  useEffect(() => { const t = setInterval(yenile, 30000); return () => clearInterval(t); }, []);   // eslint-disable-line react-hooks/exhaustive-deps
  const durum = !veri ? "Ortam denetleniyor…"
    : veri.lab_hazir ? (veri.ai_hazir ? "Lab hazır · AI açık" : "Lab hazır · AI kapalı")
    : "Lab kapalı · referans sonuçlar";
  return (
    <header className="border-b border-cizgi bg-yuzey">
      <nav aria-label="Ana menü" className="mx-auto flex max-w-[1360px] flex-wrap items-center gap-x-8 gap-y-2 px-10 py-[18px]">
        <NavLink to="/" className="mr-4 flex items-center gap-2.5 text-[17px] font-semibold text-metin hover:text-metin">
          <span aria-hidden className="grid size-[30px] place-items-center rounded-[9px] bg-vurgu text-[13px] text-white">RM</span>
          ResidualMap
        </NavLink>
        {SEKMELER.map((s) => (
          <NavLink key={s.yol} to={s.yol} end={s.yol === "/"}
            className={({ isActive }) => birlestir("border-b-2 py-1.5",
              isActive ? "border-vurgu font-semibold text-metin hover:text-metin" : "border-transparent text-ikincil hover:text-metin")}>
            {s.ad}
          </NavLink>
        ))}
        <NavLink to="/ai-izi" className={({ isActive }) => birlestir("ml-auto flex items-center gap-1.5 text-[13px]", isActive ? "font-semibold text-metin" : "text-ikincil hover:text-metin")}>
          <span className="rounded-full bg-[#ece9fd] px-1.5 text-[11px] font-semibold text-[#4b3fc0]">AI</span>AI izi
        </NavLink>
        <NavLink to="/analizler" className="flex items-center gap-2 text-[13px] text-ikincil hover:text-metin">
          <span aria-hidden className={birlestir("size-2 rounded-full", veri?.lab_hazir ? "bg-[#12b76a]" : "bg-soluk")} />
          {durum}
        </NavLink>
      </nav>
    </header>
  );
}
