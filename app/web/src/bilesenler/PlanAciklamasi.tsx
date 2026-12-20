import { useEffect, useState } from "react";
import { gonder, useApi, type IsDurumu, type Ortam } from "../api";
import { useAnaliz } from "../analiz";
import IsIzleyici, { useIs } from "./IsIzleyici";
import { Kart } from "./ortak";

type Sonuc = { metin: string; uyari: number[]; veri: unknown; model: string };

/** Seçilen kısıtlı planı yerel modelle Türkçe açıklar. Sayılar motordan gelir; model yalnızca anlatır. */
export default function PlanAciklamasi({ kesintisiz, butceSira }: { kesintisiz: boolean; butceSira: number }) {
  const { analiz } = useAnaliz();
  const ortam = useApi<Ortam>("/api/ortam").veri;
  const [acilis] = useState(() => Date.now());      // her açılışta sunucuya sor (önbelleğe alınmasın)
  const adres = `/api/plan/aciklama?analiz=${encodeURIComponent(analiz)}&kesintisiz=${kesintisiz}&butce_sira=${butceSira}&t=${acilis}`;
  const onceki = useApi<IsDurumu | null>(adres);
  const [is_, setIs] = useIs(null);
  const [hata, setHata] = useState<string | null>(null);
  const [veriAcik, setVeriAcik] = useState(false);
  useEffect(() => { setIs(onceki.veri ?? null); setHata(null); }, [onceki.veri, adres]);   // eslint-disable-line react-hooks/exhaustive-deps

  const acikla = async () => {
    setHata(null);
    try { setIs(await gonder<IsDurumu>("/api/plan/aciklama", { analiz, kesintisiz, butce_sira: butceSira })); }
    catch (e) { setHata((e as Error).message); }
  };
  const sonuc = is_?.durum === "bitti" ? (is_.sonuc as Sonuc) : null;

  return (
    <Kart className="flex flex-col gap-3.5 px-8 py-6.5">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <h2 className="m-0 text-xl font-semibold">Planı yöneticiye anlat</h2>
        <span className="rounded-full bg-[#ece9fd] px-2 py-0.5 text-xs font-semibold text-[#4b3fc0]">AI</span>
        <button type="button" onClick={acikla} disabled={!ortam?.ai_hazir || is_?.durum === "calisiyor"}
          className="ml-auto rounded-xl border border-cizgi-koyu bg-yuzey px-4 py-2.5 font-medium hover:border-ikincil disabled:opacity-60">
          {sonuc ? "Yeniden açıkla" : "Planı AI ile açıkla"}
        </button>
      </div>
      <p className="m-0 text-sm text-ikincil">
        {ortam?.ai_hazir ? "Yerel model seçilen planı Türkçe anlatır (~15-30 sn). Model hesap yapmaz: bütün sayılar önlem motorundan verilir ve yazdığı her sayı denetlenir."
          : "Yerel AI kapalı. Analizler sekmesinden ortamı başlatınca kullanılabilir."}
      </p>
      {hata && <p role="alert" className="m-0 rounded-xl bg-zayif-zemin px-4 py-2.5 text-sm text-zayif-metin">{hata}</p>}
      {is_ && is_.durum !== "bitti" && <IsIzleyici is_={is_} />}
      {sonuc && (
        <div className="flex flex-col gap-2.5 rounded-2xl bg-[#f6f4ff] px-5.5 py-5">
          {sonuc.metin.split("\n").filter((p) => p.trim()).map((p, i) => <p key={i} className="m-0 text-[15px] leading-relaxed">{p}</p>)}
          <p className={`m-0 text-xs ${sonuc.uyari.length ? "text-zayif-metin" : "text-savunma"}`}>
            {sonuc.uyari.length ? `Sayı denetimi: metinde hesaplanan verilerde olmayan sayılar var (${sonuc.uyari.join(", ")}); dikkatle okuyun.`
              : "Sayı denetimi: metindeki bütün sayılar hesaplanan değerlerde var."} · {sonuc.model}
          </p>
          <button type="button" className="self-start text-xs font-medium text-vurgu" onClick={() => setVeriAcik(!veriAcik)}>
            {veriAcik ? "Modele verilen veriyi gizle" : "Modele verilen veri"}
          </button>
          {veriAcik && <pre className="m-0 max-h-72 overflow-auto rounded-xl bg-yuzey px-3.5 py-2.5 font-mono text-xs">{JSON.stringify(sonuc.veri, null, 1)}</pre>}
        </div>
      )}
    </Kart>
  );
}
