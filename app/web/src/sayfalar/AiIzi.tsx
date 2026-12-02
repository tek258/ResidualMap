import { useState } from "react";
import { useApi } from "../api";
import { REFERANS, useAnaliz } from "../analiz";
import { Durumlu, Haplar, Kart, Metrik, SayfaBasligi, birlestir } from "../bilesenler/ortak";

interface Cagri {
  zaman: string; adim: string; islem: string; kayit: string; model: string; ok: boolean; sure_sn: number;
  gecersiz_deneme: number; yanit: Record<string, unknown> | null; hata: string; prompt: string; sinif?: string; sayi_uyarisi?: number[];
}

function yanitOzeti(c: Cagri) {
  const y = c.yanit as Record<string, string | number> | null;
  if (!c.ok || !y) return `✗ ${c.hata}`;
  if ("risk_score" in y) return `${Number(y.risk_score).toFixed(1)} (${c.sinif ?? ""}) · ${y.reason ?? ""}`;
  if ("aciklama" in y) return String(y.aciklama).slice(0, 160) + (String(y.aciklama).length > 160 ? "…" : "");
  if ("target" in y) return `${String(y.target).replace("node_target_", "")} · ${y.entry_point ?? ""} · ${y.reason ?? ""}`;
  return JSON.stringify(y).slice(0, 160);
}

export default function AiIzi() {
  const { analiz } = useAnaliz();
  const [acilis] = useState(() => Date.now());
  const { veri, hata } = useApi<Cagri[]>(`/api/ai-iz?analiz=${encodeURIComponent(analiz)}&t=${acilis}`);
  const [filtre, setFiltre] = useState("Hepsi");
  const [secili, setSecili] = useState(0);
  return (
    <>
      <SayfaBasligi baslik="AI izi" aciklama={`${analiz === REFERANS ? "Referans analizde (çalıştırma dışında)" : `${analiz} analizinde`} yerel modele (Ollama, temperature 0, sabit seed) yapılan bütün çağrılar: ne soruldu, ne cevap verdi, ne kadar sürdü. Model bu makinede çalışır; hiçbir veri dışarı gönderilmez.`} />
      <Durumlu veri={veri} hata={hata}>
        {(liste) => {
          if (!liste.length) return (
            <Kart className="px-8 py-7"><p className="m-0 text-ikincil">Henüz model çağrısı yok. Analizler'de "AI'ya sor" ve "modelle skorla", Zafiyetler'de "Şimdi canlı skorla", Önlem planında "Planı AI ile açıkla" modeli çalıştırır. Ekibin dondurulmuş envanterdeki 36 kaydı aynı modelle toplu skorladığı sonuçlar (ai/results_v2_llm.csv) burada görünmez.</p></Kart>
          );
          const islemler = ["Hepsi", ...new Set(liste.map((c) => c.islem))];
          const gorunen = liste.filter((c) => filtre === "Hepsi" || c.islem === filtre);
          const c = gorunen[Math.min(secili, gorunen.length - 1)];
          const ok = liste.filter((x) => x.ok).length;
          return (
            <>
              <section className="grid grid-cols-[repeat(auto-fit,minmax(200px,1fr))] gap-5">
                <Metrik etiket="Model çağrısı" deger={liste.length} />
                <Metrik etiket="Geçerli yanıt" deger={`${ok}/${liste.length}`} />
                <Metrik etiket="Ortalama süre" deger={`${(liste.reduce((t, x) => t + x.sure_sn, 0) / liste.length).toFixed(1)} sn`} />
                <Metrik etiket="Yeniden sorma" deger={liste.reduce((t, x) => t + (x.gecersiz_deneme || 0), 0)} alt="geçersiz yanıtta soru yeniden sorulur (en fazla 3)" />
              </section>
              <Haplar etiket="İşlem" secili={filtre} sec={(k) => { setFiltre(k); setSecili(0); }}
                secenekler={islemler.map((i) => ({ k: i, ad: i, sayi: i === "Hepsi" ? liste.length : liste.filter((x) => x.islem === i).length }))} />
              <div className="flex flex-wrap items-start gap-7">
                <Kart className="min-w-0 flex-[999_1_560px] px-2.5 py-2">
                  {gorunen.map((x, i) => (
                    <button key={i} type="button" onClick={() => setSecili(i)}
                      className={birlestir("grid w-full grid-cols-[130px_minmax(0,1fr)_60px] gap-3 rounded-[14px] px-4 py-3 text-left text-sm", i === secili ? "bg-vurgu-acik" : "hover:bg-zemin")}>
                      <span className="text-xs text-ikincil">{x.zaman.replace("T", " ")}<span className="block">{x.islem}</span></span>
                      <span className="min-w-0"><span className="font-semibold">{x.kayit || "—"}</span><span className="block truncate text-ikincil">{yanitOzeti(x)}</span></span>
                      <span className="rakam text-right text-ikincil">{x.sure_sn} sn</span>
                    </button>
                  ))}
                </Kart>
                {c && (
                  <Kart as="aside" className="flex min-w-0 flex-[1_1_420px] flex-col gap-3 px-7 py-6">
                    <div className="text-[13px] text-ikincil">{c.islem} · {c.zaman.replace("T", " ")} · {c.sure_sn} sn · {c.model}{c.gecersiz_deneme ? ` · ${c.gecersiz_deneme} yeniden sorma` : ""}</div>
                    <h2 className="m-0 text-xl font-semibold">{c.kayit || "Plan"}</h2>
                    <div className="text-xs font-semibold text-ikincil">Modelin yanıtı</div>
                    <pre className={birlestir("m-0 max-h-60 overflow-auto rounded-xl px-3.5 py-2.5 font-mono text-xs whitespace-pre-wrap", c.ok ? "bg-zemin" : "bg-zayif-zemin text-zayif-metin")}>
                      {c.yanit ? JSON.stringify(c.yanit, null, 1) : c.hata}
                    </pre>
                    {c.sayi_uyarisi && c.sayi_uyarisi.length > 0 && <p className="m-0 text-xs text-zayif-metin">Sayı denetimi: metinde verilmeyen sayılar {c.sayi_uyarisi.join(", ")}</p>}
                    <div className="text-xs font-semibold text-ikincil">Modele giden prompt</div>
                    <pre className="m-0 max-h-96 overflow-auto rounded-xl bg-zemin px-3.5 py-2.5 font-mono text-xs whitespace-pre-wrap">{c.prompt}</pre>
                  </Kart>
                )}
              </div>
            </>
          );
        }}
      </Durumlu>
    </>
  );
}
