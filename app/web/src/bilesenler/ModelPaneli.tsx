import { gonder, useApi, type Ortam, type Zafiyet } from "../api";
import { useAnaliz } from "../analiz";
import { useKalici, yaz } from "../kalici";

/** "Model ne düşündü?": modelin gerekçesi, modele giden tam prompt ve isteğe bağlı canlı skorlama. */
export default function ModelPaneli({ z, skorlandi }: { z: Zafiyet; skorlandi: () => void }) {
  const { analiz } = useAnaliz();
  const ortam = useApi<Ortam>("/api/ortam").veri;
  const [promptAcik, setPromptAcik] = useKalici("model.prompt_acik", false);
  const prompt = useApi<{ kanit: string; prompt: string; model: string }>(
    promptAcik ? `/api/zafiyetler/${z.id}/prompt?analiz=${encodeURIComponent(analiz)}` : null);
  // Sonuç ve "sürüyor" bilgisi sayfa değişse de korunur; istek sayfadan çıkıldıktan sonra bitse de sonucu yazılır
  const anahtar = `canli.${analiz}.${z.id}`;
  const [canli] = useKalici<{ metin: string; hata?: boolean } | null>(anahtar, null);
  const [suruyor] = useKalici(`${anahtar}.suruyor`, false);

  const skorla = async () => {
    yaz(`${anahtar}.suruyor`, true); yaz(anahtar, null);
    try {
      const r = await gonder<{ skor: number; sinif: string; gerekce: string; sure_sn: number; kaydedildi: boolean }>(
        `/api/zafiyetler/${z.id}/skorla?analiz=${encodeURIComponent(analiz)}`);
      yaz(anahtar, { metin: `${r.sure_sn} sn'de skorlandı: ${r.skor.toFixed(1)} (${r.sinif}). ${r.gerekce}` +
        (r.kaydedildi ? " Bu analizin skoru güncellendi." : " Referans sonuçlar değişmez; skor yalnızca gösterilir.") });
      if (r.kaydedildi) skorlandi();
    } catch (e) {
      yaz(anahtar, { metin: (e as Error).message, hata: true });
    } finally { yaz(`${anahtar}.suruyor`, false); }
  };

  return (
    <div>
      <h3 className="mt-0 mb-1.5 text-[15px] font-semibold">Model ne düşündü?</h3>
      <blockquote lang="en" className="m-0 rounded-xl bg-zemin px-4 py-3 text-sm">{z.ai_gerekce ?? "Bu kayıt henüz skorlanmadı."}</blockquote>
      <p className="mt-1.5 mb-0 text-xs text-ikincil">
        Modelin kendi cümlesi (qwen2.5:7b, yerel){z.ai_kaynak ? ` · kaynak: ${z.ai_kaynak}` : ""}. Hesap yapmaz; kanıtın türüne ve etkisine bakıp bir risk bandı seçer.
      </p>
      <div className="mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
        <button type="button" className="font-medium text-vurgu hover:text-vurgu-koyu" onClick={() => setPromptAcik(!promptAcik)}>
          {promptAcik ? "Prompt'u gizle" : "Modele giden prompt"}
        </button>
        {ortam?.ai_hazir ? (
          <button type="button" disabled={suruyor} onClick={skorla} className="font-medium text-vurgu hover:text-vurgu-koyu disabled:opacity-60">
            {suruyor ? "Model çalışıyor…" : "Şimdi canlı skorla"}
          </button>
        ) : <span className="text-xs text-ikincil">Canlı skorlama için yerel AI kapalı (Analizler → Ortamı başlat).</span>}
      </div>
      {canli && (
        <p role="status" className={`mt-2 mb-0 rounded-xl px-4 py-2.5 text-sm ${canli.hata ? "bg-zayif-zemin text-zayif-metin" : "bg-savunma-acik text-savunma-koyu"}`}>{canli.metin}</p>
      )}
      {promptAcik && (
        <div className="mt-2.5 flex flex-col gap-2">
          {!prompt.veri ? <p className="m-0 text-xs text-ikincil">{prompt.hata ?? "Yükleniyor…"}</p> : (
            <>
              <div className="text-xs font-semibold text-ikincil">Modele giden kanıt</div>
              <pre className="m-0 max-h-40 overflow-auto rounded-xl bg-zemin px-3.5 py-2.5 font-mono text-xs whitespace-pre-wrap">{prompt.veri.kanit}</pre>
              <div className="text-xs font-semibold text-ikincil">Tam prompt (rubrik, örnekler ve bu kayıt) · {prompt.veri.model}</div>
              <pre className="m-0 max-h-72 overflow-auto rounded-xl bg-zemin px-3.5 py-2.5 font-mono text-xs whitespace-pre-wrap">{prompt.veri.prompt}</pre>
            </>
          )}
        </div>
      )}
    </div>
  );
}
