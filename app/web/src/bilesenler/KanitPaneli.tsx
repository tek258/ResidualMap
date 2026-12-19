import { Link } from "react-router-dom";
import type { Zafiyet } from "../api";
import { useKalici } from "../kalici";
import { Rozet } from "./ortak";

/** Seçili zafiyetin kaynak kodu, bağımlılık erişilebilirliği ve savunma kuralı izlenebilirlik kanıtı. */
export default function KanitPaneli({ z }: { z: Zafiyet }) {
  const [detayAcik, setDetayAcik] = useKalici("kanit.detay_acik", false);
  const d = z.dogrulama;
  const rozetSinif = d?.dayanak === "test"
    ? "bg-savunma-acik text-savunma"
    : d ? "bg-vurgu-acik text-vurgu-koyu" : "bg-cizgi-acik text-kesik-metin";
  const rozetMetin = d?.dayanak === "test"
    ? "Test + statik doğrulandı"
    : d ? "Statik kod ve kural doğrulandı" : "Tarama çıktısı";

  return (
    <div>
      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
        <h3 className="m-0 text-[15px] font-semibold">Doğrulama ve kanıt</h3>
        <Rozet className={rozetSinif}>{rozetMetin}</Rozet>
      </div>
      <div className="flex flex-col gap-2 rounded-xl bg-zemin px-4 py-3 text-sm">
        {d ? (
          <>
            <div className="font-mono text-xs break-words text-vurgu-koyu">
              {d.konum}{d.uc_nokta ? ` · ${d.uc_nokta}` : ""}
            </div>
            {d.giris && (
              <div className="text-xs text-ikincil">
                Giriş rotası: <span className="font-medium text-metin">{d.giris.rota}</span>
                <span className="font-mono"> · {d.giris.kanit}</span>
                {d.giris.oturum ? " · oturum gerekir" : " · oturumsuz"}
              </div>
            )}
            {d.erisilebilirlik && (
              <div className="text-xs text-ikincil">
                Erişilebilirlik: <span className="font-medium text-metin">{d.erisilebilirlik}</span>
                {d.carpan != null && <> · yol olasılığı <span className="rakam font-semibold text-metin">×{d.carpan.toFixed(2)}</span></>}
              </div>
            )}
            {d.tetikleyen_yol && (
              <div className="text-xs text-ikincil">
                {d.tetikleyen_yol.startsWith("Tetikleyen yol yok") ? d.tetikleyen_yol : <>Tetikleyen yol: <span className="text-metin">{d.tetikleyen_yol}</span></>}
              </div>
            )}
            <p className="m-0 text-[13px] leading-relaxed">{d.kod_aciklama}</p>
            {d.kurallar.length > 0 && (
              <div className="flex flex-wrap gap-1.5 pt-0.5">
                {d.kurallar.map((k) => (
                  <span key={k} className="rounded-lg border border-cizgi-koyu bg-yuzey px-2 py-0.5 font-mono text-[11px] text-ikincil">
                    {k}
                  </span>
                ))}
              </div>
            )}
            {d.savunma_testi && (
              <div className="mt-1 flex flex-col gap-1 border-t border-cizgi pt-2 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-semibold text-savunma">
                    Savunma testi doğrulaması · {d.savunma_testi.toplam} test{d.savunma_testi.beklenmeyen === 0 ? " (tümü beklenen)" : ` (${d.savunma_testi.beklenmeyen} beklenmeyen)`}
                  </span>
                  <Link to="/savunma" className="font-medium text-vurgu hover:text-vurgu-koyu">Savunma sekmesi →</Link>
                </div>
                <ul className="m-0 list-disc pl-4 text-ikincil">
                  {d.savunma_testi.ozet.slice(0, 3).map((s) => <li key={s}>{s}</li>)}
                </ul>
              </div>
            )}
          </>
        ) : (
          <>
            <div className="font-mono text-xs break-words text-ikincil">{z.kanit}</div>
            {z.notlar && <p className="m-0 text-[13px] leading-relaxed">{z.notlar}</p>}
          </>
        )}
      </div>
      <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-sm">
        <button type="button" className="font-medium text-vurgu hover:text-vurgu-koyu" onClick={() => setDetayAcik(!detayAcik)}>
          {detayAcik ? "Teknik kanıtı gizle" : "Teknik kanıt ayrıntısı"}
        </button>
        {d?.kanit_dosyasi && <span className="font-mono text-[11px] text-ikincil">{d.kanit_dosyasi}</span>}
      </div>
      {detayAcik && (
        <div className="mt-2 flex flex-col gap-2 rounded-xl bg-zemin px-3.5 py-3 text-xs">
          {d?.hedef_kaniti && (
            <div>
              <div className="font-semibold text-ikincil">Hedef kanıtı (CIA {d.hedef_kaniti.cia})</div>
              <div className="mt-0.5 break-words">{d.hedef_kaniti.gerekce}</div>
            </div>
          )}
          {d?.zincir && (
            <div>
              <div className="font-semibold text-ikincil">Bağımlılık zinciri</div>
              <div className="mt-0.5 font-mono break-words">{d.zincir}</div>
            </div>
          )}
          <div>
            <div className="font-semibold text-ikincil">Envanter giriş kanıtı</div>
            <div className="mt-0.5 font-mono break-words">{z.kanit}</div>
          </div>
          {z.notlar && (
            <div>
              <div className="font-semibold text-ikincil">Envanter notu</div>
              <div className="mt-0.5 break-words">{z.notlar}</div>
            </div>
          )}
          {(z.kontrol_kaniti || d?.savunma_aciklama) && (
            <div>
              <div className="font-semibold text-ikincil">Savunma ve kontrol eşleme kanıtı</div>
              <div className="mt-0.5 break-words">{z.kontrol_kaniti || d?.savunma_aciklama}</div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
