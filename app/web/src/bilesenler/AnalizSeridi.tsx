import { Link } from "react-router-dom";
import { REFERANS, useAnaliz } from "../analiz";

/** Referans dışında bir analiz açıksa menünün altında ince bir şerit: hangi analiz, referansa dönüş. */
export default function AnalizSeridi() {
  const { analiz, sec } = useAnaliz();
  if (analiz === REFERANS) return null;
  return (
    <div className="border-b border-vurgu-cizgi bg-vurgu-acik">
      <div className="mx-auto flex max-w-[1360px] flex-wrap items-center gap-x-4 gap-y-1 px-10 py-2.5 text-sm text-vurgu-koyu">
        <span>Açık analiz: <strong className="font-mono">{analiz}</strong> · sonuç sekmeleri bu analizi gösteriyor</span>
        <Link to="/analizler" className="font-medium">Analizler</Link>
        <button type="button" onClick={() => sec(REFERANS)} className="ml-auto font-medium text-vurgu hover:text-vurgu-koyu">
          Referans analize dön
        </button>
      </div>
    </div>
  );
}
