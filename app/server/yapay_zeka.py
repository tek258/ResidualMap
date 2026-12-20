"""Yerel modelle (Ollama, model v2) yapılan işler: modele giden prompt, tek kaydı canlı skorlama,
önlem planını Türkçe açıklama ve AI izi (bütün model çağrılarının kaydı).

Model kodu yeniden yazılmaz: ai/model_v2_local_llm.py (prompt, sor, sinif) ve app/pipeline/ai_skor.py,
ai_aciklama.py, ai_iz.py çağrılır. Referans analizde canlı skor yalnızca gösterilir, ekibin dondurulmuş
sonuçları değişmez; bir çalıştırmada skor o çalıştırmanın ai_skorlari.csv dosyasına yazılır.
"""

import time

from . import isler, plan
from .kaynak import REFERANS


def _model():
    from pipeline import ai_skor
    return ai_skor.model_modulu()


def _envanter(k):
    from config import FROZEN_INVENTORY
    from pipeline import envanter
    _, donmus = envanter.yukle_envanter(FROZEN_INVENTORY)
    return {**{r["vuln_id"]: r for r in donmus}, **k.envanter}


def prompt_bilgisi(k, vid):
    if vid not in k.envanter:
        raise ValueError(f"{vid} bu analizde yok.")
    m = _model()
    return {"kanit": m.bulgu_metni(k.envanter[vid]), "prompt": m.prompt_olustur(k.envanter[vid], _envanter(k)),
            "model": m.MODEL_NAME}


def canli_skorla(k, vid):
    from pipeline import ai_iz, ai_skor
    ok, mesaj, _ = ai_skor.ollama_durumu()
    if not ok:
        raise ValueError(mesaj)
    if vid not in k.envanter:
        raise ValueError(f"{vid} bu analizde yok.")
    if k.id != REFERANS:
        skor, sinif, gerekce, sure = ai_skor.skorla_tek(k.klasor, vid)
        kayit = True
    else:
        m = _model()
        t0 = time.time()
        prompt = m.prompt_olustur(k.envanter[vid], _envanter(k))
        skor, gerekce, gecersiz, token = m.sor(prompt, vid, m.MODEL_NAME)
        sure = round(time.time() - t0, 1)
        ai_skor._iz(None, ai_iz.SKOR_TEK, vid, m, prompt, skor, gerekce, sure, gecersiz, token)
        sinif = m.sinif(skor) if skor is not None else None
        kayit = False
    if skor is None:
        raise ValueError("Model geçerli bir yanıt vermedi; tekrar deneyin.")
    return {"skor": skor, "sinif": sinif, "gerekce": gerekce, "sure_sn": sure, "kaydedildi": kayit}


def plan_anahtari(k, kesintisiz=False, butce_sira=3):
    return f"plan:{k.id}:{int(bool(kesintisiz))}:{butce_sira}"


def plan_verisi(k, kesintisiz=False, butce_sira=3):
    butceler = plan.planlar(k, kesintisiz)["kod"]["butceler"]
    idx = max(0, min(int(butce_sira), len(butceler) - 1))
    secilen = butceler[idx]
    secim = [a["onlem"] for a in secilen["adimlar"]]
    if not secim:
        raise ValueError("Seçilen kısıtlar altında uygulanabilir önlem bulunamadı.")
    return secilen, secim


def plan_acikla_baslat(k, kesintisiz=False, butce_sira=3):
    from pipeline import ai_aciklama, ai_skor
    ok, mesaj, _ = ai_skor.ollama_durumu()
    if not ok:
        raise ValueError(mesaj)
    secilen, secim = plan_verisi(k, kesintisiz, butce_sira)
    if not hasattr(k.m, "adlar"):
        k.m.adlar = {v: r["name"] for v, r in k.envanter.items()}
    veri = ai_aciklama.baglam(k.m, secim, plan.GUVEN, secilen["efor_saat"])
    kisit = []
    if secilen["butce_saat"] is not None:
        kisit.append(f"en fazla {secilen['butce_saat']} saat bakım bütçesi")
    if kesintisiz:
        kisit.append("kesintisiz hizmet kısıtı")
    veri["hedef"] = (
        f"{' ve '.join(kisit)} altında kalan yol riskini en çok azaltan önlem bileşimini uygulamak"
        if kisit else "mevcut savunmanın üzerine uygulama kodu ve bağımlılık düzeltmeleriyle kalan riski en aza indirmek"
    )
    m = _model()

    def _is(is_):
        is_.ilerle(None, f"{m.MODEL_NAME} planı yorumluyor…")
        metin, ek = ai_aciklama.acikla(veri, m.MODEL_NAME, m.OPTIONS, run_dir=k.klasor)
        if metin is None:
            raise RuntimeError(ek)
        return {"metin": metin, "uyari": ek, "veri": veri, "model": m.MODEL_NAME}

    return isler.baslat(plan_anahtari(k, kesintisiz, butce_sira), "Plan açıklaması", _is).ozet()


def iz(k):
    """Bu analizde modele yapılan bütün çağrılar (yeniden eskiye). Referans analizde runs/_genel/."""
    from pipeline import ai_iz
    satirlar = list(reversed(ai_iz.oku(k.klasor)))
    return [{**s, "yanit": s.get("yanit")} for s in satirlar]


def rapor(k):
    """Analiz raporu (HTML). Plan: 'Koda müdahale edilseydi' senaryosu; açıklandıysa AI metni."""
    from pipeline import rapor as rp
    kod, secim = plan_verisi(k, False, 3)
    kat = plan.katalog(k)
    taban = k.m.degerlendir(k.m.mevcut)
    son = k.m.senaryo(secim, plan.GUVEN)
    is_ = isler.bul(plan_anahtari(k, False, 3))
    aciklama = (is_.sonuc["metin"], is_.sonuc["uyari"]) if is_ and is_.durum == isler.BITTI else None
    onlem = {
        "butce": kod["efor_saat"], "efor": kod["efor_saat"], "toplam_yol": len(k.m.yollar),
        "dayanak": "plan aşaması (etkinlik gerekçeye dayalı); koda ve bağımlılıklara müdahale edilseydi",
        "once": {"yol": taban["yol_riski"], "kesik": taban["yol_durum"].get("kesildi", 0)},
        "sonra": {"yol": son["yol_riski"], "kesik": son["yol_durum"].get("kesildi", 0)},
        "dusus_yuzde": (1 - son["yol_riski"] / taban["yol_riski"]) * 100 if taban["yol_riski"] else 0,
        "onlemler": [{"ad": f"{o} · {kat[o]['ad']}", "tur": kat[o]["tur"], "zafiyetler": ", ".join(kat[o]["zafiyetler"]),
                      "efor": kat[o]["efor_saat"], "kesinti": kat[o]["kesinti_ad"], "dusus": kat[o]["tek_basina_dusus"]}
                     for o in secim],
        "aciklama": aciklama,
    }
    if k.id == REFERANS:
        return rp.olustur_referans(onlem, grafik_ekle=True)
    return rp.olustur(k.id, onlem, grafik_ekle=True)
