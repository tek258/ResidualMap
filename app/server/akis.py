"""Yeni analiz akışı: çalıştırma → tarama → bulgu seçimi → grafiğe bağlantı → grafik → AI skoru.

Her adım app/pipeline/ altındaki ekibin fonksiyonlarını çağırır (Streamlit'teki app/steps/ ile aynı
sıra ve aynı dosyalar: runs/<id>/meta.json, raw/, inventory.csv, ai_skorlari.csv, graph/). Uzun süren
adımlar (tarama, AI) arka plan işi olarak çalışır.
"""

import datetime

from config import TARGETS

from . import isler

HEDEF = "juice-shop"
YONTEM_ADI = {"canli": "Canlı topla", "repo": "Repodaki dosya", "atla": "Atla"}


def _simdi():
    return datetime.datetime.now().isoformat(timespec="seconds")


def yeni(ornek=False):
    from pipeline import runs
    if ornek:
        run_id, _ = runs.ornek_veriyle_baslat(HEDEF)
    else:
        run_id = runs.new_run(HEDEF)
    return run_id


def durum(run_id):
    from pipeline import ai_skor, runs, scans
    d = runs.run_dir(run_id)
    meta = runs.load_meta(run_id)
    adim = meta.get("steps", {})
    ok, mesaj, model = ai_skor.ollama_durumu()
    return {
        "id": run_id, "olusturma": meta.get("created"), "ornek_veri": bool(meta.get("ornek_veri")),
        "tarama": {k: {"ad": scans.KAYNAK_ADLARI[k], **v} for k, v in adim.get("tarama", {}).items()},
        "ham_veri": [k for k, f in scans.RAW_FILES.items() if (d / "raw" / f).exists()],
        "bulgular": adim.get("bulgular"),
        "grafik": {k: v for k, v in adim.get("grafik", {}).items() if k != "gunluk"} if "grafik" in adim else None,
        "envanter_var": (d / "inventory.csv").exists(),
        "grafik_var": (d / "graph" / "paths.json").exists(),
        "ai": {"hazir": ok, "mesaj": mesaj, "model": model},
        "isler": {k: (isler.bul(f"{k}:{run_id}").ozet() if isler.bul(f"{k}:{run_id}") else None)
                  for k in ("tarama", "baglanti", "skorla")},
    }


# --- 2. Tarama ---

def tarama_baslat(run_id, yontemler):
    """yontemler: {"zap": "canli"|"repo"|"atla", "trivy": ..., "challenges": ...}"""
    from pipeline import runs, scans
    hedef = TARGETS[HEDEF]
    raw_dir = runs.run_dir(run_id) / "raw"
    sirali = [(k, y) for k, y in yontemler.items() if k in scans.RAW_FILES and y in ("canli", "repo")]
    if not sirali:
        raise ValueError("En az bir kaynak için yöntem seçin.")

    def _is(is_):
        sonuclar = {}
        for n, (kaynak, yontem) in enumerate(sirali):
            if is_.iptal_mi():
                break
            ad = scans.KAYNAK_ADLARI[kaynak]
            is_.ilerle(n / len(sirali), f"{ad} ({YONTEM_ADI[yontem].lower()})")
            is_.satir(f"--- {ad} ---")
            if yontem == "repo":
                s = scans.yukle_repodan(kaynak, raw_dir)
            else:
                def on_line(line):
                    is_.satir(line)
                on_line.iptal = is_.iptal_mi
                s = scans.CANLI[kaynak](hedef, raw_dir, on_line)
            is_.satir(f"{ad}: {s.mesaj}")
            sonuclar[kaynak] = {"ok": s.ok, "mesaj": s.mesaj}
            meta = runs.load_meta(run_id)
            meta["steps"].setdefault("tarama", {})[kaynak] = {
                "yontem": YONTEM_ADI[yontem], "ok": s.ok, "mesaj": s.mesaj, "sure_sn": round(s.sure, 1),
                "ozet": s.ozet, "zaman": _simdi()}
            runs.save_meta(run_id, meta)
        return sonuclar

    return isler.baslat(f"tarama:{run_id}", "Tarama", _is).ozet()


# --- 3. Bulgular ---

def _adaylar(run_id):
    from pipeline import envanter, parsers, runs
    raw_dir = runs.run_dir(run_id) / "raw"
    adaylar = parsers.adaylar(raw_dir)
    _, env_rows = envanter.yukle_envanter()
    return adaylar, env_rows, envanter.eslestir(adaylar, env_rows)


def bulgular_ozet(run_id):
    from pipeline import envanter, scans
    adaylar, env_rows, eslesme = _adaylar(run_id)
    aday_vid = {a for v, a in eslesme.items() if a}
    kural = [a for a in adaylar if a["kural"]]
    kaynaklar = {k: {"ad": scans.KAYNAK_ADLARI[k], "aday": sum(a["kaynak"] == k for a in adaylar),
                     "kural": sum(a["kaynak"] == k and a["kural"] for a in adaylar)} for k in scans.RAW_FILES}
    k = envanter.karsilastir(adaylar, env_rows, eslesme)
    return {
        "aday": len(adaylar), "kaynaklar": kaynaklar,
        "kural": {"toplam": len(kural), "envanterde": sum(a["aday_id"] in aday_vid for a in kural),
                  "yeni": sum(a["aday_id"] not in aday_vid for a in kural)},
        "envanter": {"toplam": len(env_rows), "bulunan": len(k["bulunan"]), "bulunamayan": len(k["bulunamayan"]),
                     "kaynagi_yok": len(k["yuklenmemis"])},
    }


def _sutunlar(sutunlar):
    from pipeline import baglanti
    return list(sutunlar) + [c for c in baglanti.EK_SUTUNLAR if c not in sutunlar]


def baglanti_tablosu(run_id):
    """Envanterde olmayan (yeni) kayıtların grafiğe bağlantısı ve dağılımı."""
    from pipeline import baglanti, envanter, runs
    d = runs.run_dir(run_id)
    meta = runs.load_meta(run_id)
    yeni_idler = set(meta["steps"].get("bulgular", {}).get("varsayilanlar", {}))
    secenekler = {"hedefler": baglanti.HEDEFLER, "girisler": baglanti.GIRISLER, "yetkinlikler": baglanti.YETKINLIKLER}
    if not (d / "inventory.csv").exists() or not yeni_idler:
        return {"yeniler": [], "dagilim": {}, "secenekler": secenekler}
    _, satirlar = envanter.yukle_envanter(d / "inventory.csv")
    yeniler = [r for r in satirlar if r["vuln_id"] in yeni_idler]
    dagilim = {ad: sum(1 for r in yeniler if (r.get("hedef_kaynagi") or "") == ad)
               for ad in (baglanti.KAYNAK_EKIP, baglanti.KAYNAK_CWE, baglanti.KAYNAK_AI, baglanti.KAYNAK_ELLE)}
    dagilim["belirsiz"] = sum(1 for r in yeniler if not r.get("hedef"))
    return {"dagilim": dagilim, "secenekler": secenekler, "yeniler": [{
        "id": r["vuln_id"], "ad": r["name"], "cwe": r.get("cwe_id", ""),
        "hedef": baglanti.HEDEFLER.get(r.get("hedef"), None), "hedef_id": r.get("hedef") or "",
        "entry_point": r.get("entry_point") or "",
        "requires_capability": r.get("requires_capability") or "none",
        "grants_capability": r.get("grants_capability") or "none",
        "kaynak": r.get("hedef_kaynagi") or None,
        "gerekce": r.get("hedef_gerekcesi", "")} for r in sorted(yeniler, key=lambda r: (bool(r.get("hedef")), r["vuln_id"]))]}


def baglanti_elle_kaydet(run_id, vuln_id, hedef="", entry_point=None, requires_capability=None, grants_capability=None):
    """Yeni bir bulgunun hedef, giriş noktası ve yetkinlik alanlarını elle günceller."""
    from pipeline import baglanti, envanter, runs
    if isler.suruyor_mu(f"baglanti:{run_id}"):
        raise ValueError("AI bağlantı önerisi sürüyor; bitince düzenleyin.")
    if hedef and hedef not in baglanti.HEDEFLER:
        raise ValueError(f"Geçersiz hedef: {hedef}")
    if entry_point is not None and entry_point not in baglanti.GIRISLER:
        raise ValueError(f"Geçersiz giriş noktası: {entry_point}")
    for alan, deger in (("requires_capability", requires_capability), ("grants_capability", grants_capability)):
        if deger is not None and deger not in baglanti.YETKINLIKLER:
            raise ValueError(f"Geçersiz yetkinlik ({alan}): {deger}")
    d = runs.run_dir(run_id)
    yol = d / "inventory.csv"
    if not yol.exists():
        raise ValueError("Önce bulguları seçip kaydedin.")
    sutunlar, satirlar = envanter.yukle_envanter(yol)
    hedef_satir = next((s for s in satirlar if s["vuln_id"] == vuln_id), None)
    if hedef_satir is None:
        raise KeyError(f"Bulgu bulunamadı: {vuln_id}")
    hedef_satir["hedef"] = hedef
    hedef_satir["hedef_kaynagi"] = baglanti.KAYNAK_ELLE if hedef else ""
    hedef_satir["hedef_gerekcesi"] = "Kullanıcı tarafından elle seçildi." if hedef else ""
    if entry_point is not None:
        hedef_satir["entry_point"] = entry_point
    if requires_capability is not None:
        hedef_satir["requires_capability"] = requires_capability
    if grants_capability is not None:
        hedef_satir["grants_capability"] = grants_capability
    envanter.kaydet(yol, _sutunlar(sutunlar), satirlar)
    meta = runs.load_meta(run_id)
    meta["steps"].pop("grafik", None)
    runs.save_meta(run_id, meta)
    return baglanti_tablosu(run_id)


def bulgular_kaydet(run_id, secim):
    """secim: "kural" (kurala uyan bütün adaylar) ya da "envanter" (ekibin dondurulmuş envanteri)."""
    from pipeline import baglanti, envanter, runs
    if isler.suruyor_mu(f"baglanti:{run_id}"):
        raise ValueError("AI bağlantı önerisi sürüyor; bitince kaydedin.")
    d = runs.run_dir(run_id)
    adaylar, env_rows, eslesme = _adaylar(run_id)
    if secim == "envanter":
        secili = {a for v, a in eslesme.items() if a}
    else:
        secili = {a["aday_id"] for a in adaylar if a["kural"]}
    if not secili:
        raise ValueError("Seçilecek bulgu yok. Önce taramayı tamamlayın.")
    sutunlar, _ = envanter.yukle_envanter()
    satirlar, varsayilanlar = envanter.olustur(secili, adaylar, env_rows, eslesme)
    baglanti.onerileri_uygula(satirlar, set(varsayilanlar))
    envanter.kaydet(d / "inventory.csv", _sutunlar(sutunlar), satirlar)
    meta = runs.load_meta(run_id)
    meta["steps"]["bulgular"] = {"secim": secim, "secili": sorted(secili), "kayit": len(satirlar),
                                 "envanterden": len(satirlar) - len(varsayilanlar), "yeni": len(varsayilanlar),
                                 "varsayilanlar": varsayilanlar, "zaman": _simdi()}
    meta["steps"].pop("grafik", None)      # eski grafik yeni envanterle uyuşmaz
    runs.save_meta(run_id, meta)
    return {"kayit": len(satirlar), "envanterden": len(satirlar) - len(varsayilanlar), "yeni": len(varsayilanlar),
            **baglanti_tablosu(run_id)}


def baglanti_ai_baslat(run_id):
    """Hedefi belirsiz yeni kayıtlar için yerel modelden öneri (arka plan işi)."""
    from pipeline import baglanti, envanter, runs
    d = runs.run_dir(run_id)
    yol = d / "inventory.csv"
    meta = runs.load_meta(run_id)
    yeni_idler = set(meta["steps"].get("bulgular", {}).get("varsayilanlar", {}))
    _, satirlar = envanter.yukle_envanter(yol)
    hedef_ai = [dict(r) for r in satirlar if r["vuln_id"] in yeni_idler and not r.get("hedef")]
    if not hedef_ai:
        raise ValueError("Hedefi belirsiz yeni kayıt yok.")
    _, env_rows = envanter.yukle_envanter()
    envd = {**{r["vuln_id"]: r for r in env_rows}, **{r["vuln_id"]: r for r in satirlar}}

    def _is(is_):
        alinan, hatalar = 0, []
        for i, r in enumerate(hedef_ai, start=1):
            if is_.iptal_mi():
                break
            is_.ilerle((i - 1) / len(hedef_ai), f"{r['vuln_id']} modele soruluyor ({i}/{len(hedef_ai)})")
            oneri, hata = baglanti.ai_onerisi(r, envd, run_dir=d)
            if not oneri:
                hatalar.append(f"{r['vuln_id']}: {hata}")
                if hata.startswith("Ollama'ya"):
                    break
                continue
            sutunlar, guncel = envanter.yukle_envanter(yol)
            for s in guncel:
                if s["vuln_id"] == r["vuln_id"] and s.get("hedef_kaynagi") != baglanti.KAYNAK_ELLE:
                    baglanti.ai_uygula(s, oneri)
                    alinan += 1
            envanter.kaydet(yol, _sutunlar(sutunlar), guncel)
        m = runs.load_meta(run_id)
        m["steps"].pop("grafik", None)
        runs.save_meta(run_id, m)
        return {"alinan": alinan, "hatalar": hatalar}

    return isler.baslat(f"baglanti:{run_id}", "AI bağlantı önerisi", _is).ozet()


# --- 4. Grafik ve AI skoru ---

def grafik_uret(run_id):
    from pipeline import ai_skor, graf, runs
    d = runs.run_dir(run_id)
    if not (d / "inventory.csv").exists():
        raise ValueError("Önce bulguları seçip kaydedin.")
    ai_skor.hazirla(d)           # dondurulmuş envanterde de olan kayıtların skorları hazır sonuçtan
    ok, gunluk = graf.uret(d / "inventory.csv", d / "graph")
    if not ok:
        raise ValueError("Grafik üretilemedi:\n" + (gunluk or "")[-1500:])
    ozet = graf.ozetle(d / "inventory.csv", d / "graph")
    meta = runs.load_meta(run_id)
    meta["steps"]["grafik"] = {k: v for k, v in ozet.items() if k != "adlar"} | {"zaman": _simdi(), "gunluk": gunluk}
    runs.save_meta(run_id, meta)
    skorlar = ai_skor.tablo(d)
    return {"zafiyet": ozet["zafiyet"], "kenar": ozet["kenar"], "yol": ozet["yol"],
            "hedefsiz": len(ozet["hedefsiz"]), "ulasilamayan": len(ozet["ulasilamayan"]),
            "risksiz_yol": len(ozet["risksiz_yollar"]),
            "ai": {"hazir": sum(s["Kaynak"] == ai_skor.HAZIR for s in skorlar),
                   "model": sum(s["Kaynak"] == ai_skor.MODEL for s in skorlar),
                   "eksik": sum(s["Kaynak"] == "yok" for s in skorlar)}}


def skorla_baslat(run_id, hepsi=False):
    from pipeline import ai_skor, graf, runs
    d = runs.run_dir(run_id)
    ok, mesaj, _ = ai_skor.ollama_durumu()
    if not ok:
        raise ValueError(mesaj)

    def _is(is_):
        sonuc = ai_skor.skorla(d, hepsi=hepsi, iptal=is_.iptal_mi, on_progress=lambda i, t, vid: is_.ilerle(
            0.95 * i / t if t else 0.95, f"{i}/{t} kayıt" + (f" · {vid}" if vid else "")))
        is_.ilerle(0.96, "Grafik yeni skorlarla yeniden oluşturuluyor…")
        graf.uret(d / "inventory.csv", d / "graph")
        meta = runs.load_meta(run_id)
        meta["steps"].setdefault("grafik", {})["ai"] = sonuc | {"zaman": _simdi()}
        runs.save_meta(run_id, meta)
        return sonuc

    return isler.baslat(f"skorla:{run_id}", "AI skorlama", _is).ozet()
