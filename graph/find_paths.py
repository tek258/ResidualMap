import json
import os
import csv
import math
import logging

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

AV_VALS = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC_VALS = {"L": 0.77, "H": 0.44}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
UI_VALS = {"N": 0.85, "R": 0.62}

TARGET_CRITICALITIES = {
    "node_target_admin": 10.0,
    "node_target_rce": 10.0,
    "node_target_account_takeover": 8.0,
    "node_target_leak": 7.0,
    "node_target_dos": 6.0
}


def hesapla_cvss_probabilities(cvss_vector):
    try:
        if not cvss_vector or not isinstance(cvss_vector, str) or not cvss_vector.startswith("CVSS:3.1"):
            return None
        parcalar = dict(p.split(":") for p in cvss_vector.strip().split("/")[1:])
        degisti = parcalar.get("S") == "C"
        av = AV_VALS.get(parcalar.get("AV"), 0.85)
        ac = AC_VALS.get(parcalar.get("AC"), 0.77)
        pr_dict = PR_C if degisti else PR_U
        pr = pr_dict.get(parcalar.get("PR"), 0.85)
        ui = UI_VALS.get(parcalar.get("UI"), 0.85)
        saldirilabilirlik = 8.22 * av * ac * pr * ui
        p_val = saldirilabilirlik / 3.887
        return round(min(p_val, 1.0), 4)
    except Exception as e:
        logging.warning(f"CVSS vektör ayrıştırma hatası ({cvss_vector}): {e}")
        return None


# Erişilebilirlik çarpanı: statik kanıttaki (inventory/raw/statik_kanitlar.json, tools/kanit_dogrula.py)
# erişilebilirlik sınıfı, yolun sömürülme olasılığını ölçekler. Etkin olasılık:
#     P_i = CVSS sömürülebilirlik olasılığı × erişilebilirlik çarpanı
# Bu fonksiyon yol riskini hesaplayan her yerde (paths_after.py, ai/onlem_secimi.py,
# app/pipeline/calisma_modeli.py) aynen kullanılır. Statik kanıtı olmayan kayıtlarda (yeni taramalar) 1.0.
ERISILEBILIRLIK_CARPANI = {
    "uygulama": 1.0, "yapilandirma": 1.0, "istemci": 1.0, "dogrudan_calisma_zamani": 1.0,
    "dolayli_calisma_zamani": 0.6,
    "dolayli_kisitli": 0.25, "isletim_sistemi_paketi": 0.25,
    "kurulum_bagimliligi": 0.1,
}
STATIK_KANITLAR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "inventory", "raw",
                               "statik_kanitlar.json")
_carpan_onbellek = {}


def erisilebilirlik_carpanlari(kanit_yolu=STATIK_KANITLAR):
    """{(CVE, küçük harfli ad): çarpan}. Anahtar kayıt numarası değil: uygulamanın çalıştırma
    klasörlerinde aynı numara başka bir bulguya ait olabilir, aynı CVE ve ad ise aynı bulgudur."""
    if not os.path.exists(kanit_yolu):
        return {}
    imza = (kanit_yolu, os.path.getmtime(kanit_yolu))
    if imza not in _carpan_onbellek:
        with open(kanit_yolu, encoding="utf-8") as f:
            kayitlar = json.load(f).get("kayitlar", {})
        _carpan_onbellek.clear()
        _carpan_onbellek[imza] = {
            ((k.get("cve_id") or "").strip().upper(), (k.get("ad") or "").strip().lower()):
                float(k.get("erisilebilirlik_carpani", 1.0))
            for k in kayitlar.values()}
    return _carpan_onbellek[imza]


def erisilebilirlik_carpani(row):
    anahtar = ((row.get("cve_id") or "").strip().upper(), (row.get("name") or "").strip().lower())
    return erisilebilirlik_carpanlari().get(anahtar, 1.0)


def etkin_olasilik(row):
    """Envanter satırı için yoldaki P_i: CVSS olasılığı × erişilebilirlik çarpanı (vektör yoksa None)."""
    p = hesapla_cvss_probabilities(row.get("cvss_vector", ""))
    return None if p is None else round(p * erisilebilirlik_carpani(row), 4)


def load_inventory_and_v2(csv_path=None):
    vuln_data = {}
    v2_scores = {}

    base_dir = os.path.dirname(os.path.abspath(__file__))
    if not csv_path:
        possible_csvs = [
            os.path.join(base_dir, '..', 'inventory', 'inventory_v1.0.csv'),
            os.path.join(base_dir, '..', 'inventory_v1.0.csv'),
            'inventory_v1.0.csv'
        ]
        csv_path = next((p for p in possible_csvs if os.path.exists(p)), possible_csvs[0])

    if not os.path.exists(csv_path):
        logging.error(f"Envanter dosyası bulunamadı: {csv_path}")
        return vuln_data, v2_scores

    with open(csv_path, mode="r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            vid = row.get("vuln_id")
            if vid:
                p_score = etkin_olasilik(row)
                if p_score is None:
                    logging.warning(f"[{vid}] için geçerli CVSS vektörü bulunamadı!")
                vuln_data[vid] = {
                    "probability": p_score,
                    "erisilebilirlik_carpani": erisilebilirlik_carpani(row),
                    "cvss_score": float(row.get("cvss_score", 0.0) or 0.0)
                }

    # AI / V2 skorları: Sadece repodaki ai/ dizininden okunur.
    v2_path = os.path.join(base_dir, '..', 'ai', 'results_v2_llm.csv')
    if not os.path.exists(v2_path):
        v2_path = os.path.join(base_dir, 'ai', 'results_v2_llm.csv')

    if os.path.exists(v2_path):
        with open(v2_path, mode="r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                vid = row.get("vuln_id")
                score = row.get("risk_score_llm")
                if vid and score:
                    try:
                        v2_scores[vid] = float(score)
                    except ValueError:
                        pass
    else:
        logging.warning("AI V2 sonuç dosyası (ai/results_v2_llm.csv) bulunamadı! İkincil skorlar 0 olarak bırakılacak.")

    return vuln_data, v2_scores


def find_attack_paths(edges_file=None, output_file=None, csv_path=None):
    base_dir = os.path.dirname(os.path.abspath(__file__))

    if not edges_file:
        edges_file = os.path.join(base_dir, 'edges.json')
    if not output_file:
        output_file = os.path.join(base_dir, 'paths.json')

    if not os.path.exists(edges_file):
        logging.error(f"Edges dosyası bulunamadı: {edges_file}")
        return None

    vuln_data, v2_scores = load_inventory_and_v2(csv_path)

    with open(edges_file, 'r', encoding='utf-8') as f:
        edges = json.load(f)

    import itertools
    import networkx as nx
    G = nx.DiGraph()
    and_gates = {}  # node_and_V -> {"target": V, "required": [cap1, cap2], "by_cap": {cap: [src_v, ...]}}
    for edge in edges:
        src = edge.get('source')
        tgt = edge.get('target')
        relation = edge.get('relation', '')
        technique = edge.get('technique_name', '')
        vuln_id = edge.get('vuln_id') or (src if src and src.startswith('V') else None)
        if src and tgt:
            G.add_edge(src, tgt, relation=relation, technique_name=technique, vuln_id=vuln_id)
            if relation == "Enables (AND)" and src.startswith("node_and_"):
                g_info = and_gates.setdefault(src, {"target": tgt, "required": [], "by_cap": {}})
                g_info["target"] = tgt
                g_info["required"] = list(edge.get("required_capabilities") or [])
            elif relation == "Requires (AND)" and tgt.startswith("node_and_"):
                g_info = and_gates.setdefault(tgt, {"target": None, "required": [], "by_cap": {}})
                cap = edge.get("capability") or technique
                g_info["by_cap"].setdefault(cap, []).append(src)

    entry_nodes = [node for node in G.nodes() if node.startswith('node_entry_')]
    target_nodes = [node for node in G.nodes() if node.startswith('node_target_')]

    def _skorla_yol(vuln_nodes_in_path, target):
        probabilities = []
        has_missing_vector = False
        for v_id in vuln_nodes_in_path:
            if v_id in vuln_data:
                p = vuln_data[v_id]["probability"]
                if p is None:
                    has_missing_vector = True
                else:
                    probabilities.append(p)
            else:
                logging.warning(f"Zafiyet envanterde bulunamadı: {v_id}")
                has_missing_vector = True
        if target in TARGET_CRITICALITIES:
            target_criticality = TARGET_CRITICALITIES[target]
        else:
            logging.warning(f"Bilinmeyen hedef düğüm ({target}) tespit edildi!")
            target_criticality = 5.0
        if has_missing_vector:
            path_risk = None
        else:
            prod_p = math.prod(probabilities) if probabilities else 0.0
            path_risk = round(prod_p * target_criticality, 4)
        path_v2_scores = [v2_scores.get(node, 0.0) for node in vuln_nodes_in_path if node in v2_scores]
        secondary_v2_score = max(path_v2_scores) if path_v2_scores else 0.0
        return target_criticality, path_risk, secondary_v2_score

    # Standart (tek kollu) saldırı yolları — node_and_* düğümlerinden geçen yollar aşağıda VE semantiğiyle işlenir
    G_plain = G.copy()
    G_plain.remove_nodes_from(list(and_gates))

    paths_data = []
    for source in entry_nodes:
        for target in target_nodes:
            if nx.has_path(G_plain, source, target):
                for path in nx.all_simple_paths(G_plain, source, target):
                    vuln_nodes_in_path = [node for node in path if node.startswith('V')]
                    target_criticality, path_risk, secondary_v2_score = _skorla_yol(vuln_nodes_in_path, target)
                    paths_data.append({
                        "source": source,
                        "target": target,
                        "target_name": target,
                        "target_criticality": target_criticality,
                        "path": path,
                        "length": len(path) - 1,
                        "path_risk": path_risk,
                        "secondary_v2_score": secondary_v2_score
                    })

    # Çoklu ön koşul (VE / AND kapısı) saldırı yolları: tüm ön koşul kolları birlikte sağlanmalıdır
    for gate, info in and_gates.items():
        v_tgt = info["target"]
        req_caps = info["required"]
        if not v_tgt or not req_caps:
            continue
        cap_branch_paths = []
        tum_saglandi = True
        for cap in req_caps:
            kollari = []
            for prov in info["by_cap"].get(cap, []):
                for src in entry_nodes:
                    if nx.has_path(G_plain, src, prov):
                        for p in nx.all_simple_paths(G_plain, src, prov):
                            kollari.append(p)
            if not kollari:
                tum_saglandi = False
                break
            cap_branch_paths.append(kollari)
        if not tum_saglandi:
            continue

        for target in target_nodes:
            if not nx.has_path(G_plain, v_tgt, target):
                continue
            for tail in nx.all_simple_paths(G_plain, v_tgt, target):
                for combo in itertools.product(*cap_branch_paths):
                    birlesik_zaf = []
                    for br in combo:
                        for n in br:
                            if n.startswith("V") and n not in birlesik_zaf:
                                birlesik_zaf.append(n)
                    for n in tail:
                        if n.startswith("V") and n not in birlesik_zaf:
                            birlesik_zaf.append(n)
                    target_criticality, path_risk, secondary_v2_score = _skorla_yol(birlesik_zaf, target)
                    temsili_yol = list(combo[0]) + [gate] + list(tail)
                    paths_data.append({
                        "source": combo[0][0],
                        "target": target,
                        "target_name": target,
                        "target_criticality": target_criticality,
                        "path": temsili_yol,
                        "length": len(temsili_yol) - 1,
                        "path_risk": path_risk,
                        "secondary_v2_score": secondary_v2_score,
                        "and_preconditions": {
                            "gate": gate,
                            "capabilities": req_caps,
                            "branches": [list(b) for b in combo],
                            "all_vulnerabilities": birlesik_zaf,
                        },
                    })

    paths_data.sort(key=lambda x: (x["path_risk"] is not None, x["path_risk"] if x["path_risk"] is not None else 0,
                                   x["secondary_v2_score"]), reverse=True)

    os.makedirs(os.path.dirname(output_file) if os.path.dirname(output_file) else '.', exist_ok=True)
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(paths_data, f, indent=4, ensure_ascii=False)

    logging.info(f"Başarılı! Toplam {len(paths_data)} saldırı yolu hesaplandı ve kaydedildi.")
    return paths_data


if __name__ == '__main__':
    find_attack_paths()