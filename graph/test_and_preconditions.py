"""Çoklu ön koşul (VE / AND kapısı) saldırı grafiği birim testleri (SİPER-AI)."""

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

GRAPH_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(GRAPH_DIR))

import cut_edges as ce  # noqa: E402
import find_paths as fp  # noqa: E402
import generate_edges as ge  # noqa: E402

# P_cvss = 1.0 (AV:N/AC:L/PR:N/UI:N) ve P_cvss = 0.5698 (AV:N/AC:H/PR:N/UI:N)
VEC_FULL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
VEC_HIGH_AC = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _yaz_csv(yol: Path, satirlar: list[dict]) -> None:
    with yol.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(satirlar[0].keys()))
        w.writeheader()
        w.writerows(satirlar)


class AndPreconditionGraphTest(unittest.TestCase):
    def test_coklu_on_kosul_iki_kol_saglaninca_yol_olusur_ve_olasiliklar_carpilir(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            inv = d / "inv.csv"
            edges_p = d / "edges.json"
            paths_p = d / "paths.json"
            _yaz_csv(inv, [
                {"vuln_id": "V1", "name": "Hash leak", "component": "app", "cwe_id": "CWE-200",
                 "entry_point": "api", "requires_capability": "none", "grants_capability": "cap_a",
                 "hedef": "", "hedef_gerekcesi": "", "cvss_vector": VEC_HIGH_AC, "cvss_score": "7.5", "cve_id": ""},
                {"vuln_id": "V2", "name": "Token leak", "component": "app", "cwe_id": "CWE-200",
                 "entry_point": "web", "requires_capability": "none", "grants_capability": "cap_b",
                 "hedef": "", "hedef_gerekcesi": "", "cvss_vector": VEC_HIGH_AC, "cvss_score": "7.5", "cve_id": ""},
                {"vuln_id": "V3", "name": "Admin takeover", "component": "app", "cwe_id": "CWE-285",
                 "entry_point": "api", "requires_capability": "cap_a;cap_b", "grants_capability": "admin_session",
                 "hedef": "node_target_admin", "hedef_gerekcesi": "", "cvss_vector": VEC_FULL, "cvss_score": "9.8", "cve_id": ""},
            ])

            edges = ge.generate_attack_edges(str(inv), str(edges_p))
            rels = {(e["source"], e["target"], e["relation"]) for e in edges}
            self.assertIn(("V1", "node_and_V3", "Requires (AND)"), rels)
            self.assertIn(("V2", "node_and_V3", "Requires (AND)"), rels)
            self.assertIn(("node_and_V3", "V3", "Enables (AND)"), rels)
            # Ön koşulu olduğu için V3'e doğrudan giriş kenarı atanmamalı
            self.assertFalse(any(e["target"] == "V3" and e["relation"] == "Entry Point" for e in edges))

            paths = fp.find_attack_paths(str(edges_p), str(paths_p), str(inv))
            and_paths = [p for p in paths if p.get("and_preconditions")]
            self.assertEqual(len(and_paths), 1)
            ap = and_paths[0]
            self.assertEqual(ap["target"], "node_target_admin")
            self.assertEqual(set(ap["and_preconditions"]["all_vulnerabilities"]), {"V1", "V2", "V3"})
            p_ac_h = fp.hesapla_cvss_probabilities(VEC_HIGH_AC)
            beklenen_risk = round(p_ac_h * p_ac_h * 1.0 * 10.0, 4)
            self.assertAlmostEqual(ap["path_risk"], beklenen_risk, places=4)

    def test_eksik_on_kosulda_and_kapisi_ve_yol_olusmaz(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            inv = d / "inv.csv"
            edges_p = d / "edges.json"
            paths_p = d / "paths.json"
            _yaz_csv(inv, [
                {"vuln_id": "V1", "name": "Hash leak", "component": "app", "cwe_id": "CWE-200",
                 "entry_point": "api", "requires_capability": "none", "grants_capability": "cap_a",
                 "hedef": "", "hedef_gerekcesi": "", "cvss_vector": VEC_FULL, "cvss_score": "7.5", "cve_id": ""},
                # cap_b sağlayan hiçbir zafiyet yok!
                {"vuln_id": "V3", "name": "Admin takeover", "component": "app", "cwe_id": "CWE-285",
                 "entry_point": "api", "requires_capability": "cap_a;cap_b", "grants_capability": "admin_session",
                 "hedef": "node_target_admin", "hedef_gerekcesi": "", "cvss_vector": VEC_FULL, "cvss_score": "9.8", "cve_id": ""},
            ])

            edges = ge.generate_attack_edges(str(inv), str(edges_p))
            self.assertFalse(any(e["source"] == "node_and_V3" or e["target"] == "node_and_V3" for e in edges))
            paths = fp.find_attack_paths(str(edges_p), str(paths_p), str(inv))
            self.assertFalse(any("V3" in p["path"] for p in paths))

    def test_tek_kolun_kesilmesi_tum_and_yolunu_keser(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            inv = d / "inv.csv"
            edges_p = d / "edges.json"
            paths_p = d / "paths.json"
            map_p = d / "control_mapping.csv"
            out_e = d / "edges_after.json"
            _yaz_csv(inv, [
                {"vuln_id": "V1", "name": "Hash leak", "component": "app", "cwe_id": "CWE-200",
                 "entry_point": "api", "requires_capability": "none", "grants_capability": "cap_a",
                 "hedef": "", "hedef_gerekcesi": "", "cvss_vector": VEC_FULL, "cvss_score": "7.5", "cve_id": ""},
                {"vuln_id": "V2", "name": "Token leak", "component": "app", "cwe_id": "CWE-200",
                 "entry_point": "web", "requires_capability": "none", "grants_capability": "cap_b",
                 "hedef": "", "hedef_gerekcesi": "", "cvss_vector": VEC_FULL, "cvss_score": "7.5", "cve_id": ""},
                {"vuln_id": "V3", "name": "Admin takeover", "component": "app", "cwe_id": "CWE-285",
                 "entry_point": "api", "requires_capability": "cap_a;cap_b", "grants_capability": "admin_session",
                 "hedef": "node_target_admin", "hedef_gerekcesi": "", "cvss_vector": VEC_FULL, "cvss_score": "9.8", "cve_id": ""},
            ])
            # Yalnızca V2 WAF ile engelleniyor; V1 ve V3 açık -> AND yolu yine de KESİLMELİ
            _yaz_csv(map_p, [
                {"vuln_id": "V1", "waf": "etkisiz", "sanal_yama": "etkisiz", "ids": "etkisiz", "iam": "etkisiz", "segmentasyon": "etkisiz", "yama": "etkisiz", "dayanak": "test"},
                {"vuln_id": "V2", "waf": "engeller", "sanal_yama": "etkisiz", "ids": "etkisiz", "iam": "etkisiz", "segmentasyon": "etkisiz", "yama": "etkisiz", "dayanak": "test"},
                {"vuln_id": "V3", "waf": "etkisiz", "sanal_yama": "etkisiz", "ids": "etkisiz", "iam": "etkisiz", "segmentasyon": "etkisiz", "yama": "etkisiz", "dayanak": "test"},
            ])
            ge.generate_attack_edges(str(inv), str(edges_p))
            fp.find_attack_paths(str(edges_p), str(paths_p), str(inv))
            res = ce.cut_edges(str(edges_p), str(map_p), str(paths_p), str(out_e))
            # V2'ye giden yol (1) + V1&V2 -> node_and_V3 -> V3 (1) kesildi; V1'in kendi yolu (1) açık
            self.assertEqual(res["path_status_counts"]["kesildi"], 2)
            self.assertEqual(res["path_status_counts"]["acik"], 1)


if __name__ == "__main__":
    unittest.main()
