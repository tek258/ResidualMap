"""ai/duyarlilik_analizi.py birim testleri."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import duyarlilik_analizi as da  # noqa: E402


class DuyarlilikAnaliziTest(unittest.TestCase):
    def test_zafiyet_duyarliligi_ilk10_sabit(self):
        satirlar = da.zafiyet_duyarliligi()
        self.assertEqual(len(satirlar), 5)
        self.assertEqual(satirlar[0]["top10_degisim"], 0)
        for r in satirlar:
            self.assertEqual(r["top10_degisim"], 0)

    def test_yol_ve_plan_duyarliligi_yuksek_korelasyon(self):
        sonuclar = da.yol_ve_plan_duyarliligi(butceler=(8, 16, 24))
        self.assertEqual(len(sonuclar), 5)
        baz = sonuclar[0]
        self.assertAlmostEqual(baz["spearman_once"], 1.0, places=6)
        self.assertAlmostEqual(baz["spearman_sonra"], 1.0, places=6)
        self.assertAlmostEqual(baz["yol_riski_sonra"], 101.44, places=1)
        self.assertGreater(sonuclar[-1]["yol_riski_sonra"], baz["yol_riski_sonra"])
        # ±%25 ve sert ayrım senaryolarında sıralama kararlılığı yüksek olmalı
        for r in sonuclar[1:4]:
            self.assertGreaterEqual(r["spearman_sonra"], 0.97)
            self.assertEqual(r["top10_ortusme"], 10)


if __name__ == "__main__":
    unittest.main()
