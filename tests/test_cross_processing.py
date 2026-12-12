import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("q7_cross", ROOT / "tools/check_cross_processing.py")
cp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cp)


class CrossProcessing(unittest.TestCase):
    def test_first_word_selects_whole_source(self):
        tables = ((10, 11), (20, 21), (30, 31))
        for b in ((1, 1), (65535, 0)):
            for c in ((1, 0), (65535, 1)):
                result = cp.compose(tables, (2, 0, 1), (0, 1), b, c)
                self.assertEqual(result, ((30, 31), (10, 11) if b[0] == 65535 else (11, 11),
                                          (20, 21) if c[0] == 65535 else (21, 20)))

    def test_evidence(self):
        data = json.loads((ROOT / "analysis/cross-processing.json").read_text(encoding="utf-8"))
        self.assertEqual(data["e04_sha256"], cp.E04_SHA)
        self.assertEqual([x["rgb_indices"] for x in data["presets"]], [[0, 1, 2], [2, 1, 0], [2, 0, 1]])
        self.assertEqual(len({x["grid_sha256"] for x in data["presets"]}), 3)
        self.assertEqual(data["direct_u16_matches"], 12 * 3 * 4096)
        self.assertEqual(data["setup_u16_matches"], 3 * 3 * 4096)
        self.assertEqual(data["grid_rgb_nodes_checked"], 3 * 729)

    def test_reject_wrong_firmware(self):
        with self.assertRaises(ValueError):
            cp.replay(b"not E04")
