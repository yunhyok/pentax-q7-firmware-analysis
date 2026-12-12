import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("q7_shuffle", ROOT / "tools/check_cross_shuffle.py")
shuffle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shuffle)


class CrossShuffle(unittest.TestCase):
    def test_edges(self):
        self.assertEqual(shuffle.predict(0, 0),
                         (shuffle.WORK, 3, (5, 2, 7, 0, 4, 5, 1, 2, 0), 1381971571))
        # Seed producing a zero first draw retries the radial input.
        self.assertEqual(shuffle.predict(2088216195, 0)[:3], shuffle.predict(0, 0)[:3])
        # Third draw zero is divisible by all five divisors. Eight wins.
        self.assertEqual(shuffle.predict(80477501, 0)[0], 0x804DBD7C)
        self.assertEqual(shuffle.predict(80477501, 9)[0], 0x804DBCF0)
        with self.assertRaises(ValueError):
            shuffle.predict(0, 4)
        with self.assertRaises(ValueError):
            shuffle.replay(b"wrong image")

    def test_model_against_evidence(self):
        from collections import Counter
        data = json.loads((ROOT / "analysis/cross-shuffle.json").read_text(encoding="utf-8"))
        self.assertEqual(data["elf_sha256"], shuffle.ELF_SHA)
        self.assertEqual(len(set(shuffle.seeds())), data["seeds_per_code"])
        self.assertEqual(data["shuffle_cases"], 780)
        orders = Counter()
        for code in (0, 8, 9):
            counts = Counter()
            for seed in shuffle.seeds():
                ptr, dice, row, _ = shuffle.predict(seed, code)
                counts[hex(ptr)] += 1
                if row is not None:
                    self.assertEqual(sorted(row[6:]), [0, 1, 2])
                    self.assertEqual(row[6:], shuffle.RGB[dice])
                    orders["".join(map(str, row[6:]))] += 1
            self.assertEqual(counts, data["record_counts"][str(code)])
            self.assertEqual(counts[hex(shuffle.WORK)], 164)
        self.assertEqual(orders, data["generated_rgb_orders"])
        self.assertEqual(data["shuffle_sha256"],
                         "1f7a49407bd14c4068924af17fe5767869a791f3d1343fdc23eda0c13a9055dc")
        self.assertEqual(data["readback_cases"], 8)
        self.assertEqual(data["disabled_controls"], 2)
