"""Independent checks of the Q7 1.01 Monochrome patch bounds."""

from fractions import Fraction as F
from itertools import combinations_with_replacement, permutations, product
import json
from pathlib import Path
import tempfile
import unittest

from tools import check_monochrome_luma as luma


class MonochromeLumaTests(unittest.TestCase):
    def setUp(self):
        self.model = luma.patch.Monochrome()
        self.report = json.loads((luma.patch.grid.DATA / "monochrome-luma.json").read_bytes())
        record = luma.patch.grid.read_public("q7-color-validation.json")
        photo, = (p for p in record["in_camera_developments"]["jpegs"].values()
                  if p["custom_image"] == "monochrome")
        self.targets = photo["target_srgb_255"]

    def test_every_tetrahedron(self):
        # Walk all 512 cubes x 6 orderings. Check the three slopes of
        # the interpolant in each, independently of the grid-edge loop.
        model = self.model
        m = luma.patch.grid
        codes = {}
        for v in product(range(9), repeat=3):
            rgb = tuple(m.AXIS[i] for i in v)
            r, g, b = m.stages(rgb, model.row, model.delta, model.lut, model.gamma)[2]
            codes[v] = 77 * r + 150 * g + 29 * b
        edges = {}
        for base in product(range(8), repeat=3):
            for offset in permutations((F(1, 4), F(1, 2), F(3, 4))):
                pos = [x + y for x, y in zip(base, offset)]
                vertices, weights = luma.patch.tetrahedron(pos)
                y = codes[base]
                for a, b in zip(vertices, vertices[1:]):
                    axis, = (i for i in range(3) if a[i] != b[i])
                    edges[a, b] = codes[b] - codes[a]
                    y += offset[axis] * edges[a, b]
                self.assertEqual(y, sum(w * codes[v] for w, v in zip(weights, vertices)))
        self.assertEqual((len(edges), min(edges.values())), (1944, 179))
        self.assertEqual(luma.certify_order(model), self.report["monotonicity"])
        model.basic[1] = -1
        with self.assertRaisesRegex(ValueError, "gamma"):
            luma.certify_order(model)

    def test_extrema_and_gain_split(self):
        for gain in (F(1), F("1.034"), F("1.04")):
            bands = luma.measure(self.model, luma.WITNESSES, self.targets, gain)
            for i, rgb in luma.WITNESSES.items():
                values = [self.model.sample([(v + s * F(1, 20000)) * gain
                                             for v, s in zip(rgb, signs)]).y
                          for signs in product((-1, 0, 1), repeat=3)]
                self.assertEqual((min(values), max(values)), (bands[i].lo, bands[i].hi))
            if gain == 1:
                self.assertLess(bands[12].hi, bands[6].lo)
                self.assertEqual((round(bands[12].lo), round(bands[6].hi)), (202, 202))
                self.assertEqual((bands[12].target, bands[6].target), (206, 204))
            elif gain == F("1.034"):
                self.assertLess(bands[9].hi, F("172.5"))
                self.assertGreater(bands[23].lo, F("103.5"))
                self.assertEqual((bands[9].target, bands[23].target), (174, 102))
            else:
                self.assertLess(bands[6].hi, bands[12].lo)

    def test_integer_curve_by_exhaustion(self):
        # Include odd drops, repeated targets and multiple inversions.
        candidates = list(combinations_with_replacement(range(4), 4))
        for targets in product(range(4), repeat=4):
            bands = {i: luma.Band(i, t, F(i), F(i), F(i)) for i, t in enumerate(targets)}
            stats = luma.summarize(bands)
            expected = min(max(abs(t - u) for t, u in zip(targets, seq)) for seq in candidates)
            self.assertEqual(stats["min_worst_abs_error_nondecreasing_curve"], expected)
        bands[0] = bands[0]._replace(hi=F(1))
        with self.assertRaisesRegex(ValueError, "overlapping"):
            luma.summarize(bands)

    def test_saved_orders_against_camera(self):
        # Validate the two reported rankings independently of the optional
        # chart file. Recomputing the raw inputs requires --chart.
        for gain, stats in self.report["full_chart_by_gain"].items():
            order = stats["order_low_to_high"]
            self.assertEqual(sorted(order), list(range(1, 25)))
            corrections = dict(stats["curve_changes_from_camera_patch_and_level"])
            self.assertEqual(corrections, {12: 205, 6: 205} if gain == "1.0" else {})
            levels = [corrections.get(i, self.targets[i-1][0]) for i in order]
            self.assertEqual(levels, sorted(levels))

    def test_report_and_chart_guard(self):
        del self.report["full_chart_by_gain"]
        self.assertEqual(luma.analyze(), self.report)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bad.json"
            path.write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "unexpected chart"):
                luma.analyze(path)


if __name__ == "__main__":
    unittest.main()
