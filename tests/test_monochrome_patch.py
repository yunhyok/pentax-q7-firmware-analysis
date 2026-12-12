"""Independent checks of the Monochrome patch calculation and its input box."""

from fractions import Fraction as F
from itertools import product
import json
from pathlib import Path
import tempfile
import unittest

from tools import check_monochrome_patch as patch


class MonochromePatchTests(unittest.TestCase):
    def setUp(self):
        self.model = patch.Monochrome()

    def test_address_gamma(self):
        basic = self.model.basic
        self.assertEqual([basic[i] for i in (256, 512, 1024, 2048)], [1299, 1917, 2530, 3181])
        self.assertEqual([next(i for i, x in enumerate(basic) if x >= k * 512)
                          for k in range(8)], list(patch.grid.AXIS[:-1]))
        self.assertEqual(basic[1136:1139], [2620, 2621, 2622])
        self.assertEqual(basic[1171:1173], [2647, 2647])
        self.assertEqual(basic[1742:1745], [3014, 3015, 3015])

    def test_blue_flower_without_generic_interpolator(self):
        # On this input B > G > R. Integrate the three edge differences
        # directly. The public 12-bit samples straddle two gamma knots.
        r = (F(2621) + F(1815, 10000) - 2560) / 512
        g = F(2647 - 2560, 512)
        b = (F(3014) + F(832, 1000) - 2560) / 512
        codes = [2696 + b * (first - 2696) + g * (second - first) + r * (3305 - second)
                 for first, second in ((2729, 3197), (2728, 3198), (2730, 3198))]
        red, green, blue = [F(255, 4095) * x for x in codes]
        y = (77 * red + 150 * green + 29 * blue) / 256
        cb = (128 * (blue - green) - 43 * (red - green)) / 256
        cr = (128 * (red - green) - 21 * (blue - green)) / 256
        expected = [y + F("1.402") * cr, y - F("0.344136") * cb - F("0.714136") * cr,
                    y + F("1.772") * cb]
        observed = self.model.sample(patch.BLUE_FLOWER)
        self.assertEqual(patch.render(observed), expected)
        self.assertEqual(patch.rounded(expected), [175, 175, 176])
        self.assertEqual(sum(observed.weights), 1)
        self.assertEqual(patch.chroma_gain(y), 1)

    def test_bounds_with_interior_knots(self):
        # Split the box at every 12-bit gamma knot. Include points on both
        # sides of B=1743 even though its slope changes to zero there.
        axes = [[x - patch.HALF_STEP, x + patch.HALF_STEP] for x in patch.BLUE_FLOWER]
        axes[0].append(F(1137, 4095))
        axes[2].append(F(1743, 4095))
        outputs = [patch.render(self.model.sample(p)) for p in product(*axes)]
        bounds = self.model.bounds(patch.BLUE_FLOWER)
        self.assertEqual(bounds, [(min(col), max(col)) for col in zip(*outputs)])
        self.assertTrue(bounds[0][1] < F("175.5") and bounds[1][1] < F("175.5"))
        self.assertGreater(bounds[2][0], F("175.50835"))

    def test_controls(self):
        for col, level in enumerate([175, 175, 176]):
            control = self.model.sample(patch.BLUE_FLOWER, common=col)
            self.assertEqual(control.offsets, [0, 0, 0])
            self.assertEqual(patch.rounded(patch.render(control)), [level] * 3)

    def test_highlights_and_invalid_bounds(self):
        self.assertEqual(patch.chroma_gain(200), 1)
        self.assertEqual(patch.chroma_gain(211), F(4, 5))
        self.assertEqual(patch.chroma_gain(255), 0)
        rgb = (F("0.54"), F("0.62"), F("0.78"))
        bounds = self.model.bounds(rgb)
        for x in product((-1, 0, 1), repeat=3):
            sample = self.model.sample([v + s * patch.HALF_STEP for v, s in zip(rgb, x)])
            self.assertGreater(sample.y, 200)
            for val, (lo, hi) in zip(patch.render(sample), bounds):
                self.assertTrue(lo <= val <= hi)
        with self.assertRaisesRegex(ValueError, "tetrahedron"):
            self.model.bounds((F("0.2777"),) * 3)
        self.model.basic[1137] = 0
        with self.assertRaisesRegex(ValueError, "non-monotone"):
            self.model.bounds(patch.BLUE_FLOWER)

    def test_local_report_and_source_guard(self):
        report = json.loads((patch.grid.DATA / "monochrome-patch.json").read_bytes())
        del report["full_chart"]  # Separate, optional public input
        self.assertEqual(patch.analyze(), report)
        with tempfile.TemporaryDirectory() as folder:
            bad = Path(folder) / "chart.json"
            bad.write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "unexpected chart"):
                patch.analyze(bad)


if __name__ == "__main__":
    unittest.main()
