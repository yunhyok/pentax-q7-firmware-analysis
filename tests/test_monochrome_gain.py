"""Check the Q7 gain exclusion with integer interpolation and a coverage test."""

from collections import Counter
from fractions import Fraction as F
from itertools import product
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools import check_monochrome_gain as gain


def integer_y(model, pixel, gains):
    # Use one integer denominator for all three coordinates, including the
    # final grid cell of width 511. Integrate the value of the vertex selected
    # by a moving threshold on the three fractional coordinates.
    raw = [min(F(1), x * g) * 4095 for x, g in zip(pixel, gains)]
    den = 1
    for x in raw:
        den *= x.denominator
    cell = den * 512 * 511
    base, parts = [], []
    for x in raw:
        i, w = divmod(int(den * x), den)
        code = (den - w) * model.basic[i] + w * model.basic[min(4095, i + 1)]
        axis = code * 511 + max(0, code - 3584 * den)
        k = min(7, axis // cell)
        base.append(k)
        parts.append(axis - k * cell)
    knots = sorted({0, *parts, cell})
    grid = gain.luma.patch.grid
    total = 0
    for a, b in zip(knots, knots[1:]):
        rgb = tuple(grid.AXIS[k + (p >= b)] for k, p in zip(base, parts))
        r, g, blue = grid.stages(rgb, model.row, model.delta, model.lut, model.gamma)[2]
        total += (b - a) * (77 * r + 150 * g + 29 * blue)
    return F(total * 255, cell * 256 * 4095)


def add_box(delta, lo, hi, sign):
    # Mixed finite differences of the half-open box indicator. Prefix sums
    # recover the coverage everywhere. The tested boxes also include faces.
    for bits in product((0, 1), repeat=3):
        point = tuple((lo, hi)[bit][j] for j, bit in enumerate(bits))
        delta[point] += sign * (-1) ** sum(bits)


class MonochromeGainTests(unittest.TestCase):
    def setUp(self):
        self.model = gain.luma.patch.Monochrome()
        self.saved = json.loads((gain.luma.patch.grid.DATA / "monochrome-gain.json").read_bytes())

    def test_all_bounds_and_coverage(self):
        targets = {20: 223, 23: 102}
        counts, delta = Counter(), Counter()
        add_box(delta, (0,) * 3, (16,) * 3, -1)
        for lo, hi, depth, index, value in gain.exclusions(self.model, targets):
            self.assertTrue(all(0 <= a < b <= 16 for a, b in zip(lo, hi)))
            self.assertLessEqual(depth, 31)
            add_box(delta, lo, hi, 1)
            counts[index] += 1
            if index == 23:
                pixel = [F(v, 20000) for v in (1829, 1917, 2063)]
                self.assertEqual(value, integer_y(self.model, pixel, lo))
                self.assertGreater(value, F(205, 2))
            else:
                pixel = [F(v, 20000) for v in (11545, 11805, 12285)]
                self.assertEqual(value, integer_y(self.model, pixel, hi))
                self.assertLess(value, F(445, 2))
        self.assertEqual(counts, {20: 832, 23: 911})
        self.assertFalse(any(delta.values()))

    def test_controls_and_examples(self):
        controls = self.saved["pair_controls"]
        self.assertEqual([c["rounded_y_minus_camera"] for c in controls],
                         [{"20": 0, "23": 3}, {"20": -3, "23": 0}])
        for example, full in zip(self.saved["pair_examples"], self.saved["full_chart"]):
            self.assertEqual(example["witnesses"], full["witnesses"])
            gains = tuple(F(str(g)) for g in example["gains_rgb"])
            for index, pixel in gain.PAIR.items():
                values = {round(integer_y(self.model, [x + F(s, 20000) for x, s in zip(pixel, signs)],
                                          gains)) for signs in product((-1, 0, 1), repeat=3)}
                self.assertEqual(values, {222 if index == 20 else 103})
            errors = full["rounded_y_minus_camera"]
            self.assertEqual(set(map(int, errors)), set(range(1, 25)))
            self.assertEqual(Counter(map(str, errors.values())), full["error_counts"])
            self.assertEqual(max(map(abs, errors.values())), 1)

    def test_gain_domain_and_cap(self):
        for pixel in gain.PAIR.values():
            for g in product((0, 1, 16, 1000), repeat=3):
                for sign in (-1, 1):
                    self.assertEqual(gain.at_corner(self.model, pixel, g, sign),
                                     gain.at_corner(self.model, pixel, tuple(min(v, 16) for v in g), sign))
        with self.assertRaisesRegex(ValueError, "nonnegative"):
            gain.at_corner(self.model, gain.PAIR[20], (1, 1, -1), 1)
        with patch.object(gain, "CAP", 10), self.assertRaisesRegex(ValueError, "saturate"):
            next(gain.exclusions(self.model, {20: 223, 23: 102}))

    def test_report_and_chart_guard(self):
        del self.saved["full_chart"]
        self.assertEqual(gain.analyze(), self.saved)
        with tempfile.TemporaryDirectory() as folder:
            chart = Path(folder) / "bad.json"
            chart.write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "unexpected chart"):
                gain.analyze(chart)


if __name__ == "__main__":
    unittest.main()
