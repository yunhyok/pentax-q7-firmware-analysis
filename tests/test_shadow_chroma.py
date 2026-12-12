"""Independent boundary and integer checks for the Q7 public shadow model."""

from bisect import bisect_right
from fractions import Fraction
from itertools import product
import json
from pathlib import Path
import tempfile
import unittest

from tools import check_shadow_chroma as shadow


class ShadowChromaTests(unittest.TestCase):
    def setUp(self):
        self.tables = shadow.read_tables()
        self.lut = self.tables["chroma_suppression_u16"]["arwCChromaSuppressionRatioLut"]["values"]

    def test_published_results(self):
        path = shadow.DATA / "shadow-chroma.json"
        self.assertEqual(shadow.analyze(self.tables), json.loads(path.read_text(encoding="utf-8")))

    def test_reachable_weights_and_endpoints(self):
        # Project by index parity instead of enumerating the green formula.
        selected = self.lut[::2] + self.lut[-1:]
        self.assertEqual((len(selected), len(set(selected))), (1025, 897))
        self.assertEqual(selected[:129], [8192] * 129)
        self.assertTrue(all(a > b for a, b in zip(selected[128:], selected[129:])))
        self.assertEqual(selected, [shadow.weight(self.lut, 256 - i) for i in range(1025)])
        self.assertLess(self.lut[261], self.lut[262])
        self.assertEqual(sum(b > a for a, b in zip(self.lut, self.lut[1:])), 15)
        for green, expected in ((257, 8192), (128, 8192), (127, 8184), (0, 7168),
                                (-767, 4098), (-768, 4096), (-4095, 4096)):
            self.assertEqual(shadow.weight(self.lut, green), expected)

    def test_count_by_integer_inequalities(self):
        result = shadow.analyze(self.tables)["natural"]
        axis = shadow.AXIS
        blues = [62 * b for b in axis]
        for group in result["by_input_green"]:
            green = group["input_green"]
            # For dot = a - 62B, trunc(dot/256) < 128 iff 62B > a - 32768.
            # Likewise, trunc(dot/256) <= -768 iff 62B >= a + 196608.
            offsets = [403 * green - 85 * r for r in axis]
            count = sum(9 - bisect_right(blues, a - 32768) for a in offsets)
            half = sum(9 - bisect_right(blues, a + 196607) for a in offsets)
            self.assertEqual((count, half), (group["below_unity"], group["half"]))
        self.assertEqual((result["nodes"], result["below_unity"], result["half"]), (729, 315, 101))

    def test_change_by_exact_rational_arithmetic(self):
        # Use the full Cb and Cr rows. With 0 <= w < 1 any nonzero integer shrinks.
        changed = different = 0
        for red, green, blue in product(shadow.AXIS, repeat=3):
            r = int(Fraction(352 * red - 108 * green + 12 * blue, 256))
            raw_g = Fraction(403 * green - 85 * red - 62 * blue, 256)
            g = int(raw_g)
            b = int(Fraction(391 * blue - 135 * green, 256))
            cb = int(Fraction(-173 * r - 339 * g + 512 * b, 1024))
            cr = int(Fraction(512 * r - 429 * g - 83 * b, 1024))
            changed += g < 128 and (cb, cr) != (0, 0)
            # Only negative nonintegral values outside the half plateau differ.
            different += -768 < raw_g < 0 and raw_g.denominator > 1
        result = shadow.analyze(self.tables)["natural"]
        self.assertEqual((changed, different), (313, 177))
        self.assertEqual(changed, result["changed_cb_or_cr"])
        self.assertEqual(different, result["floor_green_instead_of_truncating"]["different_weights"])
        self.assertEqual(result["below_unity_unchanged_chroma"], [[0, 0, 0], [75, 75, 75]])

    def test_rounding_witness(self):
        dot = -85 * 1060 + 403 * 179 - 62 * 2876
        self.assertEqual(dot, -196275)
        self.assertEqual(shadow.weight(self.lut, shadow.trunc_div(dot, 256)), 4100)
        self.assertEqual(shadow.weight(self.lut, dot >> 8), 4098)

    def test_reject_changed_sources(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "altered.json"
            path.write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unexpected Q7"):
                shadow.read_tables(path)
        self.tables["matrix_sets_6_s16"]["cnsMakeUpMatrixNatural6"]["values"][-1] -= 1
        with self.assertRaisesRegex(ValueError, "six regions"):
            shadow.analyze(self.tables)
