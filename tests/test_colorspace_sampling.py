"""Independent checks for horizontal source selection at a 48×48 request."""

from fractions import Fraction
import json
import unittest

from tools import check_colorspace_sampling as sample


class SamplingTests(unittest.TestCase):
    def test_public_result(self):
        data = sample.result()
        saved = (sample.DATA / "colorspace-sampling.json").read_text(encoding="utf-8")
        self.assertEqual(data, json.loads(saved))
        self.assertEqual(data["srgb"]["output_columns"], 85)
        self.assertEqual(data["srgb"]["different_x"], [97, 100, 103, 106, 109, 112, 147])

    def test_exact_and_truncated_ties(self):
        self.assertEqual(sample.compare(2), ([1], [], 1))
        self.assertEqual(sample.compare(4), ([0, 1, 3], [[1, 1, 2]], 1))
        with self.assertRaises(ValueError):
            sample.compare(1)

    def test_closed_form(self):
        # For 2 <= w <= 64 the Q16 error cannot cross a non-integer center.
        # An exact integer shifts left iff the step is not representable in Q16.
        total = shifted = 0
        for w in range(2, 65):
            cols, diff, _ = sample.compare(w)
            ratio = Fraction(w, len(cols))
            representable = 65536 % ratio.denominator == 0
            for j, col in enumerate(cols):
                center = (j + Fraction(1, 2)) * ratio
                left = center.denominator == 1 and not representable
                self.assertEqual(col, int(center) - left, (w, j))
            expected = w // 4 if w % 4 == 0 else int(w > 2 and w % 8 == 2)
            self.assertEqual(len(diff), expected, w)
            total += len(cols)
            shifted += expected
        self.assertEqual((total, shifted), (1536, 143))
