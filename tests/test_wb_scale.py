"""합성 통계 배수 검사의 유리수 대조와 530배 이상에서의 독립 상하한 검사."""

from fractions import Fraction
import json
from math import floor
import unittest

from tools import check_wb_scale as scale


def z(ratio, k, grid, d):
    if grid:
        ratio = Fraction(floor(512 * ratio), 512)
    return floor(k * ratio + Fraction(d, 256))


def reference(n, divisor, d):
    r, g, b = (n * v // divisor for v in (28340, 42151, 72277))
    pairs = []
    for grid in (False, True):
        a = z(Fraction(g, r), 8755, grid, d)
        b_gain = z(Fraction(g, b), 26829, grid, d)
        for bias in (0, 16):
            pairs.append([v + bias - (v + bias) % 32 for v in (a, b_gain)])
        if not grid:
            pairs.append([a, b_gain])
    return pairs


class ScaleTest(unittest.TestCase):
    def test_report(self):
        saved = (scale.ROOT / "analysis/wb-scale.json").read_text(encoding="utf-8")
        self.assertEqual(json.loads(saved), scale.analyze())

    def test_scanned_pairs(self):
        doc = json.loads((scale.ROOT / "analysis/wb-scene.json").read_text(encoding="utf-8"))
        for n in range(1, 530):
            rgb = [v*n for v in doc["probe_rgb"]]
            for d in range(22):
                pairs = [scale.gain(rgb, row["parameters"], [8755, 26829], d)
                         for row in doc["models"]]
                self.assertEqual(pairs, reference(n, 1, d) + reference(n, 256, d))
                distinct = len({tuple(pair) for pair in pairs})
                self.assertEqual(distinct == 10, n == 1)
                self.assertEqual([13056, 15552] in pairs, n == 1)
                if n > 256:
                    extra = (n == 270 and d >= 20) or (n == 273 and d >= 6)
                    self.assertEqual(distinct, 6 if extra else 5)

    def test_tail_bounds(self):
        # 0~255의 나머지를 각각 가장 불리하게 놓은 경계가 530배 이후 좁아진다.
        g = 530 * 42151
        for c, k in ((530 * 28340, 8755), (530 * 72277, 26829)):
            lower, upper = Fraction(g - 255, c), Fraction(g, c - 255)
            for grid in (False, True):
                for d in range(22):
                    self.assertEqual(z(lower, k, grid, d), z(upper, k, grid, d))


if __name__ == "__main__":
    unittest.main()
