"""Q7 태양광 계산의 합성 통계를 유리수와 별도의 정수 범위로 대조한다."""

from fractions import Fraction
from itertools import product
import json
from math import floor
import unittest

from tools import check_wb_scene as scene


TARGET = (13056, 15552)


def reference(point, params, d):
    divisor, n, step, bias = params
    l, u, v = point
    r = (256*l + 268*(v-u)) // divisor
    g = (256*l + 77*u - 196*v) // divisor
    b = (256*l + 305*(u+v)) // divisor
    result = []
    for k, c in [(8755, r), (26829, b)]:
        ratio = Fraction(g, c)
        if n:
            ratio = Fraction(floor(n * ratio), n)
        result.append(step * floor((k * ratio + Fraction(d, 256) + bias) / step))
    return tuple(result)


class SceneTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = scene.analyze()
        cls.rows = cls.report["models"]

    def test_report_and_model_coverage(self):
        saved = (scene.ROOT / "analysis/wb-scene.json").read_text(encoding="utf-8")
        self.assertEqual(json.loads(saved), self.report)
        cases = {(f, n, s, a) for f, n, (s, a) in
                 product((1, 256), (0, 512), ((32, 0), (32, 16), (1, 0)))}
        kept = {tuple(row["parameters"]) for row in self.rows}
        self.assertEqual(len(kept), 10)
        self.assertEqual(cases - kept, {(1, 512, 1, 0), (256, 512, 1, 0)})

    def test_skipped_blue_gain(self):
        for d in range(22):
            vals = [floor(Fraction(26829*n, 512) + Fraction(d, 256)) for n in (296, 297)]
            self.assertEqual(vals, [15510, 15562])
            self.assertTrue(vals[0] < TARGET[1] < vals[1])

    def test_witnesses(self):
        for row in self.rows:
            for d in range(22):
                self.assertEqual(reference(row["matching_input"], row["parameters"], d), TARGET)

    def test_fixed_input_and_scale(self):
        for point, field, size in [((162, 75, 26), "probe_RB", 10),
                                    ((324, 150, 52), "double_RB", 7)]:
            for d in range(22):
                pairs = [reference(point, row["parameters"], d) for row in self.rows]
                self.assertEqual(pairs, [tuple(row[field]) for row in self.rows])
                self.assertEqual(len(set(pairs)), size)
        self.assertEqual(self.report["probe_rgb"], [28340, 42151, 72277])
        self.assertEqual(self.report["probe_rgb_div256"], [110, 164, 282])
        self.assertEqual([row["parameters"] for row in self.rows if tuple(row["probe_RB"]) == TARGET],
                         [[256, 512, 32, 16]])

    def test_minimum_by_positivity(self):
        # R,G >= 256 이면 U < 4L. 두 식에서 V의 하한과 상한을 직접 구한다.
        # d=0에 맞지 않는 입력은 d 전체를 만족하지 못한다.
        count = 0
        matches = []
        for l in range(1, 163):
            t = 256*(l-1)
            for u in range(4*l):
                lo, hi = max(0, u - t//268), (77*u + t)//196
                count += max(0, hi - lo + 1)
                for v in range(lo, hi + 1):
                    r = 256*l + 268*(v-u)
                    g = 256*l + 77*u - 196*v
                    # 어느 방식이든 R의 1/512 선처리 전 비율은 (1.48, 1.5)에 든다.
                    if (148*r < 100*g and 2*g < 3*r) or (
                            148*(r//256) < 100*(g//256) and 2*(g//256) < 3*(r//256)):
                        point = (l, u, v)
                        pairs = [reference(point, row["parameters"], 0) for row in self.rows]
                        if TARGET in pairs:
                            matches.append((point, len(set(pairs))))
        self.assertEqual(count, 5287547)
        self.assertEqual(len(matches), 16)
        self.assertEqual([point for point, n in matches if n == 10], [(162, 75, 26)])

    def test_zero_component_guard(self):
        with self.assertRaises(ValueError):
            scene.output((255, 500, 750), (256, 0, 32, 0), 0)


if __name__ == "__main__":
    unittest.main()
