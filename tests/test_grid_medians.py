"""81개 표본을 직접 펼치고 정수 격자 연산으로 Vibrant의 네 방향을 다시 비교한다."""

from collections import Counter
from fractions import Fraction
from itertools import combinations, permutations, product
import json
from pathlib import Path
import tempfile
import unittest

from tools import check_grid_medians as check


def reference_groups():
    rows = list(permutations(range(3)))
    triples = {tuple(sorted(zip(*parts))) for parts in product(rows, repeat=3)}
    latin = {tuple((r, g, square[r][g]) for r, g in product(range(3), repeat=2))
             for square in product(rows, repeat=3)
             if all(len(set(col)) == 3 for col in zip(*square))}
    return {"three_colors": triples, "latin_square": latin}


def integer_render(center, step, levels, curve, nodes, method):
    # 좌표는 1/10000 단위의 기본 감마 출력이다. 여기서 쓰는 칸은 모두 폭 512다.
    width = 512 * 10000
    cell, parts = [], []
    for x, k in zip(center, levels):
        t, u = divmod(x*4095 + (k-1)*step*10000, 10000)
        low, part = divmod((10000-u)*curve[t] + u*curve[t+1], width)
        if low >= 7:
            raise ValueError("마지막 격자 칸은 별도 계산 필요")
        cell.append(low)
        parts.append(part)

    # 같은 문턱값을 세 축에 적용할 때 꼭짓점별로 선택되는 구간의 길이.
    start = list(map(int, method[:3]))
    sums = [0, 0, 0]
    for bits in product((0, 1), repeat=3):
        lo, hi = 0, width
        for bit, init, part in zip(bits, start, parts):
            cut = width-part if init else part
            if bit == init:
                lo = max(lo, cut)
            else:
                hi = min(hi, cut)
        node = nodes[tuple(i+b for i, b in zip(cell, bits))]
        for j in range(3):
            sums[j] += max(0, hi-lo)*node[j]

    r, g, b = sums
    den = width*4095*256
    y = (77*r + 150*g + 29*b)*255
    cb = (128*(b-g) - 43*(r-g))*255
    cr = (128*(r-g) - 21*(b-g))*255
    gain = min(55*den, 255*den-y)
    values = []
    for chroma in (1402000*cr, -344136*cb-714136*cr, 1772000*cb):
        a, b = y*55*den*1000000 + gain*chroma, 55*den*den*1000000
        if 2*(a % b) == b:
            raise ValueError("반올림 동점")
        values.append((2*a+b)//(2*b))
    return values


class MedianTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = check.analyze()
        cls.groups = reference_groups()
        cls.patches = cls.report["patches"]

    def test_histograms(self):
        for family, groups in check.arrangements().items():
            self.assertEqual(len(groups), 36 if family == "three_colors" else 12)
            self.assertEqual(set(groups), self.groups[family])
            for group in groups:
                samples = group * (81//len(group))
                for column in zip(*samples):
                    self.assertEqual(Counter(column), {0: 27, 1: 27, 2: 27})
                if family == "latin_square":
                    for i, j in combinations(range(3), 2):
                        self.assertEqual(Counter((p[i], p[j]) for p in samples),
                                         dict.fromkeys(product(range(3), repeat=2), 9))

    def test_original_comparison(self):
        source = check.diag.grid.DATA / "grid-diagonals.json"
        prior = json.loads(source.read_text(encoding="utf-8"))["other_diagonal_strictly_closer_at_center"]
        self.assertEqual([(x["mode"], x["patch"]) for x in prior], [("vibrant", 11), ("vibrant", 14)])
        for item in prior:
            row = self.patches[str(item["patch"])]
            self.assertEqual(row["target_rgb8"], item["camera"])
            for m, (rgb, score) in item["rgb_and_error"].items():
                self.assertEqual(row["center_only"]["median_rgb8"][m], rgb)
                self.assertEqual(row["center_only"]["l1"][m], score)

    def test_first_steps_and_all_scores(self):
        tables = check.diag.grid.read_public("color-engine-tables.json")
        curve = check.diag.patch.basic_gamma(tables)
        nodes = check.diag.make_grid(tables, "vibrant")
        yc = tables["ycbcr_s16"]["arcnwYCbCrConversionMatrixDefault"]["values"]
        for i, steps in (("11", (15, 51)), ("14", (5, 19))):
            patch = self.patches[i]
            for family, limit in zip(("three_colors", "latin_square"), steps):
                data = patch[family]
                self.assertEqual(data["first_strict_000_111_step"], limit)
                for step in range(1, limit+1):
                    rgb = {p: {m: integer_render(patch["center_1e4"], step, p, curve, nodes, m)
                               for m in check.diag.DIAGONALS} for p in product(range(3), repeat=3)}
                    for levels, values in rgb.items():
                        raw = [x + Fraction((k-1)*step, 4095)
                               for x, k in zip(check.diag.INPUTS[int(i)], levels)]
                        self.assertEqual(check.render(raw, curve, nodes, yc), values)
                    counts = Counter()
                    for group in self.groups[family]:
                        samples = group * (81//len(group))
                        values = {m: [sorted(rgb[p][m][k] for p in samples)[40] for k in range(3)]
                                  for m in check.diag.DIAGONALS}
                        errors = {m: sum(abs(v-t) for v, t in zip(out, patch["target_rgb8"]))
                                  for m, out in values.items()}
                        winners = [m for m in errors if errors[m] == min(errors.values())]
                        counts[winners[0] if len(winners) == 1 else "tie"] += 1
                        result = check.evaluate(group, rgb, patch["target_rgb8"])
                        self.assertEqual(result["median_rgb8"], values)
                        self.assertEqual(result["l1"], errors)
                        if step == limit:
                            for name in ("same_as_center", "reversal"):
                                if result["levels_rgb"] == data[name]["levels_rgb"]:
                                    self.assertEqual(data[name], result)
                    if step < limit:
                        self.assertEqual(counts["000-111"], 0)
                    else:
                        self.assertGreater(counts["000-111"], 0)
                        self.assertEqual(counts, data["counts_at_first_step"])

    def test_recorded_witnesses(self):
        for patch in self.patches.values():
            for family, groups in self.groups.items():
                data = patch[family]
                for name in ("same_as_center", "reversal"):
                    columns = [list(map(int, s)) for s in data[name]["levels_rgb"]]
                    self.assertIn(tuple(zip(*columns)), groups)
                self.assertEqual(data["same_as_center"]["median_rgb8"], patch["center_only"]["median_rgb8"])
                self.assertEqual(data["reversal"]["winner"], "000-111")
                self.assertNotEqual(data["same_as_center"]["winner"], "000-111")

    def test_json_and_invalid_chart(self):
        path = check.diag.grid.DATA / "grid-medians.json"
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), self.report)
        with tempfile.TemporaryDirectory() as folder:
            bad = Path(folder) / "chart.json"
            bad.write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unexpected chart"):
                check.analyze(bad)


if __name__ == "__main__":
    unittest.main()
