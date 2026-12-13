"""모든 배제 구간의 입력과 반례를 별도 정수식으로 검사하고 64개 배치를 직접 비교한다."""

from itertools import combinations, product
import json
import unittest

from tools import check_grid_joint as joint

diag = joint.diag
DIRECTIONS = tuple(diag.DIAGONALS)


def reference(grid, curve, pixel, direction, strict=False):
    """사면체 순서 대신 공통 문턱값 구간을 나눠 꼭짓점을 결정한다."""
    cell, parts = zip(*(divmod(curve[x], 512) for x in pixel))
    start = tuple(map(int, direction[:3]))
    cuts = [512-x if bit else x for bit, x in zip(start, parts)]
    ends = sorted({0, 512, *cuts})
    r = g = b = 0
    for lo, hi in zip(ends, ends[1:]):
        v = tuple(i+(bit ^ (lo < x)) for i, bit, x in zip(cell, start, cuts))
        red, green, blue = grid[v]
        r += (hi-lo)*red
        g += (hi-lo)*green
        b += (hi-lo)*blue
    y, cb, cr = 77*r+150*g+29*b, -43*r-85*g+128*b, 128*r-107*g-21*b
    den = 4095*256*512*1000000
    if 255*y*1000000 >= 200*den:
        raise ValueError("하이라이트 구간")
    out = []
    for chroma in (1402000*cr, -344136*cb-714136*cr, 1772000*cb):
        value = 255*(1000000*y+chroma)
        if strict and not 0 <= value <= 255*den:
            raise ValueError("합성 입력의 RGB 범위 초과")
        integer, rem = divmod(value, den)
        if 2*rem == den:
            raise ValueError("반올림 동점")
        out.append(integer+(2*rem > den))
    return tuple(out)


class GridJoint(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = joint.analyze()
        tables = diag.grid.read_public("color-engine-tables.json")
        cls.curve = diag.patch.basic_gamma(tables)
        cls.grids = {m: diag.make_grid(tables, m) for m in diag.MODES}
        cls.yc = tables["ycbcr_s16"]["arcnwYCbCrConversionMatrixDefault"]["values"]

    def test_saved(self):
        saved = json.loads((diag.grid.DATA / "grid-joint.json").read_text(encoding="utf-8"))
        self.assertEqual(self.report, saved)
        self.assertEqual(self.report["centers_excluded"], 15615375)
        self.assertEqual(self.report["witness_boxes"], 131273)

    def test_all_witnesses_and_no_holes(self):
        remaining = self.report["g0_remaining_cells"]
        self.assertEqual(self.report["g0_cells_below_two"], 24)
        self.assertEqual(len(remaining), 9)
        for cell in joint.limits.CELLS:
            if str(cell) not in remaining:
                continue
            axes = [[x for x, code in enumerate(self.curve) if code//512 == i] for i in cell]
            rows = {(r, g): 0 for r, g in product(*axes[:2])}
            target = sum(1 << b for b in axes[2])
            for box, mode, pair in joint.cover(cell, self.curve, self.grids, self.yc):
                self.assertIn(mode, ("bright", "vibrant"))
                self.assertNotEqual(pair[0][0], pair[1][0])
                for index, pixel, rgb in pair:
                    self.assertEqual(tuple(self.curve[x]//512 for x in pixel), cell)
                    for x, (lo, hi) in zip(pixel, box):
                        self.assertTrue(x-2 <= lo <= hi <= x+2)
                    self.assertEqual(reference(self.grids[mode], self.curve, pixel, DIRECTIONS[index]), rgb)
                for x, y in zip(pair[0][2], pair[1][2]):
                    self.assertLessEqual(abs(x-y), 2)
                # 각 (R,G) 행에 B 인덱스를 표시한다. 같은 위치를 두 번 세거나 빼먹으면 실패한다.
                (ra, rb), (ga, gb), (ba, bb) = box
                mask = (1 << (bb+1)) - (1 << ba)
                for row in product(range(ra, rb+1), range(ga, gb+1)):
                    if rows[row] & mask:
                        self.fail("입력 범위 중복")
                    rows[row] |= mask
            self.assertEqual(set(rows.values()), {target})

    def test_pair_distances(self):
        rows = self.report["common_probes"] + [self.report["additional_bright_first"]]
        for row in rows:
            for mode, grid in self.grids.items():
                values = {k: set() for k in DIRECTIONS}
                for raw in product(*(range(x-2, x+3) for x in row["rgb12"])):
                    self.assertEqual([self.curve[x]//512 for x in raw], row["cell"])
                    for d in DIRECTIONS:
                        values[d].add(reference(grid, self.curve, raw, d, strict=True))
                distances = [min(max(abs(x-y) for x, y in zip(a, b))
                                 for a, b in product(values[i], values[j]))
                             for i, j in combinations(DIRECTIONS, 2)]
                self.assertEqual(distances, row["pair_distances"][mode])

    def test_layouts_and_missing_probe(self):
        # 24패치 뒤 남은 층 일곱 묶음 중 큰 묶음을 0으로 고정한다.
        def direction(bits):
            return next(k for k in DIRECTIONS if bits in (k[:3], k[-3:]))

        layouts = []
        for r0, g0, b0, one, g2, b2 in product("01", repeat=6):
            a = direction("0"+g0+b0)
            layouts.append((a, a, direction(r0+one+b2), direction("0"+g2+b2), a))
        self.assertEqual(len(set(layouts)), 64)
        pairs = [tuple(p) for p in self.report["diagonal_pairs"]]
        for mode in diag.MODES:
            points = self.report["common_probes"] + [self.report["additional_bright_first"]]

            def gap(indices):
                def distance(i, left, right):
                    if left == right:
                        return 0
                    key = (left, right) if (left, right) in pairs else (right, left)
                    return points[i]["pair_distances"][mode][pairs.index(key)]
                return min(max(distance(i, a[i], b[i]) for i in indices)
                           for a, b in combinations(layouts, 2))

            self.assertEqual(gap([0, 1, 2, 3]), 3)
            chosen = {"bright": 4, "portrait": 0, "vibrant": 1}[mode]
            self.assertEqual(gap([chosen, 2, 3]), 3)
            if mode == "bright":
                self.assertEqual(gap([0, 2, 3]), 1)
                self.assertEqual(gap([1, 2, 3]), 2)


if __name__ == "__main__":
    unittest.main()
