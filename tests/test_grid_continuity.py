"""Q7 색 격자의 칸별 보간과 연속성 조건을 별도로 검산한다."""

from fractions import Fraction as F
from itertools import product
import json
import unittest

from tools import check_grid_continuity as check

diag = check.diag


class ContinuityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = check.analyze()
        tables = diag.grid.read_public("color-engine-tables.json")
        cls.nodes = {k: diag.make_grid(tables, k) for k in diag.MODES}
        curve = diag.patch.basic_gamma(tables)
        cls.visited = {}
        for i, pixel in diag.INPUTS.items():
            cell = tuple(int(diag.patch.position(curve, x)) for x in pixel)
            cls.visited.setdefault(cell, []).append(i)

    def test_groups_and_bounds(self):
        cells = self.report["cells_by_index_rgb"]
        self.assertEqual(len(cells), 21)
        self.assertEqual({str(c): ns for c, ns in self.visited.items()},
                         {c: row["patches"] for c, row in cells.items()})
        self.assertEqual(sorted(v for v in self.visited.values() if len(v) > 1),
                         [[5, 21], [8, 18], [10, 23]])
        self.assertEqual(sum(row["center_lo_hi"]["000-111"][0] for row in cells.values()), 521)
        small = []
        for row in cells.values():
            scores = row["center_lo_hi"]
            for k, (_, lo, _) in scores.items():
                margin = lo - scores["000-111"][2]
                if k != "000-111" and margin < 4:
                    small.append((row["patches"], k, margin))
        self.assertEqual(small, [([13], "010-101", -1), ([14], "100-011", 0)])
        self.assertEqual(cells["(3, 4, 4)"]["center_lo_hi"]["100-011"], [23, 23, 23])

    def test_face_centers_and_constant_cells(self):
        # 면 중심을 실제로 보간해 두 방향의 가중합을 비교한다.
        flat = 0
        for cell in check.CELLS:
            for a, level in enumerate(cell):
                if not level:
                    continue
                p = [F(x) if i == a else x+F(1, 2) for i, x in enumerate(cell)]
                methods = ["000-111", ("010-101", "001-110", "100-011")[a]]
                pairs = [[v for v, w in diag.weights(p, k) if w == F(1, 2)] for k in methods]
                self.assertEqual(len(set(pairs[0]+pairs[1])), 4)
                expected = all([x+y for x, y in zip(g[pairs[0][0]], g[pairs[0][1]])] ==
                               [x+y for x, y in zip(g[pairs[1][0]], g[pairs[1][1]])]
                               for g in self.nodes.values())
                self.assertEqual(check.flat_face(cell, a, self.nodes.values()), expected)
                flat += int(expected)
        self.assertEqual(flat, 49)
        green = list(product(range(4), [7], range(4)))
        self.assertEqual(self.report["constant_rgb12_0_4095_0_cells"], [list(c) for c in green])
        for g in self.nodes.values():
            for p in product(range(5), [7, 8], range(5)):
                self.assertEqual(g[p], [0, 4095, 0])

    def test_layer_assignments(self):
        # 각 축 여덟 층에 붙인 부호를 사용한다. 관측 칸의 세 부호는 같아야 한다.
        # 연결 성분의 부호를 모두 열거하고 전체 반전만 중복에서 뺀다.
        parts = [{i} for i in range(24)]
        for r, g, b in self.visited:
            vertices = {r, 8+g, 16+b}
            linked = set.union(*(s for s in parts if s & vertices))
            parts = [s for s in parts if not s & vertices] + [linked]
        self.assertEqual(len(parts), 7)
        choices = {c: set() for c in check.CELLS}
        functions = set()
        for free in product((0, 1), repeat=6):
            bits = {i: t for s, t in zip(parts, (0, *free)) for i in s}
            samples = []
            for r, g, b in check.CELLS:
                x, y, z = bits[r], bits[8+g], bits[16+b]
                choices[r, g, b].add((x ^ y, x ^ z))
                start = (r+x, g+y, b+z)
                end = (r+1-x, g+1-y, b+1-z)
                for grid in self.nodes.values():
                    samples.extend(a+d for a, d in zip(grid[start], grid[end]))
            functions.add(tuple(samples))
        self.assertEqual(len(functions), 64)
        counts = {str(n): sum(len(v) == n for v in choices.values()) for n in (1, 2, 4)}
        self.assertEqual(counts, self.report["matching_face_splits"]["cells_by_possible_diagonals"])
        self.assertEqual(counts, {"1": 151, "2": 251, "4": 110})

    def test_counterexample(self):
        self.assertTrue(all(c[0] > 0 for c in self.visited))
        pos = [F(1, 2), F(3, 2), F(1, 2)]
        grid = self.nodes["vibrant"]
        for method, expected in (("000-111", [26, 2152, 155]), ("100-011", [455, 2119, 182])):
            pairs = diag.weights(pos, method)
            self.assertEqual([sum(2*w*grid[v][i] for v, w in pairs) for i in range(3)], expected)

    def test_rank_and_tie(self):
        for key, start, end in (("matching_face_splits", 23, 6), ("continuous_rgb", 55, 38)):
            result = self.report[key]
            self.assertEqual((result["initial_free_bits"], result["optimal_free_bits"]), (start, end))
            self.assertEqual(result["other_cells_after_strict"],
                             {"(2, 3, 4)": ["000-111", "100-011"], "(3, 4, 4)": ["000-111"]})
            self.assertEqual(result["distinct_optimal_interpolants"], 64)
        loose = self.report["continuous_rgb"]
        self.assertEqual(loose["layouts_per_interpolant"], 4**16)
        self.assertEqual(loose["cells_by_possible_diagonals"], {"1": 149, "2": 242, "4": 121})

    def test_saved_result(self):
        path = diag.grid.DATA / "grid-continuity.json"
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), self.report)


if __name__ == "__main__":
    unittest.main()
