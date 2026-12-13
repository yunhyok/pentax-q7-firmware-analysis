"""층 묶음 대신 공통 면의 식으로 세 칸을 세고, 꼭짓점 합으로 오차 상한을 검산한다."""

from fractions import Fraction as F
from itertools import combinations, product
import json
import unittest

from tools import check_grid_limits as limits

diag = limits.diag
mesh = limits.probes.continuity


def independent(rows):
    pivots = {}
    for n in rows:
        while n and n.bit_length() in pivots:
            n ^= pivots[n.bit_length()]
        if not n:
            return False
        pivots[n.bit_length()] = n
    return True


def sums(grid, cell, axis=None, side=None):
    # 각 방향에서 마주 보는 두 꼭짓점의 합. 면에서는 해당 축을 고정한다.
    result = []
    for start in ((0, 0, 0), (1, 0, 0), (0, 1, 0), (0, 0, 1)):
        ends = [grid[tuple(x + (side if j == axis else start[j] ^ flip)
                           for j, x in enumerate(cell))] for flip in (0, 1)]
        result.append([a+b for a, b in zip(*ends)])
    return result


def converted(difference):
    # 2배 RGB12의 차이를 8비트 스케일로 환산한다. 모든 성분의 분모는 SCALE이다.
    r, g, b = difference
    y = 77*r + 150*g + 29*b
    cb, cr = -43*r-85*g+128*b, 128*r-107*g-21*b
    return [255*(y*1000000+x) for x in (1402000*cr, -344136*cb-714136*cr, 1772000*cb)]


SCALE = 2*4095*256*1000000


def check_face(center, face, bound):
    # 주어진 상한 이하인 t의 닫힌 구간을 방향 쌍마다 풀고 합집합으로 [0, 1]을 덮는다.
    intervals = []
    for i, j in combinations(range(4), 2):
        def diff(table):
            return converted([a-b for a, b in zip(table[i], table[j])])
        left, right = 0, 1
        for a, b in zip(diff(face), diff(center)):
            if a == b:
                if abs(a) > bound * SCALE:
                    right = -1
                continue
            u, v = sorted((sign * SCALE * bound - a)/(b-a) for sign in (-1, 1))
            left, right = max(left, u), min(right, v)
        if left <= right:
            intervals.append((left, right))
    end = 0
    for low, high in sorted(intervals):
        if low > end:
            break
        end = max(end, high)
    return end == 1


class GridLimits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = limits.analyze()
        tables = diag.grid.read_public("color-engine-tables.json")
        cls.curve = diag.patch.basic_gamma(tables)
        cls.grids = [diag.make_grid(tables, name) for name in diag.MODES]

    def test_saved(self):
        path = diag.grid.DATA / "grid-limits.json"
        self.assertEqual(self.data, json.loads(path.read_text(encoding="utf-8")))

    def test_rank_of_all_triples(self):
        rows, _, _, constant = mesh.constraints(self.grids)
        for p in diag.INPUTS.values():
            cell = tuple(int(diag.patch.position(self.curve, x)) for x in p)
            for f in mesh.forms(cell):
                mesh.impose(rows, f)
        self.assertEqual(1024-len(rows), 6)
        pivots = sorted(rows, reverse=True)

        def normal_form(n):
            for bit in pivots:
                if n & (1 << (bit-1)):
                    n ^= rows[bit]
            return n

        cells = {}
        for cell in mesh.CELLS:
            words = tuple(map(normal_form, mesh.forms(cell)[:2]))
            if cell not in constant and independent(words):
                cells[cell] = words
        self.assertEqual(len(cells), 105)
        valid = 0
        required = set(product(range(3), range(8)))
        for a, b, c in combinations(cells, 3):
            if independent(cells[a]+cells[b]+cells[c]):
                valid += 1
                required.intersection_update((*enumerate(a), *enumerate(b), *enumerate(c)))
        self.assertEqual(valid, self.data["triples_connecting_all_groups"])
        self.assertEqual(valid, 7544)
        self.assertEqual(required, {(0, 0), (1, 0), (2, 0), (1, 2), (2, 2)})
        self.assertEqual(sorted("RGB"[a]+str(i) for a, i in required), self.data["required_layers"])
        self.assertEqual(self.data["disconnected_control_direction_counts"], [4, 8, 32])

    def test_all_bright_face_intervals(self):
        grid = self.grids[0]
        values = self.data["bright"]["unrounded_linf_upper_by_cell"]
        # R과 B가 모두 큰 묶음에 속하거나 모두 1인 경우를 뺀다.
        expected = [(r, 0, b) for r, b in product(range(8), repeat=2)
                    if (r < 2 or b < 3) and (r, b) != (1, 1)]
        self.assertEqual(set(values), set(map(str, expected)))
        for cell in expected:
            bound = F(values[str(cell)])
            self.assertLess(bound, 4)
            center = sums(grid, cell)
            for axis, side in product(range(3), (0, 1)):
                self.assertTrue(check_face(center, sums(grid, cell, axis, side), bound))
        self.assertEqual(max(map(F, values.values())), F(45147756817, 11648000000))

    def test_boundary_and_input_radius(self):
        self.assertEqual([self.curve[i] for i in (0, 1, 74, 75)], [0, 7, 506, 512])
        allowed = [x for x, gamma in enumerate(self.curve) if 0 < gamma < 512]
        distance = {x: min(x, 75-x)-1 for x in allowed}
        self.assertEqual(max(distance.values()), 36)
        self.assertEqual([x for x in distance if distance[x] >= 36], [37, 38])
        # 0번 층의 바깥 면에서 해당 축의 부호만 뒤집으면 같은 두 꼭짓점이 남는다.
        for grid in self.grids:
            for axis in range(3):
                for cell in mesh.CELLS:
                    if cell[axis] == 0:
                        face = sums(grid, cell, axis, 0)
                        self.assertEqual(face[0], face[axis+1])
                        i, j = [x for x in (1, 2, 3) if x != axis+1]
                        self.assertEqual(face[i], face[j])


if __name__ == "__main__":
    unittest.main()
