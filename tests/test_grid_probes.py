"""Q7 합성 입력을 층별 부호 열거와 정수 보간으로 별도 검산한다."""

from itertools import combinations, product
import json
import unittest

from tools import check_grid_probes as check

diag = check.diag


def layouts(curve):
    """관측 칸에서 만나는 세 층에 같은 부호를 붙이고 전체 반전을 제외한다."""
    components = [{i} for i in range(24)]
    for raw in diag.INPUTS.values():
        layers = {8*i + int(diag.patch.position(curve, x)) for i, x in enumerate(raw)}
        joined = set.union(*(s for s in components if s & layers))
        components = [s for s in components if not s & layers] + [joined]
    for signs in product((0, 1), repeat=len(components)-1):
        bits = {i: bit for group, bit in zip(components, (0, *signs)) for i in group}
        yield bits


def direction(bits, cell):
    start = "".join(str(bits[8*i+x]) for i, x in enumerate(cell))
    end = "".join("1" if b == "0" else "0" for b in start)
    return next(k for k in diag.DIAGONALS if k[:3] in (start, end))


def reference(grid, curve, raw, key):
    # 이번 입력은 모두 폭 512인 칸 안이고 밝기 200 아래다. 분모를 끝까지 보존한다.
    cell, frac = zip(*(divmod(curve[x], 512) for x in raw))
    if max(cell) >= 7:
        raise ValueError("reference requires ordinary cells")
    start = list(map(int, key[:3]))
    rgb = [0, 0, 0]
    for bits in product((0, 1), repeat=3):
        # 공통 임계값이 0~512를 움직일 때 각 꼭짓점을 선택하는 구간 길이.
        lo, hi = 0, 512
        for initial, side, part in zip(start, bits, frac):
            threshold = 512-part if initial else part
            if initial == side:
                lo = max(lo, threshold)
            else:
                hi = min(hi, threshold)
        if hi > lo:
            node = grid[tuple(i+b for i, b in zip(cell, bits))]
            for j in range(3):
                rgb[j] += (hi-lo)*node[j]
    r, g, b = rgb
    y = 77*r + 150*g + 29*b
    cb = -43*r - 85*g + 128*b
    cr = 128*r - 107*g - 21*b
    scale = 4095*512*256
    if not 0 <= 255*y < 200*scale or 2*max(abs(cb), abs(cr)) > scale:
        raise ValueError("unexpected YCbCr range")
    den = scale*1000000
    result = []
    for delta in (1402000*cr, -344136*cb-714136*cr, 1772000*cb):
        value = 255*(1000000*y+delta)
        if not 0 <= value <= 255*den or 2*(value % den) == den:
            raise ValueError("unexpected range or tie")
        result.append((value+den//2)//den)
    return tuple(result)


class ProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = check.analyze()
        t = diag.grid.read_public("color-engine-tables.json")
        cls.curve = diag.patch.basic_gamma(t)
        cls.nodes = {mode: diag.make_grid(t, mode) for mode in diag.MODES}
        cls.layout = list(layouts(cls.curve))
        cls.probes = cls.report["probes"]
        cls.alternative = cls.report["alternative_last_probe"]

    def test_saved_result(self):
        path = diag.grid.DATA / "grid-probes.json"
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), self.report)

    def test_exact_counts_by_layer_enumeration(self):
        self.assertEqual(len(self.layout), 64)
        for points, counts in ((self.probes, [4, 16, 64]),
                               (self.probes[:2]+[self.alternative], [4, 16, 32])):
            for m, grid in self.nodes.items():
                codes = []
                for item in points:
                    raw = item["rgb12"]
                    cell = [self.curve[x]//512 for x in raw]
                    self.assertEqual(item["cell"], cell)
                    rgb = {k: reference(grid, self.curve, raw, k) for k in diag.DIAGONALS}
                    self.assertEqual(len(set(rgb.values())), 4)
                    self.assertEqual(item["rgb8_by_diagonal"][m], {k: list(v) for k, v in rgb.items()})
                    codes.append([rgb[direction(bits, cell)] for bits in self.layout])
                self.assertEqual([len(set(zip(*codes[:i]))) for i in range(1, 4)], counts)
                for pair in combinations(codes, 2):
                    self.assertLessEqual(len(set(zip(*pair))), 16)

    def test_integer_input_boxes(self):
        for item in self.probes:
            pixel = item["rgb12"]
            for mode, grid in self.nodes.items():
                sets = {k: set() for k in diag.DIAGONALS}
                for r in range(4):
                    for offset in product(range(-r, r+1), repeat=3):
                        if max(map(abs, offset)) != r:
                            continue
                        raw = [x+d for x, d in zip(pixel, offset)]
                        self.assertEqual([self.curve[x]//512 for x in raw], item["cell"])
                        for key in sets:
                            sets[key].add(reference(grid, self.curve, raw, key))
                    gap = min(max(abs(x-y) for x, y in zip(a, b))
                              for l, h in combinations(sets.values(), 2)
                              for a, b in product(l, h))
                    self.assertEqual(gap, item["min_linf_by_input_radius"][str(r)][mode])

    def test_whole_output_distance(self):
        expected = {"bright": [4, 3, 2, 1], "portrait": [4, 3, 2, 0], "vibrant": [4, 4, 2, 2]}
        for mode, values in expected.items():
            self.assertEqual([self.report["min_linf_by_input_radius"][str(i)][mode]
                              for i in range(4)], values)
            outputs = [sum((p["rgb8_by_diagonal"][mode][direction(bits, p["cell"])]
                            for p in self.probes), []) for bits in self.layout]
            self.assertEqual(min(max(abs(x-y) for x, y in zip(a, b))
                                 for a, b in combinations(outputs, 2)), 4)

    def test_collisions(self):
        collisions = self.report["first_probe_collisions"]
        portrait = collisions["portrait_input_radius_3"]
        self.assertEqual(portrait["same_rgb8"], [13, 11, 49])
        for k, raw in portrait["rgb12_by_diagonal"].items():
            self.assertLessEqual(max(abs(x-y) for x, y in zip(raw, check.PROBES[0])), 3)
            self.assertEqual(reference(self.nodes["portrait"], self.curve, raw, k), (13, 11, 49))
        bright = collisions["bright_exact_input_output_radius_2"]
        for k, rgb in bright["nominal_rgb8_by_diagonal"].items():
            self.assertEqual(list(reference(self.nodes["bright"], self.curve, check.PROBES[0], k)), rgb)
            self.assertLessEqual(max(abs(x-y) for x, y in zip(rgb, bright["same_observed_rgb8"])), 2)


if __name__ == "__main__":
    unittest.main()
