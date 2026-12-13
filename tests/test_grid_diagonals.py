"""정렬 없이 여덟 꼭짓점의 가중치를 구해 Q7 대각선 대조를 검산한다."""

from fractions import Fraction as F
from itertools import product
import json
from math import prod
from pathlib import Path
import tempfile
import unittest

from tools import check_grid_diagonals as check


def reference_weights(pos, method):
    # 공통 난수 u가 0~1에서 움직인다고 생각한다. 분수부가 u보다
    # 큰 축만 한 칸 전진할 때, 각 꼭짓점을 방문하는 구간 길이가 가중치다.
    origin = tuple(min(int(x), 7) for x in pos)
    start = tuple(map(int, method[:3])) if method != "trilinear" else (0, 0, 0)
    out = {}
    for bits in product((0, 1), repeat=3):
        lo, hi = 0, 1
        factors = []
        for x, k, bit, initial in zip(pos, origin, bits, start):
            f = x - k
            factors.append(f if bit else 1-f)
            threshold = 1-f if initial else f
            if initial == bit:
                lo = max(lo, threshold)
            else:
                hi = min(hi, threshold)
        weight = prod(factors) if method == "trilinear" else max(0, hi-lo)
        if weight:
            out[tuple(x+b for x, b in zip(origin, bits))] = weight
    return out


def reference_node(rgb, matrix, lut, gamma):
    r, g, b = [int(F(sum(a*x for a, x in zip(row, rgb)), 256)) for row in matrix]
    y, cb, cr = [int(F(r*u + g*v + b*w, 1024)) for u, v, w in
                 ((306, 601, 117), (-173, -339, 512), (512, -429, -83))]
    gain = F(lut[max(0, min(2047, 512-2*g))], 8192)
    cb, cr = int(gain*cb), int(gain*cr)
    return [gamma[min(4095, max(0, int(y+F(h, 1024))))]
            for h in (1436*cr, -352*cb-731*cr, 1815*cb)]


def reference_render(weights, nodes):
    r, g, b = [sum(w*nodes[v][c] for v, w in weights.items()) * F(255, 4095)
               for c in range(3)]
    y = (77*r + 150*g + 29*b)/256
    gain = min(1, (255-y)/55)
    cb = gain * (128*(b-g) - 43*(r-g))/256
    cr = gain * (128*(r-g) - 21*(b-g))/256
    return [round(y + F("1.402")*cr), round(y - F(".344136")*cb - F(".714136")*cr),
            round(y + F("1.772")*cb)]


class DiagonalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = check.analyze()
        cls.t = check.grid.read_public("color-engine-tables.json")
        cls.basic = check.patch.basic_gamma(cls.t)
        cls.nodes = {m: check.make_grid(cls.t, m) for m in check.MODES}
        cls.photos = check.grid.read_public("q7-color-validation.json")["in_camera_developments"]["jpegs"]

    def test_all_grid_nodes(self):
        sensor = self.t["matrices_s16"]["cnsCameraBasicMatrix"]["values"]
        lut = self.t["chroma_suppression_u16"]["arwCChromaSuppressionRatioLut"]["values"]
        gamma = check.grid.neutral_gamma(self.t)
        for mode, name in check.MODES.items():
            makeup = self.t["matrices_s16"]["cnsMakeUpMatrix"+name]["values"]
            mat = []
            for i in range(3):
                row = []
                for j in range(3):
                    dot = sum(a*b for a, b in zip(makeup[i*3:i*3+3], sensor[j::3]))
                    row.append(int(F((dot + 4096) >> 13, 32)))
                row[i] = 256 - sum(x for j, x in enumerate(row) if j != i)
                mat.append(row)
            self.assertEqual(mat, check.matrix(self.t, mode))
            for v in product(range(9), repeat=3):
                rgb = [check.grid.AXIS[k] for k in v]
                self.assertEqual(self.nodes[mode][v], reference_node(rgb, mat, lut, gamma))

    def test_weights_and_ties(self):
        for point in product((F(0), F(1, 3), F(2, 3), F(8)), repeat=3):
            for method in self.report["totals"]:
                weights = {v: w for v, w in check.weights(point, method) if w}
                self.assertEqual(weights, reference_weights(point, method))
                self.assertEqual(sum(weights.values()), 1)

    def test_all_patches_and_shared_examples(self):
        for mode, nodes in self.nodes.items():
            photo, = (p for p in self.photos.values() if p["custom_image"] == mode)
            for method in self.report["totals"]:
                absolute = 0
                for i, pixel in check.INPUTS.items():
                    def calc(raw):
                        pos = [check.patch.position(self.basic, x) for x in raw]
                        return reference_render(reference_weights(pos, method), nodes)

                    target = photo["target_srgb_255"][i-1]
                    absolute += sum(abs(a-b) for a, b in zip(calc(pixel), target))
                    if method == "000-111":
                        ds = check.EXAMPLES.get(i, (0, 0, 0))
                        adjusted = [x + F(d, 100000) for x, d in zip(pixel, ds)]
                        self.assertEqual(calc(adjusted), photo["offline_model"]["per_patch_srgb_255"][i-1])
                self.assertEqual(absolute, self.report["camera_absolute_error_by_mode"][mode][method])

    def test_input_precision_and_exceptions(self):
        totals = self.report["totals"]
        self.assertEqual(totals["000-111"]["matches_offline_rgb"], 69)
        self.assertEqual(totals["000-111"]["absolute_error"], 521)
        self.assertLess(totals["000-111"]["upper_bound"],
                        min(t["lower_bound"] for k, t in totals.items() if k != "000-111"))
        examples = self.report["other_diagonal_strictly_closer_at_center"]
        self.assertEqual([(e["mode"], e["patch"]) for e in examples], [("vibrant", 11), ("vibrant", 14)])

    def test_public_record_and_invalid_chart(self):
        saved = json.loads((check.grid.DATA / "grid-diagonals.json").read_text(encoding="utf-8"))
        self.assertEqual(saved, self.report)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "chart.json"
            path.write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unexpected chart"):
                check.analyze(path)


if __name__ == "__main__":
    unittest.main()
