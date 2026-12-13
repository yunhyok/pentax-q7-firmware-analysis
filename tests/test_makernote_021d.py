"""Recompute the Q7 0x021d bounds with independent arithmetic."""

from fractions import Fraction
from itertools import permutations, product
import json
from math import floor, trunc
from pathlib import Path
import tempfile
import unittest

from tools import check_makernote_021d as note


def reference_product(a, b):
    result = []
    for row in (a[:3], a[3:6], a[6:]):
        for c in range(3):
            dot = sum(x*y for x, y in zip(row, b[c::3]))
            n = floor(Fraction(dot, 8192) + Fraction(1, 2))
            result.append((n + 32768) % 65536 - 32768)
    return result


def references(data, alternate):
    tables = data["matrices_s16"]
    camera = tables["cnsCameraBasicMatrix"]["values"]
    result = {}
    for mode, name in enumerate(note.MODES):
        look = data["matrix_sets_6_s16"]["cnsMakeUpMatrix"+name+"6"]["values"][-9:]
        for index in range(9):
            prefix = "cnarsFilterEffectMatrix" if mode == 10 else "cnarsSatCtlMatrix"
            control = tables[prefix + "0" + str(index)]["values"]
            mul = reference_product
            raw = mul(control, mul(look, camera)) if alternate else mul(mul(control, look), camera)
            m = [trunc(Fraction(x, 32)) for x in raw]
            for i in range(3):
                m[4*i] = 256 - sum(m[3*i+j] for j in range(3) if i != j)
            result[mode, index] = tuple(m)
    return result


def solve(rows, rhs):
    """Gauss-Jordan over rationals for the active mixture and separating form."""
    a = [[Fraction(x) for x in row] + [Fraction(y)] for row, y in zip(rows, rhs, strict=True)]
    for i in range(len(a)):
        k = next(k for k in range(i, len(a)) if a[k][i])
        a[k], a[i] = a[i], a[k]
        a[i] = [x/a[i][i] for x in a[i]]
        for j, row in enumerate(a):
            if j != i:
                a[j] = [x-row[i]*y for x, y in zip(row, a[i])]
    return [row[-1] for row in a]


class MakerNoteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data, cls.tag = note.read_inputs()
        cls.main, cls.alt = (references(cls.data, flag) for flag in (False, True))
        cls.pool = set(cls.main.values()) | set(cls.alt.values())
        cls.report = note.analyze(cls.data, cls.tag)

    def test_inputs_and_result(self):
        saved = (note.ROOT / "analysis/makernote-021d.json").read_text(encoding="utf-8")
        self.assertEqual(self.report, json.loads(saved))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for path in (note.TABLES, note.NOTE):
                (root / path).parent.mkdir()
                (root / path).write_bytes((note.ROOT / path).read_bytes())
            with (root / note.NOTE).open("a", encoding="utf-8") as out:
                out.write("\n`0x021d`(`0`)\n")
            with self.assertRaisesRegex(ValueError, "전사값"):
                note.read_inputs(root)
            (root / note.TABLES).write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "색 표"):
                note.read_inputs(root)

    def test_integer_arithmetic(self):
        self.assertEqual(self.main, note.candidates(self.data))
        self.assertEqual(self.alt, note.candidates(self.data, True))
        self.assertEqual((len(self.main), len(set(self.main.values())), len(self.pool)), (99, 90, 95))
        self.assertEqual(sum(m != self.alt[k] for k, m in self.main.items()), 7)
        self.assertTrue(all(self.main[1, i] == self.main[9, i] for i in range(9)))
        # Synthetic signed wrap and negative half-step.
        self.assertEqual(note.multiply([16384, 0, 0]*3, [18000]*9), [-29536]*9)
        self.assertEqual(note.multiply([-4096, 0, 0]*3, [1]*9), [0]*9)

    def test_single_hypotheses(self):
        for tag, key, best, alternate in ((self.tag, (2, 3), 64, 64),
                                         (self.tag[::-1], (5, 8), 18, 19)):
            for group, expected in ((self.main, best), (self.alt, alternate)):
                scores = {k: max(map(abs, (x-y for x, y in zip(tag, m)))) for k, m in group.items()}
                self.assertEqual(min(scores.values()), expected)
                self.assertEqual([k for k, v in scores.items() if v == expected], [key])

    def check_optimum(self, order, tag, support, active, signs):
        # The selected coordinates hit the same absolute error. Solve twice to
        # reconstruct the proportions and a supporting linear form independently.
        basis = [[self.main[k][i] for i in active]+[1] for k in support] + [signs+[0]]
        weights = solve(zip(*basis), [tag[i] for i in active]+[1])
        dual = solve(basis, [0]*len(support)+[1])
        self.assertGreater(min(weights), 0)
        self.assertEqual(sum(weights[:-1]), 1)
        self.assertEqual(sum(map(abs, dual[:-1])), 1)
        score = lambda m: sum(w*m[i] for i, w in zip(active, dual))
        self.assertEqual(max(map(score, self.pool)), -dual[-1])
        self.assertEqual(score(tag)+dual[-1], weights[-1])
        mix = [sum(w*self.main[k][i] for w, k in zip(weights, support)) for i in range(9)]
        self.assertEqual(max(abs(x-y) for x, y in zip(mix, tag)), weights[-1])
        saved = self.report["layouts"][order]["convex"]
        self.assertEqual(str(weights[-1]), saved["max_error_optimum"])
        self.assertEqual([Fraction(w, saved["weight_sum"]) for _, _, w in
                          saved["components_mode_index_weight"]], weights[:-1])

    def test_rgb_optimum(self):
        self.check_optimum("RGB", self.tag, [(4, 4), (4, 8), (5, 4), (10, 4), (10, 8)],
                           [0, 2, 4, 6, 7], [1, -1, -1, -1, 1])

    def test_bgr_optimum(self):
        self.check_optimum("BGR", self.tag[::-1], [(2, 8), (5, 8), (7, 8), (10, 1), (10, 7)],
                           [2, 3, 5, 6, 7], [-1, -1, 1, -1, 1])

    def test_other_orders(self):
        # Independently bound each sum and difference by its full candidate range.
        limits = {}
        for i, j, s in product(range(9), range(9), (-1, 1)):
            values = [m[i]+s*m[j] for m in self.pool]
            limits[i, j, s] = min(values), max(values)
        gaps = []
        for rows, cols in product(permutations(range(3)), repeat=2):
            t = tuple(self.tag[3*i+j] for i in rows for j in cols)
            if t not in (self.tag, self.tag[::-1]):
                gaps.append(max(max(lo-t[i]-s*t[j], t[i]+s*t[j]-hi)
                                for (i, j, s), (lo, hi) in limits.items()))
        self.assertEqual((len(gaps), min(gaps)), (34, 52))

    def test_transpose(self):
        for rows, cols in product(permutations(range(3)), repeat=2):
            sums = [sum(self.tag[3*j+i] for j in cols) for i in rows]
            self.assertEqual(max(abs(x-256) for x in sums), 3*46)
