"""Independent checks of the five-position AF probe design."""

from fractions import Fraction
from itertools import combinations, product
import json
import unittest

from tools import check_af_fit_probes as fit


def centered_vertices(values):
    # t = (x+4)/2. On -2..2 the columns 1, t and t^2-2 are orthogonal.
    a, b, c, d, e = values
    slope = Fraction(-2*a - b + d + 2*e, 10)
    curvature = Fraction(2*a - b - 2*c - d + 2*e, 14)
    return -4 - slope / curvature, -4 - Fraction(d-b, b+d-2*c)


def conversions(x):
    # All vertices for these windows are negative.
    q, r = divmod(x.numerator, x.denominator)
    return (q + (r != 0), q, q + (2*r + q % 2 > x.denominator))


class AFFitProbesTest(unittest.TestCase):
    def setUp(self):
        self.source = fit.read_source()

    def test_published_result(self):
        expected = json.loads((fit.DATA / "af-fit-probes.json").read_text(encoding="utf-8"))
        self.assertEqual(fit.analyze(self.source), expected)
        self.assertEqual(expected["matching_triples_by_case"], [10, 10, 10, 1, 120])

    def test_recorded_curves(self):
        cases = self.source["replay"]["af_fit_cases"]
        for row, peak in zip(cases, [1, -4, 5, 1, 4, 4], strict=True):
            self.assertEqual(row["contrast"], [100 - (x-peak)**2 for x in row["positions"]])
        self.assertEqual([c["expected"] for c in cases], [1, -4, 5, 1, 4, 0])

    def test_leftmost_maximum_and_edge(self):
        # In contrast to the published parabolas, these local windows give different peaks.
        xs = [0, 1, 2, 3, 4]
        self.assertEqual(fit.vertices(xs, [1, 6, 6, 6, 2])[1], Fraction(3, 2))
        self.assertEqual(fit.vertices(xs, [6, 5, 2, -3, -10])[1], 0)
        self.assertEqual(fit.vertices(xs, [-10, -3, 2, 5, 6])[1], 4)

    def test_every_window_and_pair(self):
        baseline = self.source["replay"]["af_fit_cases"][1]
        for radius in (1, 2):
            rows = {}
            # Check pairs individually via the 15 pairwise model equalities.
            ranges = [range(v-radius, min(v+radius, 100)+1) for v in baseline["contrast"]]
            for values in product(*ranges):
                a, b, c, d, e = values
                if b >= c or d >= c:  # Outside points are always lower in these ranges.
                    continue
                pair = centered_vertices(values)
                self.assertEqual(pair, fit.vertices(baseline["positions"], values))
                output = conversions(pair[0]) + conversions(pair[1])
                self.assertEqual(output, fit.predictions(pair))
                if radius == 1:
                    self.assertEqual((output[2], output[5]), (-4, -4))
                rows[values] = sum((p == q) << i for i, (p, q) in enumerate(combinations(output, 2)))
            self.assertEqual(set(rows), set(fit.candidates(baseline["contrast"], radius)))
            total = sum((a & b) == 0 for a, b in combinations(rows.values(), 2))
            mirrored = sum(not (bits & rows[ys[::-1]]) for ys, bits in rows.items() if ys < ys[::-1])
            expected = (162, 0, 0) if radius == 1 else (1650, 225, 15)
            self.assertEqual((len(rows), total, mirrored), expected)
            stats = fit.search(baseline, radius)
            self.assertEqual((stats["windows"], stats["separating_unordered_pairs"],
                              stats["separating_mirror_pairs"]), expected)

    def test_nearest_tie_rule(self):
        control = self.source["replay"]["af_fit_cases"][1]
        stats = fit.search(control, 2)
        self.assertEqual(stats["windows_with_half_ties"], 150)
        self.assertEqual(stats["separating_pairs_if_ties_toward_positive"], 450)
        self.assertEqual([fit.ties_up(Fraction(x, 2)) for x in (-9, -7)], [-4, -3])
        self.assertEqual([round(Fraction(x, 2)) for x in (-9, -7)], [-4, -4])

    def test_best_mirror_pair(self):
        control = self.source["replay"]["af_fit_cases"][1]
        best = fit.search(control, 2)["best_mirror"]
        a, b = best["probes"]
        self.assertEqual(a["contrast"], [82, 98, 99, 94, 86])
        self.assertEqual(b["contrast"], a["contrast"][::-1])
        self.assertEqual(list(zip(a["predictions"], b["predictions"])),
                         [(-3, -4), (-4, -5), (-4, -4), (-4, -3), (-5, -4), (-5, -3)])
        self.assertEqual(best["minimum_boundary_distance"], "14/135")
        self.assertEqual(best["ties_for_best"], 1)

    def test_reject_changed_source(self):
        self.source["replay"]["analysis_elf_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "source identity"):
            fit.analyze(self.source)
        altered = fit.read_source()
        altered["replay"]["af_fit_cases"][-1]["expected"] = 4
        with self.assertRaisesRegex(ValueError, "eleven-sample boundary"):
            fit.analyze(altered)

    def test_reject_changed_peak(self):
        self.source["replay"]["af_fit_cases"][1]["contrast"][0] -= 1
        with self.assertRaisesRegex(ValueError, "prior fitted vertex"):
            fit.analyze(self.source)
