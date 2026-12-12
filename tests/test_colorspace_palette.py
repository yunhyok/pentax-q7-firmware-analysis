"""Independent bounds and negative controls for Q7 palette-count comparisons."""

from fractions import Fraction
import json
from pathlib import Path
import unittest

from tools import check_colorspace_palette as palette


DATA = Path(__file__).resolve().parents[1] / "analysis"


def read(name):
    return json.loads((DATA / f"colorspace-{name}.json").read_text(encoding="utf-8"))


class PaletteTests(unittest.TestCase):
    def test_public_counts_and_disjoint_clips(self):
        data = palette.result()
        self.assertEqual(data, read("palette"))
        self.assertEqual(data["sRGB"]["omitted"], [511, 371])
        self.assertEqual(data["s"]["before"], [329, 234])
        # The top clip keeps rows 19..47. The bottom one keeps rows 0..18.
        clip = read("clip")
        edges = {c["name"]: c for c in clip["cases"]}
        top, bottom = edges["top"], edges["bottom"]
        self.assertEqual(-top["origin"][1], clip["surface"]["height"] - bottom["origin"][1])
        split = [top["histogram"][i] + bottom["histogram"][i] for i in ("1", "2")]
        self.assertEqual(split, data["s"]["after"])
        self.assertEqual(data["RGB_letters"]["before"], [1479, 1304])
        self.assertEqual(data["RGB_letters"]["after"], [1044, 995])
        self.assertGreater(Fraction(split[0], 329), Fraction(split[1], 234))
        self.assertLess(Fraction(1044, 1479), Fraction(995, 1304))

    def test_all_letter_G_splits(self):
        # Integer numerator with common denominator 29 * 34, no endpoint formula.
        model = palette.result()["RGB_letters_width_model"]
        denominator = 29 * 34
        expected = [[], []]
        for g1 in range(951):
            # Construct one simultaneous R/G/B split of the unscaled counts.
            r1 = min(898, 1479 - g1)
            b1 = 1479 - g1 - r1
            split = ((r1, g1, b1), (898 - r1, 950 - g1, 935 - b1))
            self.assertEqual([sum(row) for row in split], [1479, 1304])
            self.assertEqual([sum(column) for column in zip(*split)], [898, 950, 935])
            for i, (r, g, b) in enumerate(split):
                self.assertTrue(min(r, g, b) >= 0)
                expected[i].append((r * 21 + b * 21) * 34 + g * 25 * 29)
        self.assertEqual(model["G_splits"], len(expected[0]))
        for i, values in enumerate(expected):
            lower = Fraction(min(values), denominator)
            upper = Fraction(max(values), denominator)
            observed = [1044, 995][i]
            bounds = model["by_index"][i]
            self.assertEqual([str(lower), str(upper)], bounds["expected_min_max"])
            self.assertEqual([str(observed - upper), str(observed - lower)],
                             bounds["observed_minus_expected_min_max"])
        self.assertEqual(min(expected[0]) - 1044 * denominator, 27 * denominator)
        self.assertGreater(995 * denominator - max(expected[1]), 40 * denominator)

    def test_reject_incompatible_context_geometry_and_counts(self):
        for defect in ("palette", "position", "count"):
            with self.subTest(defect=defect):
                glyph = read("glyph")["bounded_replay"]
                attrs = read("attributes")["bounded_replay"]
                clip = read("clip")
                if defect == "palette":
                    clip["surface"]["initial_index_map"] = [None, 1, 2, 3]
                elif defect == "position":
                    attrs["scaled"]["renderer_calls"][1]["args"][3] -= 1
                else:
                    attrs["scaled"]["indexed_histogram"]["1"] += 1
                with self.assertRaises(ValueError):
                    palette.analyze(glyph, attrs, clip)
