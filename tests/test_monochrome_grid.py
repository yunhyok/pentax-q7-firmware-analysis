"""Independent fixed-point checks for the public Q7 Monochrome calculation."""

from fractions import Fraction
from itertools import product
import json
from pathlib import Path
import tempfile
import unittest

from tools import check_monochrome_grid as mono


def reference_matrix(tables, index):
    # Compose all three rows, retaining signed low words of the Q13 products.
    matrices = tables["matrices_s16"]
    effect = matrices[f"cnarsFilterEffectMatrix{index:02d}"]["values"]
    sensor = matrices["cnsCameraBasicMatrix"]["values"]
    matrix = []
    for i in range(3):
        row = []
        for j in range(3):
            acc = sum(effect[i * 3 + k] * sensor[k * 3 + j] for k in range(3))
            word = (((acc + 4096) & 0xffffffff) >> 13) & 0xffff
            row.append(int(Fraction(word if word < 32768 else word - 65536, 32)))
        row[i] = 256 - row[(i + 1) % 3] - row[(i + 2) % 3]
        matrix.append(row)
    return matrix


def reference_stages(matrix, rgb, lut, gamma):
    values = [int(Fraction(sum(a * b for a, b in zip(row, rgb)), 256)) for row in matrix]
    r, g, b = values
    y = int(Fraction(306 * r + 601 * g + 117 * b, 1024))
    cb = int(Fraction(-173 * r - 339 * g + 512 * b, 1024))
    cr = int(Fraction(512 * r - 429 * g - 83 * b, 1024))
    gain = Fraction(lut[max(0, min(2047, 512 - 2 * g))], 8192)
    cb, cr = int(gain * cb), int(gain * cr)
    inv = ((1436, 0), (-731, -352), (0, 1815))
    pre = [min(4095, max(0, int(y + Fraction(x * cr + z * cb, 1024)))) for x, z in inv]
    return values, pre, [gamma[x] for x in pre]


class MonochromeGridTests(unittest.TestCase):
    def setUp(self):
        self.tables = mono.read_public("color-engine-tables.json")
        self.lut = self.tables["chroma_suppression_u16"]["arwCChromaSuppressionRatioLut"]["values"]
        self.gamma = mono.neutral_gamma(self.tables)

    def test_all_gamma_entries(self):
        points = self.tables["tone_u16"]["cnarwBasicTone512Middle"]["values"]
        expected = []
        for a, b in zip(points[:128], points[1:129]):
            for t in range(16):
                level = a + int(Fraction((b - a) * t, 16))
                expected.append(int(Fraction(4095 * level, 16130)))
        self.assertEqual(points[128] * 4095 // 16130, 3421)
        expected.extend(int(Fraction(3421 * (2047 - i) + 4095 * i, 2047)) for i in range(2048))
        self.assertEqual(self.gamma, expected)

    def test_full_matrices_and_all_nodes(self):
        for index in range(9):
            matrix = reference_matrix(self.tables, index)
            row, delta = mono.filter_row(self.tables, index)
            self.assertEqual([sum(r) for r in matrix], [256] * 3)
            self.assertEqual(delta, [1, -1, 1, 1, 1, 1, 0, 0, 1][index])
            for rgb in product(mono.AXIS, repeat=3):
                observed = mono.stages(rgb, row, delta, self.lut, self.gamma)
                expected = reference_stages(matrix, rgb, self.lut, self.gamma)
                self.assertEqual(observed, expected, (index, rgb))
                self.assertLessEqual(mono.spread(observed[0]), 16)
                if index in (6, 7) or len(set(rgb)) == 1:
                    self.assertTrue(all(len(set(stage)) == 1 for stage in observed))

    def test_blue_corner_and_gamma_plateau(self):
        row, delta = mono.filter_row(self.tables, 0)
        blue = (0, 0, 4095)
        self.assertEqual(mono.stages(blue, row, delta, self.lut, self.gamma),
                         ([175, 175, 191], [174, 173, 190], [858, 854, 925]))
        # Omitting the diagonal correction keeps RGB equal but loses unity gain.
        self.assertEqual(mono.stages(blue, row, 0, self.lut, self.gamma)[0], [175] * 3)
        self.assertEqual(mono.stages((256, 256, 256), row, 0, self.lut, self.gamma)[0], [255] * 3)
        row, delta = mono.filter_row(self.tables, 8)
        example = mono.stages((1845, 1845, 1060), row, delta, self.lut, self.gamma)
        self.assertEqual(example[1:], ([2840, 2840, 2838], [3681] * 3))

    def test_published_results_and_separate_chart(self):
        report = mono.analyze()
        saved = (mono.DATA / "monochrome-grid.json").read_text(encoding="utf-8")
        self.assertEqual(report, json.loads(saved))
        self.assertEqual([x["unequal_after_gamma"] for x in report["filters"]],
                         [613, 404, 602, 604, 422, 609, 0, 0, 293])
        self.assertEqual(report["chart_srgb_255"], {
            "patches": 24, "camera_non_neutral": [],
            "model_non_neutral": [{"patch": 5, "model": [175, 175, 176], "camera": [179] * 3}],
        })

    def test_reject_changed_inputs(self):
        with tempfile.TemporaryDirectory() as folder:
            for name in mono.SOURCES:
                (Path(folder) / name).write_bytes(b"{}")
                with self.assertRaisesRegex(ValueError, "unexpected Q7"):
                    mono.read_public(name, Path(folder))
        self.tables["matrix_sets_6_s16"]["cnsMakeUpMatrixMonotone6"]["values"][-1] -= 1
        with self.assertRaisesRegex(ValueError, "region"):
            mono.filter_row(self.tables, 0)
