"""Q7 1.01 기본 감마, 항등 격자, 모노톤 끝점의 독립 계산과 반례."""

from bisect import bisect_left, bisect_right
from fractions import Fraction as F
from itertools import product
import json
from pathlib import Path
import tempfile
import unittest

from tools import check_grid_endpoint as check


def basic_reference(tables):
    """직선의 시작값에 두 끝점 차이의 일부를 더해서 조합한다."""
    middle, low = (tables["tone_u16"]["cnarwBasicTone512" + k]["values"]
                   for k in ("Middle", "Low"))
    rates = tables["composition_rate_u16"]["cnwHighlightShadowCompositionRate2048"]["values"]

    def point(i):
        def blend(amount):
            w = int(F(512 * (12 - amount), 12))
            return low[i] + (w * (middle[i] - low[i]) + 256) // 512

        centre = blend(4)
        if i == 32:
            return centre
        edge = blend(6 if i < 32 else 7)
        ratio = max(i * 16, 512) * 32 // min(i * 16, 512) if i else 128
        share = rates[ratio - 32] if ratio < 128 else 2048
        return centre + (share * (edge - centre) + 1024) // 2048

    knots = [point(i) for i in range(256)]
    out = []
    for x in range(4096):
        i, t = divmod(x, 16)
        level = knots[i] + (knots[min(i+1, 255)] - knots[i]) * t // 16
        out.append(min(4095, int(F(4095 * level, 16130))))
    return out


def identity_reference(rgb, lut):
    rows = ((306, 601, 117), (-173, -339, 512), (512, -429, -83))
    y, cb, cr = [int(F(sum(x*a for x, a in zip(rgb, row)), 1024)) for row in rows]
    gain = F(lut[min(2047, max(0, 512-2*rgb[1]))], 8192)
    cb, cr = int(gain*cb), int(gain*cr)
    return tuple(max(0, min(4095, int(y + F(u*cb + v*cr, 1024))))
                 for u, v in ((0, 1436), (-352, -731), (1815, 0)))


class GridEndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = check.patch.Monochrome()
        cls.report = check.analyze()

    def test_all_codes_and_level_counts(self):
        codes = basic_reference(check.grid.read_public("color-engine-tables.json"))
        self.assertEqual(self.model.basic, codes)
        for row in self.report["crossings"]:
            lo = bisect_left(codes, row["level"])
            hi = bisect_right(codes, row["level"])
            self.assertEqual((lo, hi-lo), (row["first_ge"], row["equal_count"]))
        self.assertEqual(codes[3999:], [4094] + [4095]*96)
        self.assertEqual([level for level in range(0, 4096, 512) if level not in codes],
                         [1024, 1536, 2048])

    def test_all_identity_maxima(self):
        # 안쪽 512개는 한 번만 계산하고 바깥 217개씩은 매번 바꾼다.
        inner = self.model.axis[:-1]
        lut = self.model.lut
        base = [c for rgb in product(inner, repeat=3) for c in identity_reference(rgb, lut)]
        accepted = {}
        for x in range(4000, 4096):
            edge = [c for rgb in product(inner + (x,), repeat=3) if x in rgb
                    for c in identity_reference(rgb, lut)]
            self.assertEqual(len(edge), 217*3)
            values = base + edge
            if min(values) == 0 and max(values) == 4095:
                accepted[x] = values.count(4095)
            if x == 4000:
                self.assertEqual(max(values), 4002)
        self.assertEqual(accepted, {4094: 17, 4095: 51})
        trials = self.report["identity"]["matching_min_max"]
        self.assertEqual({t["endpoint"]: t["count_4095"] for t in trials}, accepted)

    def test_maximum_does_not_identify_white(self):
        example = identity_reference((0, 1060, 4094), self.model.lut)
        self.assertEqual(example, (2, 1059, 4095))
        for e in range(4000, 4096):
            self.assertEqual(identity_reference((e, e, e), self.model.lut), (e, e, e))
        self.assertEqual(hex(0x18 + 8*(486+54+6)), self.report["identity"]["white_node_red_byte_offset"])

    def test_monochrome_outer_faces(self):
        def values(rgb):
            return check.grid.stages(rgb, self.model.row, self.model.delta,
                                     self.model.lut, self.model.gamma)[2]

        changed = []
        for rgb in product(self.model.axis, repeat=3):
            a, b = values(rgb), values(tuple(min(x, 4000) for x in rgb))
            self.assertEqual(a != b, 4095 in rgb)
            if a != b:
                changed.append(max(abs(x-y) for x, y in zip(a, b)))
        self.assertEqual((len(changed), max(changed)), (217, 32))
        self.assertEqual(values((4000,)*3), [4063]*3)
        self.assertEqual(values((4095,)*3), [4095]*3)

    def test_boundary_including_input_uncertainty(self):
        for e in (4000, 4064, 4065, 4094, 4095):
            model = check.with_endpoint(self.model, e)
            for i, pixel in check.INPUTS.items():
                expected = 222 if i == 16 else 241 if e <= 4064 else 242
                for signs in product((-1, 0, 1), repeat=3):
                    sample = model.sample([x + F(s, 20000) for x, s in zip(pixel, signs)])
                    self.assertTrue(all(expected-F(1, 2) < v < expected+F(1, 2)
                                        for v in check.patch.render(sample)))
        self.assertEqual(self.model.axis[-1], 4095)

    def test_reject_malformed_inputs(self):
        bad = self.model.basic.copy()
        bad[4000] = 0
        with self.assertRaises(ValueError):
            check.crossings(bad, [4095])
        with tempfile.TemporaryDirectory() as folder:
            chart = Path(folder) / "chart.json"
            chart.write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unexpected chart"):
                check.full_chart(chart, {}, {}, self.model, self.model)

    def test_report_except_optional_chart(self):
        saved = json.loads((check.grid.DATA / "grid-endpoint.json").read_text(encoding="utf-8"))
        del saved["full_chart"]
        self.assertEqual(saved, self.report)


if __name__ == "__main__":
    unittest.main()
