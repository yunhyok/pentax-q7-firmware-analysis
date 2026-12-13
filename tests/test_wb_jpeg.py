"""정수 구간을 푸는 대신 분자를 직접 넣어 JPEG 화이트밸런스 모델을 검사한다."""

from fractions import Fraction
import json
import unittest

from tools import check_wb_jpeg as wb


TARGETS = (13056, 15552, 12960, 15968)
COEFF = (8755, 26829, 8755, 26829)


def forward(n, k, x, d):
    return (x * k * 256 + d * n) // (256 * n)


class JpegGains(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = wb.analyze()

    def test_sources_and_report(self):
        saved = (wb.ROOT / "analysis/wb-jpeg.json").read_text(encoding="utf-8")
        self.assertEqual(self.report, json.loads(saved))
        obs = self.report["observed"]
        self.assertEqual(obs["reversal"], {"files": ["IMGP1150.JPG"], "RB": [13056, 15552]})
        self.assertEqual(obs["other"]["RB"], [12960, 15968])
        self.assertEqual(len(obs["other"]["files"]), 10)
        self.assertEqual(self.report["coefficients_RB"], list(COEFF[:2]))
        # 1.898438은 15552/8192에서 정확히 0.0000005만큼 떨어져 있다.
        self.assertEqual(wb.gains([Fraction("1.59375"), 1, Fraction("1.898438")]), [13056, 15552])
        with self.assertRaises(ValueError):
            wb.gains([Fraction("1.59375"), 1, Fraction("1.898439")])

    def test_changed_inputs_rejected(self):
        src = wb.read_record("q7-color-validation")
        note = (wb.ROOT / "docs/color-engine-tables.md").read_text(encoding="utf-8")
        with self.assertRaises(ValueError):
            wb.observations(src, note.replace("13056 8192", "13055 8192"))
        src["in_camera_developments"]["jpegs"]["IMGP1152.JPG"]["white_balance"][0] = 1
        with self.assertRaises(ValueError):
            wb.observations(src, note)

    def test_all_numerators_and_rounding(self):
        # x<0이면 목표보다 작다. x>=2n이면 2k-31>목표이므로 더 볼 필요가 없다.
        self.assertTrue(all(2*k - 31 > y for k, y in zip(COEFF, TARGETS)))
        for p in range(8, 16):
            n = 2**p
            # d/256은 몫을 최대 1 늘린다. 그 뒤 32단위 처리는 최대 31 바꾼다.
            possible = [[x for x in range(2*n) if abs(x*k//n - y) <= 32]
                        for k, y in zip(COEFF, TARGETS)]
            for d in range(22):
                phases = set(range(32))
                direct = True
                for k, y, xs in zip(COEFF, TARGETS, possible):
                    hits = {x: forward(n, k, x, d) for x in xs}
                    direct &= y in hits.values()
                    for a in range(32):
                        found = [x for x, z in hits.items() if ((z + a) >> 5) << 5 == y]
                        if not found:
                            phases.discard(a)
                        self.assertEqual(wb.span(k, y, n, d, 32, a),
                                         [found[0], found[-1]] if found else [])
                self.assertEqual(phases, set(range({8: 0, 9: 18}.get(p, 32))))
                self.assertEqual(self.report["feasible_a_inclusive_for_every_d"][str(n)],
                                 [min(phases), max(phases)] if phases else [])
                self.assertEqual(direct, p == 15)
        self.assertEqual(self.report["feasible_n_without_final_step_for_every_d"], [32768])

    def test_blue_gap_and_last_phase(self):
        for d in range(22):
            self.assertEqual([forward(256, 26829, x, d) for x in (148, 149, 152, 153)],
                             [15510, 15615, 15929, 16034])
            blue = [forward(512, 26829, x, d) for x in (297, 305)]
            self.assertEqual(blue, [15562, 15982])
            self.assertEqual([(z + 17) // 32 for z in blue], [486, 499])
            self.assertEqual([(z + 18) // 32 for z in blue], [486, 500])

    def test_rounding_distinction(self):
        for d in range(22):
            z = forward(512, 8755, 763, d)
            self.assertEqual((z, z // 32 * 32, (z + 16) // 32 * 32), (13047, 13024, 13056))
        self.assertEqual(self.report["numerator_ranges_for_every_d"]["nearest"]["inclusive"],
                         [[763, 764], [297, 297], [757, 758], [305, 305]])

    def test_witnesses_and_coefficient_control(self):
        for name, items in self.report["examples_d0"].items():
            n = int(name.split("_")[0][1:])
            coeffs = (8755, 26901) * 2 if n == 256 else COEFF
            for row, y, k in zip(items, TARGETS, coeffs, strict=True):
                z = int(Fraction(k * row["x"], n))
                self.assertEqual(z, row["integer"])
                self.assertEqual(row["down"], z - z % 32)
                self.assertEqual(row["nearest"], z + 16 - (z + 16) % 32)
                self.assertEqual(row["down"], y)
                self.assertEqual(row["nearest"], y)
                if n == 32768:
                    self.assertEqual(z, y)


if __name__ == "__main__":
    unittest.main()
