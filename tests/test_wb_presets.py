"""Q7 화이트밸런스 공개 기록을 유리수와 전수 탐색으로 다시 검사한다."""

from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest

from tools import check_wb_presets as wb


class WhiteBalanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = wb.read_inputs()
        cls.x, cls.ratios, cls.dng, cls.day = cls.inputs
        cls.result = wb.analyze(*cls.inputs)
        cls.k = (8755, 26829)
        cls.y = {m: tuple(cls.k[c]*p[c] >> 8 for c in (0, 1)) for m, p in cls.x.items()}

    def test_inputs_and_report(self):
        saved = (wb.ROOT / "analysis/wb-presets.json").read_text(encoding="utf-8")
        self.assertEqual(self.result, json.loads(saved))
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / wb.NOTE
            dest.parent.mkdir()
            note = (wb.ROOT / wb.NOTE).read_text(encoding="utf-8")
            for before, after in (("1.6097", "1.6096"), ("14363", "14362")):
                dest.write_text(note.replace(before, after), encoding="utf-8")
                with self.assertRaises(ValueError):
                    wb.read_inputs(Path(tmp))

    def test_inference_without_other_ratios(self):
        # 입력을 1·15번으로 제한해 부등식 대신 정수 전수 탐색으로 검사한다.
        x = {m: self.x[m] for m in (1, 15)}
        dng = {15: (None, self.dng[15][1])}
        options, coeffs = wb.infer(x, dng, self.day)
        for c in (0, 1):
            candidates = [k for k in range(65536) if k*x[1][c] >> 8 == self.day[c]]
            self.assertEqual(options[c], candidates)
        self.assertEqual(coeffs, self.k)
        self.assertEqual(wb.infer(x, {15: (None, 16096)}, self.day)[1][1], 26828)
        with self.assertRaises(ValueError):
            wb.infer(x, {15: (None, 16095)}, self.day)

    def test_transcription_hash(self):
        rows = ",".join(f"[{m},{r},{b}]" for m, (r, b) in sorted(self.y.items()))
        digest = sha256(f"[{rows}]".encode()).hexdigest()
        self.assertEqual(digest, wb.DNG_SHA)
        changed = dict(self.y)
        changed[1] = (changed[1][0] + 1, changed[1][1])
        self.assertNotEqual(wb.transcript_hash(changed), digest)

    def test_published_ratios(self):
        for data, target in ((self.x, self.ratios), (self.y, self.dng)):
            for m, pair in data.items():
                rounded = tuple(round(Fraction(10000*v, t)) for v, t in zip(pair, data[1]))
                self.assertEqual(rounded, target[m])
        for c, modes in enumerate(([7], [3, 5, 7, 15])):
            errors = {m: self.dng[m][c] - self.ratios[m][c] for m in self.x}
            self.assertEqual({m: d for m, d in errors.items() if d}, dict.fromkeys(modes, 1))

    def test_nearest_and_offsets(self):
        for c, key in enumerate("RB"):
            reported = self.result["channels"][key]
            mismatches = [m for m, p in self.x.items()
                          if round(Fraction(self.k[c]*p[c], 256)) != self.y[m][c]]
            self.assertEqual(mismatches, reported["nearest_mismatch_modes"])
            valid = [d for d in range(256) if all((self.k[c]*p[c]+d) >> 8 == self.y[m][c]
                                                  for m, p in self.x.items())]
            self.assertEqual(valid, list(range((24, 22)[c])))
            # 표 값이 256인 모드는 허용한 모든 d에서 계수 자체를 반환한다.
            self.assertEqual((self.x[7][c], self.y[7][c]), (256, self.k[c]))

    def test_fixed_probes(self):
        pairs = self.result["synthetic_shared_offset_tests"]["fixed_input_pairs"]
        self.assertEqual(len(pairs), 11)
        # 21개 경계에서 어느 채널이 바뀌는지 독립적으로 센다.
        def changes(inputs):
            counts = set()
            for (r, b) in inputs:
                for x, k in zip((r, b), self.k):
                    y = [int(Fraction(x*k+d, 256)) for d in range(22)]
                    counts.update(i for i in range(1, len(y)) if y[i] > y[i-1])
            return counts
        self.assertEqual(changes(pairs), set(range(1, 22)))
        for i in range(len(pairs)):
            self.assertLess(len(changes(pairs[:i] + pairs[i+1:])), 21)

    def test_adaptive_probes(self):
        pending = [list(range(22))]
        for depth in range(3):
            self.assertTrue(any(len(group) > 1 for group in pending))
            next_step = []
            for values in pending:
                if len(values) == 1:
                    next_step.append(values)
                    continue
                a, b = wb.thresholds(min(values), max(values))
                groups = {}
                for d in values:
                    answer = ((self.k[0]*(256+5*a) + d) >> 8,
                              (self.k[1]*(256-5*b) + d) >> 8)
                    groups.setdefault(answer, []).append(d)
                self.assertLessEqual(len(groups), 3)
                next_step.extend(groups.values())
            pending = next_step
        self.assertEqual(sorted(pending), [[i] for i in range(22)])


if __name__ == "__main__":
    unittest.main()
