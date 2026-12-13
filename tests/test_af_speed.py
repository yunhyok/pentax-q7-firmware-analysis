"""Independent binary32 and boundary checks for the Q7 speed analysis."""

import json
import struct
import sys
import unittest

from tools import check_af_speed as speed

# The earlier module imports its sibling by name when run from tools/.
sys.path.insert(0, str(speed.DATA.parent / "tools"))
try:
    from check_lens_policy import speed_steps
finally:
    sys.path.pop(0)


def f32(value):
    return struct.unpack("<f", struct.pack("<f", value))[0]


class AFSpeedTest(unittest.TestCase):
    def setUp(self):
        self.source = speed.read_source()

    def test_snapshot(self):
        expected = json.loads((speed.DATA / "af-speed.json").read_text(encoding="utf-8"))
        self.assertEqual(speed.analyze(self.source), expected)

    def test_all_inputs_against_public_float_model_and_division(self):
        factor = speed.coefficient(self.source)
        for x in range(65536):
            product = speed_steps(1, x)
            quotient = int(f32(f32(x / 240) * 100))
            self.assertEqual(speed.outputs(x, factor), (product, quotient), x)
            self.assertEqual(speed_steps(0, x), 0)

    def test_rounding_to_even_and_carry(self):
        for q in (1 << 23, (1 << 23) + 1, (1 << 24) - 1):
            self.assertEqual(speed.round24(2 * q + 1), 2 * (q + q % 2))

    def test_zero_is_ambiguous_and_upper_endpoint_is_unique(self):
        self.assertEqual([speed_steps(7, x) for x in range(4)], [0, 0, 0, 1])
        self.assertEqual(speed_steps(0, 65535), 0)
        self.assertEqual([speed_steps(1, x) for x in (65534, 65535)], [27305, 27306])

    def test_division_witnesses_across_the_sign_bit(self):
        factor = speed.coefficient(self.source)
        for x, pair in ((240, (100, 100)), (252, (105, 104)), (65532, (27305, 27304))):
            self.assertEqual(speed.outputs(x, factor), pair)
        first, second = speed.stages(252, factor)
        self.assertEqual([v / speed.SCALE for v in first], [f32(252 * f32(1/240)), f32(252/240)])
        self.assertEqual([v / speed.SCALE for v in second], [105 + 2**-17, 105 - 2**-17])

    def test_reject_changed_constant_and_elf(self):
        for group in self.source["evidence"]:
            for row in group["words"]:
                if row["va"] == "0x803b6d84":
                    row["u32le_word"] = "0x3b888888"
        with self.assertRaisesRegex(ValueError, "speed constants"):
            speed.analyze(self.source)
        self.source["replay"]["analysis_elf_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "source identity"):
            speed.analyze(self.source)

    def test_reject_changed_fixtures(self):
        cases = self.source["replay"]["speed_cases"]
        cases[0]["expected_steps"] += 1
        with self.assertRaisesRegex(ValueError, "fixture result"):
            speed.analyze(self.source)
        cases[0] = cases[1]
        with self.assertRaisesRegex(ValueError, "fixture coverage"):
            speed.analyze(self.source)
