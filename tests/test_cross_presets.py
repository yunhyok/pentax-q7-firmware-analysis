"""Firmware-free checks of the Cross Processing preset settings record for Q7 1.01."""

import json
from pathlib import Path
import unittest

from tools import check_cross_presets as presets


ROOT = Path(__file__).resolve().parents[1]


def data(name):
    return json.loads((ROOT / "analysis" / name).read_text(encoding="utf-8"))


class CrossPresets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = data("cross-presets.json")
        cls.rows = cls.record["presets"]

    def test_same_records_as_the_tone_table_check(self):
        self.assertEqual(self.record["elf_sha256"], presets.shuffle.ELF_SHA)
        self.assertEqual([(row["preset"], row["record"], row["rgb_indices"]) for row in self.rows],
                         [(row["preset"], row["record"], row["rgb_indices"])
                          for row in data("cross-processing.json")["presets"]])

    def test_settings_are_muted_with_saturation_and_contrast(self):
        muted = data("color-engine-tables.json")["custom_image_records_u8"]["cntCustomImageUnitHonoka"]["values"]
        common = {"mode": muted[0], "saturation": 4, "contrast": -4, "hue": 4, "toning": 0}
        self.assertEqual([row["menu"] for row in self.rows],
                         [{**common, "sharpness": 2, "key": 0}] + 2 * [{**common, "sharpness": 1, "key": 2}])
        for row in self.rows:
            self.assertEqual(row["menu"], presets.menu(row["bytes"]))
            # Six setting bytes, the toning colour and the three table numbers; nothing else.
            self.assertEqual(row["settings_written"], [["0x34", "0x3a"], ["0x3c", "0x3d"], ["0x44", "0x50"]])
        # Presets 2 and 3 differ only in the order of the tables.
        self.assertEqual(self.rows[1]["bytes"], self.rows[2]["bytes"])
        self.assertNotEqual(self.rows[1]["rgb_indices"], self.rows[2]["rgb_indices"])
        self.assertEqual(self.record["toning_control"], {"record_byte_8": 3, "settings_0x3c": 3})

    def test_shot_record_order(self):
        # The order check_cross_shuffle compares for 780 shuffles: mode, saturation, hue, key, contrast, sharpness.
        self.assertEqual(presets.snapshot((1, 2, 3, 4, 5, 6), (0, 2, 1)), [1, 2, 6, 5, 3, 4, 0, 0, 2, 1])
        for row in self.rows:
            self.assertEqual(row["shot_record"], presets.snapshot(row["bytes"], row["rgb_indices"]))
            self.assertEqual(row["shot_record_written"], [["0x1860", "0x1861"], ["0x1864", "0x187c"]])

    def test_camera_jpeg_holds_the_values_of_preset_1(self):
        self.assertEqual(self.record["camera_jpeg"], presets.JPEG)
        params = self.record["camera_jpeg"]["cross_process_params_0x0235"]
        self.assertEqual([row["shot_record"] == params for row in self.rows], [True, False, False])

    def test_reject_wrong_image(self):
        with self.assertRaises(ValueError):
            presets.replay(b"not the analysis ELF")
