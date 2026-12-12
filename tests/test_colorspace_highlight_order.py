"""Check Q7 highlight order without drawing a buffer."""

from collections import Counter
from itertools import combinations, permutations
import json
from pathlib import Path
import unittest

from tools import check_colorspace_highlight_order as model


DATA = Path(__file__).resolve().parents[1] / "analysis"
ORDERS = ["".join(p) for p in permutations("12345")]
NAMES = ("srgb-highlight", "adobergb-highlight")


def read(name):
    return json.loads((DATA / f"colorspace-{name}.json").read_text(encoding="utf-8"))


def coverage(commands):
    """Group coordinates by all covering commands, ignoring their order."""
    pixels = Counter()
    for y in range(176):
        for x in range(736):
            hits = "".join(str(i) for i, (a, b, w, h, _, _) in enumerate(commands, 1)
                           if a <= x < a + w and b <= y < b + h)
            pixels[hits] += 1
    return pixels


class HighlightOrderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = read("highlight-order")
        cls.cases = {case["name"]: case["steps"] for case in read("raster")["replay"]["cases"]}
        cls.regions = {name: coverage([s["command"] for s in cls.cases[name]]) for name in NAMES}

    def test_reproduce_results(self):
        self.assertEqual(model.result(), self.data)
        for name, top in zip(NAMES, (64, 112)):
            record = self.data[name]
            self.assertEqual((record["row_y"], record["refreshes_checked"],
                              record["verified_frame_hashes"], record["orders"]), (top, 2, 5, 120))
            self.assertEqual(record["probe_values"], [77, 77, 79, 79])
            self.assertEqual(record["matches_four_probes"], ["12345"])

    def test_only_two_overlaps_can_change_the_result(self):
        for name in NAMES:
            regions = self.regions[name]
            self.assertEqual({k: v for k, v in regions.items() if len(k) > 1},
                             {"12": 24, "14": 8, "15": 1424, "34": 16})
            self.assertEqual([s["command"][4] for s in self.cases[name]], [77, 77, 79, 79, 78])
            distances = Counter()
            for order in ORDERS:
                distances[sum(regions["1" + digit] for digit in "45"
                              if order.index(digit) < order.index("1"))] += 1
            self.assertEqual(sorted([d, n] for d, n in distances.items()), self.data[name]["final_frames"])

    def test_fixed_and_request_relative_checkpoints(self):
        for name in NAMES:
            row, regions = self.data[name], self.regions[name]
            # Area of a union, irrespective of the winning index in each region.
            def area(prefix):
                return sum(n for hits, n in regions.items() if set(prefix).intersection(hits))

            fixed, scheduled, counts = [], [], {}
            for p in ORDERS:
                if set(p[:2]) == set("12") and p[-1] == "5":
                    fixed.append(p)
                if set(p[1::2] + p[-1]) == set("245"):
                    scheduled.append(p)
                counts[p] = [area(p[:i]) for i, digit in enumerate(p, 1) if digit in "245"]
            self.assertEqual(row["matches_frames_at_fixed_steps"], fixed)
            self.assertEqual(row["matches_request_steps_alone"], len(scheduled))
            target = [4472, 7504, 34560]
            self.assertEqual(row["matches_each_request_count_in_isolation"],
                             [sum(c[i] == value for c in counts.values()) for i, value in enumerate(target)])
            self.assertEqual([p for p, c in counts.items() if c[:2] == target[:2]], ["12345"])
            self.assertEqual(row["matches_first_two_request_counts"], ["12345"])
            self.assertEqual(row["matches_counts_following_requests"], ["12345"])

    def test_three_distinct_probe_positions_are_necessary(self):
        for name in NAMES:
            indices = {str(i): s["command"][4] for i, s in enumerate(self.cases[name], 1)}

            def trace(p, hits):
                value = 165
                values = []
                for digit in p:
                    if digit in hits:
                        value = indices[digit]
                    values.append(value)
                return values

            # Even all five snapshots at any pair of positions leave a rival.
            candidates = {hits: {p for p in ORDERS if trace(p, hits) == trace("12345", hits)}
                          for hits in self.regions[name]}
            self.assertEqual(min(len(a & b) for a, b in combinations(candidates.values(), 2)), 2)
            self.assertEqual([p for p in ORDERS if
                              [trace(p, hits)[i] for i, hits in enumerate(("14", "2", "3", "14"))]
                              == [77, 77, 79, 79]], ["12345"])

    def test_reject_mixed_or_altered_records(self):
        for defect in ("elf", "command", "digest", "count", "request", "fill"):
            with self.subTest(defect=defect):
                render, raster = read("render"), read("raster")
                step = raster["replay"]["cases"][0]["steps"][1]
                if defect == "elf":
                    render["analysis_elf_sha256"] = "0" * 64
                elif defect == "command":
                    render["replay"]["refresh_cases"][2]["frame_commands"][2][0] += 1
                elif defect == "digest":
                    step["frame_sha256"] = "0" * 64
                elif defect == "count":
                    step["changed_bytes"] += 1
                elif defect == "request":
                    step["cache_requests"] = []
                else:
                    raster["replay"]["buffer"]["fill"] = 0
                with self.assertRaises(ValueError):
                    model.analyze(render, raster)
