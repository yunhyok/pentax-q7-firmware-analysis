"""Check AF cache timing using explicit strings and a separate counting argument."""

from collections import Counter, defaultdict
from itertools import product
import json
from math import comb
import unittest

from tools import check_af_cache_order as af


class CacheOrderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = af.sources()
        cls.report = af.analyze(cls.docs)

    def test_public_inputs_and_report(self):
        saved = (af.DATA / "af-cache-order.json").read_text(encoding="utf-8")
        self.assertEqual(json.loads(saved), self.report)
        pairs = [(r["motion"], r["vd_validity"])
                 for r in self.report["independent_snapshots"].values()]
        self.assertEqual(pairs, [(0, 1), (2, 1), (3, 1), (2, 0)])
        info = self.report["published_polls_matching_both_start_rules"]
        self.assertEqual((info["foundation_polls"], info["command_polls"]), (23, 29))
        self.assertEqual(info["motion_by_state"], {"1": [0, 1, 2], "2": [0, 2, 128]})
        self.assertEqual(self.report["beq_taken_targets"], {
            "0x8042e600": "0x8042e69c", "0x8042e6a0": "0x8042e70c",
            "0x8042e6b0": "0x8042e6cc"})

    def test_all_planned_inputs(self):
        # None of the snapshots contains 1. Look for the first S after seven
        # samples without running the checker's state machine.
        for labels, rows in self.report["first_completion_counts"].items():
            for size, row in rows.items():
                groups = defaultdict(set)
                observed = Counter()
                for symbols in product(labels, repeat=int(size)):
                    seq = "".join(symbols)
                    hit = seq.find("S", 7)
                    outcome = "none" if hit < 0 else str(hit + 1)
                    observed[outcome] += 1
                    key = (seq.find("S"), tuple(seq.count(k) for k in labels), seq[-1])
                    groups[key].add(outcome)
                conflicts = Counter("/".join(sorted(g)) for g in groups.values() if len(g) > 1)
                self.assertEqual(row["by_first_completion"], observed)
                self.assertEqual(row["same_first_zero_counts_last"], len(groups))
                self.assertEqual(row["ambiguous_groups"], conflicts)

    def test_conflict_count_by_number_of_zeros(self):
        # With j zeros in positions 1..8, a swappable zero at position 8
        # requires 2 <= j <= 7 and first zero in positions 1..(8-j).
        for labels, rows in self.report["first_completion_counts"].items():
            kinds = len(labels) - 1
            per_last = sum((8-j) * comb(8-j+kinds-1, kinds-1) for j in range(2, 8))
            self.assertEqual(rows["9"]["ambiguous_groups"],
                             {"8/9": per_last, "8/none": kinds * per_last})

    def test_seventh_and_eighth(self):
        left, right = (0, 2, 2, 2, 2, 2, 0, 2, 2), (0, 2, 2, 2, 2, 2, 2, 0, 2)
        self.assertEqual(Counter(left), Counter(right))
        self.assertEqual((left.index(0), left[-1]), (right.index(0), right[-1]))
        self.assertIsNone(af.first_event(left))
        self.assertEqual(af.first_event(left + (0,)), 10)
        self.assertEqual(af.first_event(right), 8)
        self.assertEqual(af.poll(1, 6, 0), (2, 7, 0))
        self.assertEqual(af.poll(2, 7, 0), (0, 7, 1))
        self.assertEqual(af.poll(2, 7, 2), (2, 7, 0))
        self.assertEqual(af.poll(2, 7, 3), (2, 7, 0))

    def test_start_bit_control(self):
        diffs = [m for m in range(256) if af.poll(1, 0, m) != af.poll(1, 0, m, odd=True)]
        self.assertEqual(diffs, list(range(3, 256, 2)))
        self.assertIsNone(af.first_event((3, 0)))
        self.assertEqual(af.first_event((3, 0), odd=True), 2)
        self.assertEqual(af.first_event((1, 0)), 2)
        self.assertIsNone(af.first_event((2, 0), odd=True))
        self.assertEqual(af.poll(1, 0, 0, True), (2, 1, 0))

    def test_conflicting_public_records(self):
        docs = af.sources()
        docs["af-completion"]["replay"]["command_cases"][0]["steps"][1]["start_count"] += 1
        with self.assertRaisesRegex(ValueError, "command poll"):
            af.compare_polls(docs)
        source = docs["af-completion"]["evidence"]
        row, = (w for g in source for w in g["words"] if w["va"] == "0x8042e6a0")
        row["u32le_word"] = "0"
        with self.assertRaisesRegex(ValueError, "disagree"):
            af.branch_checks(docs)


if __name__ == "__main__":
    unittest.main()
