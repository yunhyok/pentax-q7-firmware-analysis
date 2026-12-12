"""Independent divisibility counts and native-sample coverage for Q7 1.01."""

from collections import Counter
from itertools import combinations
import json
from math import lcm
from pathlib import Path
import unittest

from tools import check_cross_distribution as dist
from tools import check_cross_shuffle as shuffle


ROOT = Path(__file__).resolve().parents[1]
DATA = json.loads((ROOT / "analysis/cross-distribution.json").read_text(encoding="utf-8"))


def multiples(divisor, residue):
    """Count k divisible by divisor with k % 8 == residue, including zero."""
    step = lcm(8, divisor)
    return sum(1 + (2**31 - 1 - k) // step
               for k in range(0, step, divisor) if k % 8 == residue)


def independent_row(seed_class):
    # Modulo eight, the recurrence is 5*s+1. Three iterations give 5*s+7.
    # The single retry changes the selector but leaves it in the generated branch.
    residue = (5 * seed_class + 7) % 8
    row = []
    for d in range(8, 13):
        # Inclusion-exclusion of all earlier divisors, no period enumeration.
        count = sum((-1)**n * multiples(lcm(d, *prior), residue)
                    for n in range(d - 8 + 1)
                    for prior in combinations(range(8, d), n))
        row.append(count)
    return row + [2**28 - sum(row)]


class CrossDistribution(unittest.TestCase):
    def test_all_classes(self):
        result = dist.counts()
        self.assertEqual(result, {k: DATA[k] for k in result})
        rows = [independent_row(i) for i in range(8)]
        self.assertEqual(rows, result["counts_by_seed_mod_8"])
        self.assertEqual(result["totals"], list(map(sum, zip(*rows))))
        self.assertEqual(sum(result["totals"]), 2**31)
        self.assertEqual(rows[5], [2**28, 0, 0, 0, 0, 0])
        self.assertEqual(result["totals"][-1], 1344888750)

    def test_first_draw_retry(self):
        self.assertEqual(dist.draw(2088216195), 0)
        self.assertEqual(DATA["retry"], {"seed": 2088216195, "third_draw": 1406932606,
                                         "fourth_draw": 654583775})
        for value in (1406932606, 654583775):
            self.assertTrue(all(value % d for d in range(8, 13)))
        dist.witness(2088216195, 9, 654583775, shuffle.WORK)
        with self.assertRaises(ValueError):
            dist.witness(2088216195, 9, 1406932606, shuffle.WORK)
        with self.assertRaises(ValueError):
            dist.witness(80477501, 0, 0, shuffle.WORK)

    def test_mips_sample(self):
        seeds = dist.samples()
        run = DATA["native"]
        self.assertEqual(run["elf_sha256"], shuffle.ELF_SHA)
        self.assertEqual(run["codes"], [0, 8, 9])
        self.assertEqual(len(seeds), len(set(seeds)))
        self.assertEqual(len(seeds), run["seeds_per_code"])
        self.assertEqual(run["shuffle_cases"], len(seeds) * 3)
        self.assertEqual(run["shuffle_sha256"],
                         "2365b5f3dc1b5536e763879be4c0f445868ec2162dfc90e7a24821a2143bfd82")
        self.assertEqual(set(seeds), {s ^ (1 << 31) for s in seeds})
        for k, seed in enumerate(seeds[:3960]):
            self.assertEqual(dist.draw(dist.draw(dist.draw(seed))), k)
        for code in run["codes"]:
            predicted = Counter(hex(shuffle.predict(s, code)[0]) for s in seeds)
            self.assertEqual(predicted, run["record_counts"][str(code)])
