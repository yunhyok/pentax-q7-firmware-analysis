"""Q7 v1.01 Cross Processing branch counts and optional MIPS residue replay."""

import argparse
from collections import Counter
import json
from math import lcm
from pathlib import Path

if __package__:
    from . import check_cross_shuffle as shuffle
else:
    import check_cross_shuffle as shuffle


M = 1 << 31
A, C = 1103515245, 12345
DIVISORS = tuple(range(8, 13))
PERIOD = lcm(*DIVISORS)
LABELS = [str(d) for d in DIVISORS] + ["generated"]


def draw(seed):
    return (A * seed + C) % M


def preimage(choice, steps=3):
    """Invert ordinary draws in the 31-bit output space."""
    inverse = pow(A, -1, M)
    for _ in range(steps):
        choice = (choice - C) * inverse % M
    return choice


def branch(choice):
    return next((str(d) for d in DIVISORS if choice % d == 0), "generated")


def counts():
    rows = [Counter() for _ in range(8)]
    for r in range(PERIOD):
        # All choices congruent to r share both the branch and the seed mod 8.
        rows[preimage(r) % 8][branch(r)] += 1 + (M - 1 - r) // PERIOD
    # First draw zero makes Box-Muller consume one additional draw.
    retry = preimage(0, 1)
    before = draw(draw(0))
    after = draw(before)
    rows[retry % 8][branch(before)] -= 1
    rows[retry % 8][branch(after)] += 1
    return {
        "effective_seeds": M,
        "selector_period": PERIOD,
        "retry": {"seed": retry, "third_draw": before, "fourth_draw": after},
        "columns": LABELS,
        "counts_by_seed_mod_8": [[row[label] for label in LABELS] for row in rows],
        "totals": [sum(row[label] for row in rows) for label in LABELS],
    }


def samples():
    # Cover one complete selector period, both ends of the final partial
    # period, the upper endpoint and the single radial retry, plus bit 31.
    low = [preimage(k) for k in (*range(PERIOD), M - M % PERIOD - 1, M - M % PERIOD, M - 1)]
    low.append(preimage(0, 1))
    return low + [s + M for s in low]


def witness(seed, code, selector, ptr):
    first = draw(seed)
    expected = draw(draw(first or draw(0)))
    shuffle.check(selector == expected, "native raw selector differs")
    label = branch(selector)
    bank = 0x804DBCF0 if code == 9 else 0x804DBD7C
    address = shuffle.WORK if label == "generated" else bank - (int(label) - 8) * 28
    shuffle.check(ptr == address, "native record differs")


def measure(elf):
    data = counts()
    inputs = samples()
    run = shuffle.replay(elf, inputs=inputs, observe=witness)
    data["native"] = {key: run[key] for key in (
        "elf_sha256", "seeds_per_code", "shuffle_cases", "shuffle_sha256", "record_counts")}
    data["native"]["codes"] = list(shuffle.CODES)
    data["scope"] = ("Exact branch counts for equally weighted 31-bit seeds. Native replay covers "
                     "a finite sample with synthetic counter and thread storage. No timing or JPEG.")
    return data


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path, nargs="?")
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    result = counts() if args.elf is None else measure(args.elf.read_bytes())
    if args.compare:
        saved = json.loads(args.compare.read_text(encoding="utf-8"))
        if args.elf is None:
            saved = {key: saved[key] for key in result}
        shuffle.check(result == saved, "record differs")
    print(json.dumps(result, indent=2))
