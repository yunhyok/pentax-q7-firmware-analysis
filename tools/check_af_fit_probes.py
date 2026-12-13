"""Design exact-rational controls for the published Q7 1.01 AF fit cases."""

from collections import Counter
from fractions import Fraction
from itertools import combinations, product
import json
from math import floor
from pathlib import Path


DATA = Path(__file__).resolve().parents[1] / "analysis"
ELF = "a973912dbce5c8e09422c0009892dd47e1d7088e8bd8c9020f2a9c8804149796"
PACKAGE = "8a928b574623c28624127501526d8496a98a42eac3d843def6d3b5ceb074ff3b"
COLUMNS = ["all_trunc", "all_floor", "all_nearest_even",
           "three_trunc", "three_floor", "three_nearest_even"]


def read_source():
    return json.loads((DATA / "portability-evidence.json").read_text(encoding="utf-8"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def vertex(xs, ys):
    """Solve y = a*x^2 + b*x + c by least squares, eliminating c first."""
    n = len(xs)
    x, xx, xxx, xxxx = (sum(t**k for t in xs) for k in range(1, 5))
    y, xy, xxy = (sum(t**k * v for t, v in zip(xs, ys, strict=True)) for k in range(3))
    p, q, r = n*xx - x*x, n*xxx - x*xx, n*xxxx - xx*xx
    u, v = n*xy - x*y, n*xxy - xx*y
    # [p q; q r] [b a]^T = [u v]^T. The determinant cancels in -b/(2a).
    a_num, b_num = p*v - q*u, r*u - q*v
    require(p*r > q*q and a_num < 0, "need a unique concave fit")
    return Fraction(-b_num, 2*a_num)


def vertices(xs, ys):
    # First maximum in input order. Shift a three-point window inward at either end.
    start = min(max(ys.index(max(ys)) - 1, 0), len(xs) - 3)
    return vertex(xs, ys), vertex(xs[start:start+3], ys[start:start+3])


def predictions(pair, nearest=round):
    return tuple(fn(x) for x in pair for fn in (int, floor, nearest))


def check_source(source):
    replay = source["replay"]
    require(source["input_sha256"] == PACKAGE and
            source["analysis_elf_sha256"] == replay["analysis_elf_sha256"] == ELF,
            "source identity")
    estimator = source["af"]["estimator"]
    require(estimator["entry"] == "0x8037d704", "estimator address")
    function, = [f for f in source["selected_functions"] if f["address"] == 0x8037D704]
    calls = {name for row in function["transfers"] if row["kind"] == "call"
             for name in row["target_names"]}
    required = {"CAutoFocusService_" + name for name in
                ("CalSigma", "CalcDeterDelta", "CalcDeterB", "CalcDeterA")}
    require(required | {"__divdf3", "__fixdfsi"} <= calls, "static fit calls")
    cases = replay["af_fit_cases"]
    require([len(c["positions"]) for c in cases] == [5, 5, 5, 3, 10, 11], "case coverage")
    require(cases[-1]["expected"] == 0, "eleven-sample boundary")
    counts = []
    for case in cases[:-1]:
        xs, ys, expected = (case[k] for k in ("positions", "contrast", "expected"))
        require(vertices(xs, ys) == (expected, expected), "prior fitted vertex")
        count = 0
        for triple in combinations(zip(xs, ys, strict=True), 3):
            require(vertex(*zip(*triple)) == expected, "prior three-point vertex")
            count += 1
        counts.append(count)
    control = cases[1]
    require(control["positions"] == [-8, -6, -4, -2, 0] and
            control["contrast"] == [84, 96, 100, 96, 84], "probe baseline")
    return counts, control


def candidates(base, radius):
    for delta in product(range(-radius, radius + 1), repeat=5):
        ys = tuple(y + d for y, d in zip(base, delta, strict=True))
        if ys[0] < ys[1] < ys[2] <= 100 and ys[2] > ys[3] > ys[4]:
            yield ys


def separates(first, second):
    return len(set(zip(first, second, strict=True))) == len(COLUMNS)


def margin(pair):
    # Distance to the closest integral or half-integral boundary.
    return min(abs(2*x - round(2*x)) / 2 for x in pair)


def pair_count(counts):
    # Within a single group every probe repeats exactly the same six predictions.
    return sum(counts[a]*counts[b] for a, b in combinations(counts, 2) if separates(a, b))


def ties_up(x):
    return floor(x + Fraction(1, 2))


def search(control, radius):
    xs = control["positions"]
    fits = {ys: vertices(xs, ys) for ys in candidates(control["contrast"], radius)}
    outputs = {ys: predictions(pair) for ys, pair in fits.items()}
    counts = Counter(outputs.values())
    alternative = Counter(predictions(pair, ties_up) for pair in fits.values())
    mirrors = [ys for ys, row in outputs.items()
               if ys < ys[::-1] and separates(row, outputs[ys[::-1]])]
    summary = {
        "windows": len(outputs),
        "max_distinct_outputs_per_window": max(len(set(row)) for row in counts),
        "nearest_disagreements": sum(n for row, n in counts.items() if row[2] != row[5]),
        "separating_unordered_pairs": pair_count(counts),
        "windows_with_half_ties": sum(any(x.denominator == 2 for x in pair) for pair in fits.values()),
        "separating_pairs_if_ties_toward_positive": pair_count(alternative),
        "separating_mirror_pairs": len(mirrors),
    }
    if mirrors:
        def score(ys):
            return min(margin(fits[ys]), margin(fits[ys[::-1]]))

        best = max(mirrors, key=score)
        summary["best_mirror"] = {
            "minimum_boundary_distance": str(score(best)),
            "ties_for_best": sum(score(ys) == score(best) for ys in mirrors),
            "probes": [{"contrast": list(ys), "vertices": list(map(str, fits[ys])),
                        "predictions": list(outputs[ys])} for ys in (best, best[::-1])],
        }
    return summary


def analyze(source):
    counts, control = check_source(source)
    return {
        "scope": "Q7 1.01 공개 AF 시험 기록과 유리수 모델. 새 입력은 예측이며 원본 재실행·실기 확인 없음.",
        "matching_triples_by_case": counts,
        "matching_triples": sum(counts),
        "eleven_sample_recorded_return": source["replay"]["af_fit_cases"][-1]["expected"],
        "baseline": control,
        "vertex_columns": ["all", "three"],
        "prediction_columns": COLUMNS,
        "by_contrast_radius": {str(r): search(control, r) for r in (1, 2)},
    }


if __name__ == "__main__":
    print(json.dumps(analyze(read_source()), ensure_ascii=False, indent=2))
