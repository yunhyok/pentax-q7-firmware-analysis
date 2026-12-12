"""Q7 1.01 Monochrome patch medians: bounds for a common gain or tone curve."""

import argparse
from fractions import Fraction as F
from hashlib import sha256
from itertools import combinations, product
import json
from math import ceil, floor
from pathlib import Path
from typing import NamedTuple

if __package__:
    from . import check_monochrome_patch as patch
else:
    import check_monochrome_patch as patch

# Four public raw_white_balanced medians from firmware-color-studio 7dba646,
# docs/chart-session-validation.json, pairs.pentax-q7.patches (one-based).
WITNESSES = {i: tuple(F(v, 10000) for v in values) for i, values in (
    (6, (2637, 4791, 5015)), (9, (5168, 1997, 1699)),
    (12, (6243, 3908, 1670)), (23, (915, 959, 1032)))}
SPLIT = F("1.034")
EXAMPLE = F("1.04")


def certify_order(model):
    """An axis derivative in any tetrahedron equals a directed grid edge."""
    steps = [b - a for a, b in zip(model.basic, model.basic[1:])]
    if len(steps) != 4095 or min(steps) < 0:
        raise ValueError("non-monotone basic gamma")
    nodes = {}
    for v in product(range(9), repeat=3):
        rgb = tuple(patch.grid.AXIS[j] for j in v)
        out = patch.grid.stages(rgb, model.row, model.delta, model.lut, model.gamma)[2]
        nodes[v] = sum(a * b for a, b in zip(model.yc[:3], out))
    diffs = []
    for v, value in nodes.items():
        for axis in range(3):
            if v[axis] < 8:
                other = tuple(j + (k == axis) for k, j in enumerate(v))
                diffs.append(nodes[other] - value)
    if min(diffs) < 0:
        raise ValueError("decreasing luma on a grid edge")
    return {"basic_steps": len(steps), "min_basic_step": min(steps),
            "grid_edges": len(diffs), "min_edge_before_scale_255_over_4095x256": min(diffs)}


class Band(NamedTuple):
    index: int
    target: int
    lo: F
    y: F
    hi: F

    def record(self):
        return {"patch": self.index, "camera": self.target, "y": round(float(self.y), 6),
                "bounds": [floor(self.lo * 10**6) / 10**6, ceil(self.hi * 10**6) / 10**6]}


def measure(model, inputs, targets, gain):
    # certify_order proves that the all-low and all-high corners suffice,
    # even if the input interval crosses gamma knots or tetrahedron faces.
    if gain < 0:
        raise ValueError("negative input gain")
    result = {}
    for i, pixel in inputs.items():
        values = [model.sample([min(F(1), (v + d) * gain) for v in pixel]).y
                  for d in (-patch.HALF_STEP, 0, patch.HALF_STEP)]
        result[i] = Band(i, targets[i - 1][0], *values)
    return result


def summarize(bands):
    ordered = sorted(bands.values(), key=lambda b: b.lo)
    pairs = list(combinations(ordered, 2))
    if any(a.hi >= b.lo for a, b in pairs):
        raise ValueError("overlapping luma intervals")
    drops = [(a, b) for a, b in pairs if a.target > b.target]
    # With integer outputs and max error e, each drop must be <= 2e.
    # Keep a target where possible without exceeding a later upper bound.
    e = max(((a.target - b.target + 1) // 2 for a, b in drops), default=0)
    level = 0
    changes = []
    for k, band in enumerate(ordered):
        ceiling = min(b.target for b in ordered[k:]) + e
        level = max(level, min(band.target, ceiling))
        if abs(level - band.target) > e:
            raise ValueError("curve failed to attain the bound")
        if level != band.target:
            changes.append([band.index, level])
    return {
        "pairs_checked": len(pairs),
        "order_low_to_high": [b.index for b in ordered],
        "inversions": [[a.index, b.index] for a, b in drops],
        "same_rounded_y_for_entire_boxes": [
            [a.index, b.index] for a, b in pairs if round(a.lo) == round(b.hi)],
        "worst_abs_error_round_y": max(abs(round(v) - b.target)
                                       for b in ordered for v in (b.lo, b.hi)),
        "min_worst_abs_error_nondecreasing_curve": e,
        "curve_changes_from_camera_patch_and_level": changes,
    }


def gain_bound(model, targets):
    # One split covers ALL nonnegative multiplicative input gains, with
    # componentwise saturation at 1. No grid search over gains is involved.
    bands = measure(model, {i: WITNESSES[i] for i in (9, 23)}, targets, SPLIT)
    below = bands[9].target - round(bands[9].hi)
    above = round(bands[23].lo) - bands[23].target
    return {"split": float(SPLIT), "at_split": [b.record() for b in bands.values()],
            "min_error_at_or_below": below, "min_error_at_or_above": above,
            "lower_bound": min(below, above)}


def compare(model, inputs, photo, lower_bound, *, include_bands=False):
    targets = photo["target_srgb_255"]
    offline = photo["offline_model"]["per_patch_srgb_255"]
    for i, pixel in inputs.items():
        if patch.rounded(patch.render(model.sample(pixel))) != offline[i - 1]:
            raise ValueError("offline model mismatch")
    result = {}
    for gain in (F(1), SPLIT, EXAMPLE):
        bands = measure(model, inputs, targets, gain)
        stats = summarize(bands)
        if include_bands:
            stats["witnesses"] = [b.record() for b in bands.values()]
        result[str(float(gain))] = stats
        if gain in (SPLIT, EXAMPLE) and stats["worst_abs_error_round_y"] != lower_bound:
            raise ValueError("interval endpoint did not attain the bound")
    return result


def chart_inputs(path, record, photo):
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    if sha256(raw).hexdigest() != patch.CHART_SHA:
        raise ValueError("unexpected chart-session-validation.json")
    data = json.loads(raw, parse_float=F)
    pair = data["pairs"]["pentax-q7"]
    jpeg = data["developments"]["pentax-q7"][photo["file"]]
    inputs = {i: tuple(p["raw_white_balanced"]) for i, p in enumerate(pair["patches"], 1)}
    if (pair["raw"]["sha256"] != record["sample"]["sha256"]
            or jpeg["sha256"] != photo["sha256"]
            or jpeg["white_balance"] != pair["raw"]["white_balance"][:3]
            or len(inputs) != 24 or any(inputs[i] != x for i, x in WITNESSES.items())):
        raise ValueError("Q7 chart or patch mismatch")
    return inputs


def analyze(chart=None):
    model = patch.Monochrome()
    record = patch.grid.read_public("q7-color-validation.json")
    photo, = (p for p in record["in_camera_developments"]["jpegs"].values()
              if p["custom_image"] == "monochrome")
    targets = photo["target_srgb_255"]
    if (photo["color_space"] != "srgb" or photo["toning"] or any(photo["settings"].values())
            or photo["white_balance_differs_from_shot"] or len(targets) != 24
            or any(len(rgb) != 3 or len(set(rgb)) != 1 for rgb in targets)):
        raise ValueError("expected neutral Q7 Monochrome targets")
    order = certify_order(model)
    bound = gain_bound(model, targets)
    report = {
        "scope": "Q7 1.01 public patch medians only. Filter 0, v=512. Compare rounded Y "
                 "to neutral JPEG records. No firmware, image or device replay.",
        "sha256_lf": {**patch.grid.SOURCES, "chart-session-validation.json": patch.CHART_SHA},
        "input_half_step": float(patch.HALF_STEP),
        "monotonicity": order,
        "gain_only": bound,
        "four_patches_by_gain": compare(model, WITNESSES, photo, bound["lower_bound"],
                                         include_bands=True),
    }
    if chart is not None:
        inputs = chart_inputs(chart, record, photo)
        report["full_chart_by_gain"] = compare(model, inputs, photo, bound["lower_bound"])
    # For each patch, all rounded levels in between are bracketed by the
    # endpoint levels. This proves optimality on a whole interval, not just
    # two gains. It does not infer inversion counts at intermediate gains.
    bound["attained_on_closed_interval"] = [float(SPLIT), float(EXAMPLE)]
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chart", type=Path, help="public chart-session-validation.json for 24 patches")
    print(json.dumps(analyze(parser.parse_args().chart), indent=2))
