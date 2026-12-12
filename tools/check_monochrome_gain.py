"""Can one set of RGB gains match the Q7 1.01 Monochrome patch medians?"""

import argparse
from collections import Counter
from fractions import Fraction as F
from functools import lru_cache
import json
from math import ceil, floor
from pathlib import Path

if __package__:
    from . import check_monochrome_luma as luma
else:
    import check_monochrome_luma as luma

# Public raw_white_balanced medians, firmware-color-studio 7dba646,
# docs/chart-session-validation.json, Q7 patches 20 and 23 (one-based).
PAIR = {i: tuple(F(v, 10000) for v in pixel) for i, pixel in (
    (20, (5772, 5902, 6142)), (23, (915, 959, 1032)))}
EXAMPLES = (tuple(map(F, ("1.07", "1.01", "1.20"))),
            tuple(map(F, ("1.083", "1.014", "1.083"))))
CAP = 16
WEIGHTS = (4, 16, 1)  # Only the order of subdivision, never applied to pixels.
EPS = luma.patch.HALF_STEP


def at_corner(model, pixel, gains, sign):
    if len(gains) != 3 or min(gains) < 0:
        raise ValueError("expected three nonnegative gains")
    rgb = [min(F(1), (x + sign * EPS) * g) for x, g in zip(pixel, gains)]
    return model.sample(rgb).y


def exclusions(model, targets):
    """Cover the gain cube with closed boxes. Call certify_order first."""
    if any(CAP * (x - EPS) < 1 for pixel in PAIR.values() for x in pixel):
        raise ValueError("cap does not saturate both patches")

    @lru_cache(maxsize=None)
    def bound(i, gains):
        return at_corner(model, PAIR[i], gains, -1 if i == 23 else 1)

    todo = [((F(0),) * 3, (F(CAP),) * 3, 0)]
    while todo:
        lo, hi, depth = todo.pop()
        # Even the most favorable combination of gain and input must fail.
        if (value := bound(23, lo)) > targets[23] + F(1, 2):
            yield lo, hi, depth, 23, value
        elif (value := bound(20, hi)) < targets[20] - F(1, 2):
            yield lo, hi, depth, 20, value
        else:
            if depth >= 48:
                raise ValueError("unresolved gain box")
            axis = max(range(3), key=lambda k: WEIGHTS[k] * (hi[k] - lo[k]))
            mid = (lo[axis] + hi[axis]) / 2
            todo.append((lo, hi[:axis] + (mid,) + hi[axis+1:], depth + 1))
            todo.append((lo[:axis] + (mid,) + lo[axis+1:], hi, depth + 1))


def proof(model, targets):
    boxes = list(exclusions(model, targets))
    lower = [v for _, _, _, i, v in boxes if i == 23]
    upper = [v for _, _, _, i, v in boxes if i == 20]
    return {"cap_for_pair": CAP, "split_weights_rgb": list(WEIGHTS),
            "terminal_boxes": len(boxes), "max_depth": max(b[2] for b in boxes),
            "patch_23_too_bright": len(lower), "patch_20_too_dark": len(upper),
            "min_lower_y_23_rounded_down": floor(min(lower) * 10**6) / 10**6,
            "max_upper_y_20_rounded_up": ceil(max(upper) * 10**6) / 10**6,
            "lower_bound_on_worst_rounded_error": 1}


def evaluate(model, inputs, targets, gains):
    # Monotonicity makes the endpoints sufficient even across tetrahedra.
    residuals, pair = {}, []
    for i, pixel in inputs.items():
        lo = at_corner(model, pixel, gains, -1)
        hi = at_corner(model, pixel, gains, 1)
        if round(lo) != round(hi) or not round(lo) - F(1, 2) < lo <= hi < round(lo) + F(1, 2):
            raise ValueError("example touches or crosses a rounding boundary")
        residuals[str(i)] = round(lo) - targets[i]
        if i in PAIR:
            pair.append({"patch": i, "camera": targets[i], "rounded_y": round(lo),
                         "bounds": [floor(lo * 10**6) / 10**6, ceil(hi * 10**6) / 10**6]})
    counts = Counter(residuals.values())
    return {"gains_rgb": list(map(float, gains)), "witnesses": pair,
            "worst_abs_error": max(map(abs, counts)),
            "error_counts": {str(e): counts[e] for e in sorted(counts)},
            "rounded_y_minus_camera": residuals}


def analyze(chart=None):
    model = luma.patch.Monochrome()
    record = luma.patch.grid.read_public("q7-color-validation.json")
    photo, = (p for p in record["in_camera_developments"]["jpegs"].values()
              if p["custom_image"] == "monochrome")
    levels = photo["target_srgb_255"]
    if (photo["color_space"] != "srgb" or photo["toning"] or any(photo["settings"].values())
            or photo["white_balance_differs_from_shot"] or len(levels) != 24
            or any(len(rgb) != 3 or len(set(rgb)) != 1 for rgb in levels)):
        raise ValueError("expected neutral Q7 Monochrome targets")
    targets = {i: rgb[0] for i, rgb in enumerate(levels, 1)}
    order = luma.certify_order(model)
    result = {
        "scope": "Q7 1.01 Monochrome, filter 0, v=512. One nonnegative gain per channel "
                 "before basic gamma, clipped at 1. Rounded Y only, public medians. "
                 "No firmware, photograph or device replay.",
        "sha256_lf": {**luma.patch.grid.SOURCES, "chart-session-validation.json": luma.patch.CHART_SHA},
        "input_half_step": float(EPS),
        "monotonicity": order,
        "pair_exclusion": proof(model, targets),
        "pair_controls": [evaluate(model, PAIR, targets, (F(g),) * 3) for g in ("1.06", "1.01")],
        "pair_examples": [evaluate(model, PAIR, targets, g) for g in EXAMPLES],
    }
    if chart is not None:
        inputs = luma.chart_inputs(chart, record, photo)
        if any(inputs[i] != pixel for i, pixel in PAIR.items()):
            raise ValueError("Q7 gain witnesses differ from chart")
        examples = [evaluate(model, inputs, targets, g) for g in EXAMPLES]
        if any(e["worst_abs_error"] != result["pair_exclusion"]["lower_bound_on_worst_rounded_error"]
               for e in examples):
            raise ValueError("gain example does not attain the lower bound")
        result["full_chart"] = examples
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chart", type=Path, help="public chart-session-validation.json for 24 patches")
    print(json.dumps(analyze(parser.parse_args().chart), indent=2))
