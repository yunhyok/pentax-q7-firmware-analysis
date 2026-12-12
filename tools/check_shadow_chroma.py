"""Audit Q7 1.01 shadow chroma weights from the public colour tables alone."""

import hashlib
import itertools
import json
from pathlib import Path


DATA = Path(__file__).resolve().parents[1] / "analysis"
SOURCE_SHA256 = "48079adfd1feea4c782134fd43998b7ae6ddeffdb7d92d239d6669b0991ada17"
# Published v=512 input coordinates in docs/color-engine-tables.md, before the matrix.
AXIS = (0, 75, 179, 337, 591, 1060, 1845, 2876, 4095)
UNITY = 8192


def read_tables(path=DATA / "color-engine-tables.json"):
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != SOURCE_SHA256:
        raise ValueError("unexpected Q7 1.01 public colour tables")
    return json.loads(raw)


def trunc_div(n, denominator):
    return -(abs(n) // denominator) if n < 0 else n // denominator


def natural_matrix(tables):
    # For these settings both Q13 factors before CameraBasic are identities.
    mode, saturation = tables["custom_image_records_u8"]["cntCustomImageUnitNatural"]["values"][:2]
    identity = [UNITY, 0, 0, 0, UNITY, 0, 0, 0, UNITY]
    matrices = tables["matrices_s16"]
    six = tables["matrix_sets_6_s16"]["cnsMakeUpMatrixNatural6"]["values"]
    if ((mode, saturation) != (0, 4) or six != identity * 6
            or matrices["cnarsSatCtlMatrix04"]["values"] != identity):
        raise ValueError("expected Natural and neutral saturation in all six regions")
    base = matrices["cnsCameraBasicMatrix"]["values"]
    rows = []
    for i in range(3):
        row = [trunc_div(x, 32) for x in base[3 * i:3 * i + 3]]
        row[i] += 256 - sum(row)
        rows.append(row)
    return rows


def weight(lut, green):
    # Semantic multiplier only. A bypass and multiplication by unity are equivalent here.
    if green > 256:
        return UNITY
    return lut[min(2047, 2 * (256 - green))]


def chroma_change(rgb, multiplier):
    # Evaluate differences relative to green. Both chroma rows sum to zero.
    r, g, b = rgb
    cb = trunc_div(512 * (b - g) - 173 * (r - g), 1024)
    cr = trunc_div(512 * (r - g) - 83 * (b - g), 1024)
    return any(trunc_div(c * multiplier, UNITY) != c for c in (cb, cr))


def rises(seq):
    return sum(a < b for a, b in itertools.pairwise(seq))


def analyze(tables):
    lut = tables["chroma_suppression_u16"]["arwCChromaSuppressionRatioLut"]["values"]
    if len(lut) != 2048:
        raise ValueError("expected 2048 weights")
    # Enumerate from G'=256 down to the first clamped input, inclusive.
    weights = [weight(lut, g) for g in range(256, -769, -1)]
    matrix = natural_matrix(tables)
    unchanged = []
    totals = []
    by_green = []
    for green in AXIS:
        group = []
        for red, blue in itertools.product(AXIS, repeat=2):
            point = [red, green, blue]
            dots = [sum(a * b for a, b in zip(row, point)) for row in matrix]
            rgb = [trunc_div(x, 256) for x in dots]
            w = weight(lut, rgb[1])
            group.append((w, weight(lut, dots[1] >> 8)))
            if w < UNITY and not chroma_change(rgb, w):
                unchanged.append(point)
        totals.extend(group)
        by_green.append({
            "input_green": green,
            "below_unity": sum(w < UNITY for w, _ in group),
            "half": sum(w == UNITY // 2 for w, _ in group),
        })
    reduced = sum(w < UNITY for w, _ in totals)
    return {
        "scope": "Q7 1.01 public arithmetic model, Natural mode 0, saturation index 4, v=512. "
                 "Before gamma and interpolation. No native replay or device test.",
        "color_engine_tables_sha256_lf": SOURCE_SHA256,
        "full_lut_rises": rises(lut),
        "integer_green": {
            "indices": len(weights),
            "distinct_weights": len(set(weights)),
            "rises_as_green_falls": rises(weights),
            "unity_min_green": min(g for g in range(-768, 257) if weight(lut, g) == UNITY),
            "half_max_green": max(g for g in range(-768, 257) if weight(lut, g) == UNITY // 2),
        },
        "natural": {
            "green_row_q8": matrix[1],
            "nodes": len(totals),
            "below_unity": reduced,
            "changed_cb_or_cr": reduced - len(unchanged),
            "below_unity_unchanged_chroma": unchanged,
            "half": sum(w == UNITY // 2 for w, _ in totals),
            "by_input_green": by_green,
            "floor_green_instead_of_truncating": {
                "below_unity": sum(w < UNITY for _, w in totals),
                "half": sum(w == UNITY // 2 for _, w in totals),
                "different_weights": sum(w != alt for w, alt in totals),
            },
        },
    }


if __name__ == "__main__":
    print(json.dumps(analyze(read_tables()), indent=2))
