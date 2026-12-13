"""Q7 1.01 public Monochrome patch model. No firmware or photographs required."""

import argparse
from fractions import Fraction as F
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from typing import NamedTuple

if __package__:
    from . import check_monochrome_grid as grid
else:
    import check_monochrome_grid as grid

# firmware-color-studio 7dba646, docs/chart-session-validation.json,
# pairs.pentax-q7.patches[4].raw_white_balanced (public medians, four decimals).
CHART_SHA = "59fcdbdc5ff51e3380094d3f8d49a4f74781635a6bfb921228ed5a3c468604a6"
BLUE_FLOWER = tuple(F(x, 10000) for x in (2777, 2861, 4256))
HALF_STEP = F(1, 20000)


def basic_gamma(tables):
    """The nominal v=512 address curve, distinct from the grid's output gamma."""
    curves = tables["tone_u16"]
    mid, low = (curves[f"cnarwBasicTone512{part}"]["values"] for part in ("Middle", "Low"))
    if mid[32] != 7552 or low[32] != 7552:
        raise ValueError("the 512 column must meet reference grey")
    rates = tables["composition_rate_u16"]["cnwHighlightShadowCompositionRate2048"]["values"]

    def point(i, contrast):
        w = (12 + contrast) * 512 // 12
        return (w * mid[i] + (512 - w) * low[i] + 256) // 512

    points = []
    for i in range(256):
        weight = 2048 if i <= 8 or i >= 128 else rates[32 * max(i, 32) // min(i, 32) - 32]
        far = point(i, -6 if i < 32 else -7)
        points.append((weight * far + (2048 - weight) * point(i, -4) + 1024) // 2048)
    return [min(4095, ((16 - k) * a + k * b) // 16 * 4095 // 16130)
            for a, b in zip(points, points[1:] + points[-1:]) for k in range(16)]


def position(basic, x):
    if not 0 <= x <= 1:
        raise ValueError("patch outside the normalized input cube")
    t = 4095 * F(x)
    i = int(t)
    code = basic[i] + (t - i) * (basic[min(i + 1, 4095)] - basic[i])
    return code / 512 if code < 3584 else 7 + (code - 3584) / 511


def tetrahedron(pos):
    lower = tuple(min(int(x), 7) for x in pos)
    parts = [x - i for x, i in zip(pos, lower)]
    order = sorted(range(3), key=parts.__getitem__, reverse=True)
    steps = [1] + [parts[j] for j in order] + [0]
    vertices = [lower]
    for axis in order:
        vertices.append(tuple(x + (i == axis) for i, x in enumerate(vertices[-1])))
    return vertices, [a - b for a, b in zip(steps, steps[1:])]


def chroma_gain(y):
    return min(1, max(0, F(255 - y, 55)))


class Sample(NamedTuple):
    vertices: list
    weights: list
    nodes: list
    y: F
    offsets: list


def render(sample):
    return [sample.y + chroma_gain(sample.y) * offset for offset in sample.offsets]


class Monochrome:
    def __init__(self):
        self.axis = grid.AXIS
        t = grid.read_public("color-engine-tables.json")
        self.basic = basic_gamma(t)
        self.gamma = grid.neutral_gamma(t)
        self.lut = t["chroma_suppression_u16"]["arwCChromaSuppressionRatioLut"]["values"]
        self.row, self.delta = grid.filter_row(t, 0)
        self.yc = t["ycbcr_s16"]["arcnwYCbCrConversionMatrixDefault"]["values"]
        if t["chroma_suppression_param_u16"]["arcntChromaSuppression"]["values"][13] != 200:
            raise ValueError("unexpected highlight threshold")

    def sample(self, pixel, common=None):
        # Control: assign the missing unit to the same column in every row.
        row, delta = self.row, self.delta
        if common is not None:
            row = [x + delta * (i == common) for i, x in enumerate(row)]
            delta = 0
        vertices, weights = tetrahedron([position(self.basic, x) for x in pixel])
        nodes = [grid.stages(tuple(self.axis[i] for i in v), row, delta, self.lut, self.gamma)[2]
                 for v in vertices]
        rgb = [sum(w * value for w, value in zip(weights, channel)) for channel in zip(*nodes)]
        y, cb, cr = [sum(a * b for a, b in zip(rgb, self.yc[i:i+3])) * F(255, 4095 * 256)
                     for i in (0, 3, 6)]
        # sRGB, hue 0, no toning. JFIF decode on the 0..255 scale.
        if not 0 <= y <= 255 or max(abs(cb), abs(cr)) > F(255, 2):
            raise ValueError("unexpected YC clipping")
        offsets = [cr * F(1402, 1000), -(344136 * cb + 714136 * cr) / 1000000,
                   cb * F(1772, 1000)]
        return Sample(vertices, weights, nodes, y, offsets)

    def bounds(self, pixel):
        """Enclose ALL inputs rounding to these four decimals, including ties."""
        spans = [(x - HALF_STEP, x + HALF_STEP) for x in pixel]
        for lo, hi in spans:
            knots = self.basic[int(lo * 4095):int(hi * 4095) + 2]
            if sorted(knots) != knots:
                raise ValueError("non-monotone address interval")
        # Separate monotone axes map the box onto a box. A single tetrahedron
        # contains it by convexity if all eight transformed corners lie in it.
        samples = [self.sample(corner) for corner in product(*spans)]
        if any(s.vertices != samples[0].vertices for s in samples):
            raise ValueError("split the box at a tetrahedron boundary")
        light = [s.y for s in samples]
        if max(light) <= 200:
            candidates = list(zip(*(render(s) for s in samples)))  # affine, tight
        else:
            # Enclose Y and each additive chroma term independently. Their
            # combination is bilinear on either side of the gain breakpoint.
            ys = {min(light), max(light)}
            if min(light) < 200 < max(light):
                ys.add(200)
            candidates = [[y + chroma_gain(y) * c for y in ys for c in (min(col), max(col))]
                          for col in zip(*(s.offsets for s in samples))]
        bounds = [(min(col), max(col)) for col in candidates]
        if any(lo < 0 or hi > 255 for lo, hi in bounds):
            raise ValueError("unexpected RGB clipping")
        return bounds


def rounded(rgb):
    return [round(x) for x in rgb]


def check_chart(path, record, photo, model):
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    if sha256(raw).hexdigest() != CHART_SHA:
        raise ValueError("unexpected chart-session-validation.json")
    data = json.loads(raw, parse_float=F)
    pair = data["pairs"]["pentax-q7"]
    other = data["developments"]["pentax-q7"][photo["file"]]
    inputs = [p["raw_white_balanced"] for p in pair["patches"]]
    if (pair["raw"]["sha256"] != record["sample"]["sha256"] or other["sha256"] != photo["sha256"]
            or other["white_balance"] != pair["raw"]["white_balance"][:3]
            or other["white_balance_differs_from_the_shot"] or pair["recipe"]["mode"] != "landscape"
            or len(inputs) != 24 or tuple(inputs[4]) != BLUE_FLOWER):
        raise ValueError("mismatched Q7 source, white balance or patch")
    outputs = [render(model.sample(p)) for p in inputs]
    targets = photo["offline_model"]["per_patch_srgb_255"]
    if list(map(rounded, outputs)) != targets:
        raise ValueError("offline patch mismatch")
    stable, examples = [], []
    for index, p in enumerate(inputs, 1):
        if all(round(lo) == round(hi) for lo, hi in model.bounds(p)):
            stable.append(index)
        else:
            # Strict interior witnesses, independent of how ties are rounded.
            evidence = [rounded(render(model.sample([v + F(s, 1000000) for v in p])))
                        for s in (-49, 49)]
            if evidence[0] == evidence[1]:
                raise ValueError("inconclusive bounds")
            examples.append({"patch": index, "minus_0.000049": evidence[0], "plus_0.000049": evidence[1]})
    return {"matched_offline_patches": len(outputs),
            "unequal_before_rounding": sum(max(x) != min(x) for x in outputs),
            "unequal_after_rounding": [i for i, x in enumerate(targets, 1) if min(x) != max(x)],
            "stable_over_input_boxes": len(stable), "counterexamples": examples}


def analyze(chart=None):
    model = Monochrome()
    record = grid.read_public("q7-color-validation.json")
    photo, = (p for p in record["in_camera_developments"]["jpegs"].values()
              if p["custom_image"] == "monochrome")
    if (photo["color_space"] != "srgb" or photo["toning"] or any(photo["settings"].values())
            or photo["white_balance_differs_from_shot"]):
        raise ValueError("unexpected Monochrome settings")
    sample = model.sample(BLUE_FLOWER)
    vertices, weights, nodes, y, _ = sample
    rgb = render(sample)
    if rounded(rgb) != photo["offline_model"]["per_patch_srgb_255"][4]:
        raise ValueError("patch 5 mismatch")
    report = {
        "scope": "Q7 1.01 public model, filter 0, v=512. No firmware, photograph or device replay.",
        "sha256_lf": {**grid.SOURCES, "chart-session-validation.json": CHART_SHA},
        "patch": 5,
        "vertices": [{"index": list(v), "weight": float(w), "rgb12": node}
                     for v, w, node in zip(vertices, weights, nodes)],
        "luma_255": float(y),
        "before_rounding": list(map(float, rgb)),
        "bounds_for_half_step_0.00005": [list(map(float, b)) for b in model.bounds(BLUE_FLOWER)],
        "rounded_model": rounded(rgb),
        "camera_record": photo["target_srgb_255"][4],
        "zero_chroma_control": [round(y)] * 3,
        "same_column_controls": {c: rounded(render(model.sample(BLUE_FLOWER, i)))
                                 for i, c in enumerate("RGB")},
    }
    if chart is not None:
        report["full_chart"] = check_chart(chart, record, photo, model)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chart", type=Path, help="public chart-session-validation.json for 24 patches")
    print(json.dumps(analyze(parser.parse_args().chart), indent=2))
