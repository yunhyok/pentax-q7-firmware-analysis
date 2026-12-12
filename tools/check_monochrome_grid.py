"""Check channel equality in the public Q7 1.01 Monochrome model."""

import hashlib
import itertools
import json
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "analysis"
SOURCES = {
    "color-engine-tables.json": "48079adfd1feea4c782134fd43998b7ae6ddeffdb7d92d239d6669b0991ada17",
    "q7-color-validation.json": "83cd42c117eae39bbfb121bc98f68d179280ac3f1fc3c9269a9d19b03eab49ca",
}
# Inputs in docs/color-engine-tables.md, for nominal basic gamma (v = 512).
AXIS = (0, 75, 179, 337, 591, 1060, 1845, 2876, 4095)


def read_public(name, folder=DATA):
    raw = (folder / name).read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(raw).hexdigest() != SOURCES[name]:
        raise ValueError(f"unexpected Q7 1.01 record: {name}")
    return json.loads(raw)


def trunc(x, d):
    return -(abs(x) // d) if x < 0 else x // d


def filter_row(tables, index):
    # The six Monotone region matrices are identities. The three filter
    # rows are identical until a different diagonal entry is fixed per row.
    regions = tables["matrix_sets_6_s16"]["cnsMakeUpMatrixMonotone6"]["values"]
    matrices = tables["matrices_s16"]
    effect = matrices[f"cnarsFilterEffectMatrix{index:02d}"]["values"]
    if regions != [8192, 0, 0, 0, 8192, 0, 0, 0, 8192] * 6 or effect != effect[:3] * 3:
        raise ValueError("unexpected Monochrome region or filter matrix")
    sensor = matrices["cnsCameraBasicMatrix"]["values"]
    row = []
    for col in range(3):
        dot = sum(a * b for a, b in zip(effect[:3], sensor[col::3]))
        row.append(trunc((dot + 4096) // 8192, 32))
    return row, 256 - sum(row)


def neutral_gamma(tables):
    # Key and contrast 0. At v=512 the Middle column meets grey exactly.
    points = tables["tone_u16"]["cnarwBasicTone512Middle"]["values"]
    constants = tables["tone_constants_u16"]
    cap, = constants["cnwBasicToneSaturationPointMin"]["values"]
    top, = constants["cnwBasicToneSaturationPointOutput"]["values"]
    if points[32] != 64 * 118 or (cap, top) != (16130, 4095):
        raise ValueError("unexpected reference grey or scale")
    gamma = []
    for x in range(2048):
        i, t = divmod(x, 16)
        level = ((16 - t) * points[i] + t * points[i + 1]) // 16
        gamma.append(min(top, level * top // cap))
    pivot = min(top, points[128] * top // cap)
    gamma.extend(pivot + (top - pivot) * t // 2047 for t in range(2048))
    return gamma


def stages(rgb, row, delta, lut, gamma):
    common = sum(a * b for a, b in zip(row, rgb))
    matrix = [trunc(common + delta * x, 256) for x in rgb]
    r, g, b = matrix
    y = trunc(306 * r + 601 * g + 117 * b, 1024)
    cb = trunc(512 * (b - g) - 173 * (r - g), 1024)
    cr = trunc(512 * (r - g) - 83 * (b - g), 1024)
    if g <= 256:
        w = lut[min(2047, 2 * (256 - g))]
        cb, cr = trunc(cb * w, 8192), trunc(cr * w, 8192)
    offsets = (1436 * cr, -352 * cb - 731 * cr, 1815 * cb)
    clipped = [max(0, min(4095, trunc(1024 * y + z, 1024))) for z in offsets]
    return matrix, clipped, [gamma[x] for x in clipped]


def spread(rgb):
    return max(rgb) - min(rgb)


def chart_check(validation):
    entries = validation["in_camera_developments"]["jpegs"].values()
    photo, = (x for x in entries if x["custom_image"] == "monochrome")
    camera = photo["target_srgb_255"]
    model = photo["offline_model"]["per_patch_srgb_255"]
    if len(camera) != 24 or len(model) != 24 or any(len(x) != 3 for x in camera + model):
        raise ValueError("expected two sets of 24 RGB triples")
    return {
        "patches": len(camera),
        "camera_non_neutral": [i for i, x in enumerate(camera, 1) if spread(x)],
        "model_non_neutral": [
            {"patch": i, "model": x, "camera": camera[i - 1]}
            for i, x in enumerate(model, 1) if spread(x)
        ],
    }


def analyze():
    tables = read_public("color-engine-tables.json")
    record = tables["custom_image_records_u8"]["cntCustomImageUnitMonotone"]["values"]
    if (record[0], record[2], record[4], record[6], record[7]) != (10, 4, 4, 0, 4):
        raise ValueError("unexpected Monochrome defaults")
    gamma = neutral_gamma(tables)
    lut = tables["chroma_suppression_u16"]["arwCChromaSuppressionRatioLut"]["values"]
    filters = []
    for index in range(9):
        row, delta = filter_row(tables, index)
        samples = [stages(rgb, row, delta, lut, gamma)
                   for rgb in itertools.product(AXIS, repeat=3)]
        matrix, clipped, output = zip(*samples)
        filters.append({
            "index": index,
            "diagonal_adjustment": delta,
            "unequal_after_matrix": sum(bool(spread(x)) for x in matrix),
            "unequal_before_gamma": sum(bool(spread(x)) for x in clipped),
            "unequal_after_gamma": sum(bool(spread(x)) for x in output),
            "max_spread_after_gamma": max(map(spread, output)),
        })
    return {
        "scope": "Q7 1.01 Monochrome, key and contrast 0, v=512. Public grid model before "
                 "interpolation. Separate published chart data. No native replay or device test.",
        "sha256_lf": SOURCES,
        "nodes_per_filter": len(AXIS) ** 3,
        "filters": filters,
        "chart_srgb_255": chart_check(read_public("q7-color-validation.json")),
    }


if __name__ == "__main__":
    print(json.dumps(analyze(), indent=2))
