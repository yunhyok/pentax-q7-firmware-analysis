"""Q7 1.01 기본 감마의 포화 구간과 3차원 표의 마지막 입력을 대조한다."""

import argparse
from copy import copy
from fractions import Fraction as F
from hashlib import sha256
from itertools import groupby, product
import json
from pathlib import Path

if __package__:
    from . import check_monochrome_luma as luma
else:
    import check_monochrome_luma as luma

patch = luma.patch
grid = patch.grid
# firmware-color-studio 7dba646, docs/chart-session-validation.json,
# pairs.pentax-q7.patches의 16번과 19번 raw_white_balanced.
INPUTS = {i: tuple(F(x, 10000) for x in rgb) for i, rgb in (
    (16, (7665, 5819, 2313)), (19, (8272, 8306, 8388)))}
PRIOR_SHA = "87831620e38a3f12f0ca078d156f2e8295cc73b414b3f5e5ac5189f934f5f693"


def crossings(basic, levels):
    """출력이 목표 이상이 되는 최초 입력과 목표에 정확히 맞는 입력 수를 구분한다."""
    if (len(basic) != 4096 or basic[0] != 0 or basic[-1] != 4095 or
            any(a > b for a, b in zip(basic, basic[1:]))):
        raise ValueError("기본 감마의 길이·범위·단조성 확인 필요")
    rows = []
    for level in levels:
        x = next(i for i, y in enumerate(basic) if y >= level)
        rows.append({"level": level, "first_ge": x, "previous": basic[x-1] if x else None,
                     "output": basic[x], "equal_count": basic.count(level)})
    return rows


def identity(axis, lut):
    """기존 Cross Processing 검사에서 프리셋을 적용하기 전의 항등 입력 대조군."""
    points = list(product(axis, repeat=3))
    # 공통 계수는 0, 각 대각 성분만 256으로 두고 출력 감마는 항등식으로 둔다.
    values = [grid.stages(rgb, (0, 0, 0), 256, lut, range(4096))[2] for rgb in points]
    flat = [c for row in values for c in row]
    high = max(flat)
    index = flat.index(high) // 3
    return {"endpoint": axis[-1], "min": min(flat), "max": high, "count_4095": flat.count(4095),
            "first_max_input": list(points[index]),
            "first_max_output": values[index], "white_node": values[-1]}


def grid_diff(a, b):
    def render_grid(model):
        return [grid.stages(rgb, model.row, model.delta, model.lut, model.gamma)[2]
                for rgb in product(model.axis, repeat=3)]

    pairs = list(zip(render_grid(a), render_grid(b), strict=True))
    return {"changed_rgb_nodes": sum(x != y for x, y in pairs),
            "max_channel_difference_12bit": max(abs(u-v) for x, y in pairs for u, v in zip(x, y))}


def with_endpoint(model, endpoint):
    # 각 후보에서 바뀌는 것은 격자 생성에 쓰는 마지막 입력뿐이다.
    other = copy(model)
    other.axis = model.axis[:-1] + (endpoint,)
    return other


def stable_level(model, rgb):
    bounds = model.bounds(rgb)
    lo, hi = min(x for x, _ in bounds), max(y for _, y in bounds)
    level = round(lo)
    if not level - F(1, 2) < lo <= hi < level + F(1, 2):
        raise ValueError("입력 범위 또는 채널에 따라 반올림 결과가 달라짐")
    return level


def bands(model, endpoints, rgb):
    values = ((x, stable_level(with_endpoint(model, x), rgb)) for x in endpoints)
    groups = []
    for level, group in groupby(values, key=lambda pair: pair[1]):
        xs = [x for x, _ in group]
        groups.append({"inclusive": [xs[0], xs[-1]], "r_equals_g_equals_b": level})
    return groups


def full_chart(chart, record, photo, original, first):
    inputs = luma.chart_inputs(chart, record, photo)
    if any(inputs[i] != rgb for i, rgb in INPUTS.items()):
        raise ValueError("Q7 패치 입력 불일치")
    targets = photo["offline_model"]["per_patch_srgb_255"]
    affected, changed = [], []
    for i, rgb in inputs.items():
        a, b = original.sample(rgb), first.sample(rgb)
        if patch.rounded(patch.render(a)) != targets[i-1]:
            raise ValueError("공개 모델 출력 불일치")
        if any(8 in v and w > 0 for v, w in zip(a.vertices, a.weights)):
            affected.append(i)
        if patch.rounded(patch.render(b)) != targets[i-1]:
            changed.append(i)
    return {"matched_published_model": len(inputs), "uses_outer_node": affected,
            "rounded_patches_changed_at_first_saturation": changed}


def analyze(chart=None):
    model = patch.Monochrome()
    tables = grid.read_public("color-engine-tables.json")
    rows = crossings(model.basic, tables["anonymous"]["lut_node_levels_u16"]["values"])
    axis = tuple(row["first_ge"] for row in rows)
    if axis[:-1] + (4095,) != model.axis or rows[-1]["level"] != 4095:
        raise ValueError("기존 모델의 격자와 불일치")
    endpoints = range(axis[-1], 4096)
    first = with_endpoint(model, axis[-1])

    prior = (grid.DATA / "cross-processing.json").read_bytes().replace(b"\r\n", b"\n")
    if sha256(prior).hexdigest() != PRIOR_SHA:
        raise ValueError("기존 대조군의 공개 기록 확인 필요")
    # tools/check_cross_processing.py의 항등 격자 검사 조건만 적용한다.
    # 공개 JSON에는 항등 격자 자체가 없으므로 이를 재실행 값으로 간주하지 않는다.
    trials = [identity(axis[:-1] + (e,), model.lut) for e in endpoints]
    passed = [t for t in trials if t["min"] == 0 and t["max"] == 4095]
    record = grid.read_public("q7-color-validation.json")
    photo, = (p for p in record["in_camera_developments"]["jpegs"].values()
              if p["custom_image"] == "monochrome")
    if (photo["color_space"] != "srgb" or any(photo["settings"].values()) or
            photo["toning"] or photo["white_balance_differs_from_shot"]):
        raise ValueError("모노톤 조건 불일치")
    output = {
        "scope": "Q7 1.01, v=512, shared RGB endpoint. Public model and prior test criterion only. "
                 "No original code, photo or device replay.",
        "sha256_lf": {**grid.SOURCES, "cross-processing.json": PRIOR_SHA,
                      "chart-session-validation.json": patch.CHART_SHA},
        "crossings": rows,
        "identity": {"trials": len(trials), "first_saturation": trials[0],
                     "matching_min_max": passed, "white_node_red_byte_offset": hex(0x18 + 728*6)},
        "monochrome": {
            "grid_first_vs_last": grid_diff(first, model),
            "input_half_step": float(patch.HALF_STEP),
            "patches": [{"number": i, "endpoint_bands": bands(model, endpoints, rgb),
                         "published_model": photo["offline_model"]["per_patch_srgb_255"][i-1],
                         "camera_jpeg": photo["target_srgb_255"][i-1]}
                        for i, rgb in INPUTS.items()],
        },
    }
    if chart is not None:
        output["full_chart"] = full_chart(chart, record, photo, model, first)
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chart", type=Path, help="Q7 공개 chart-session-validation.json")
    print(json.dumps(analyze(parser.parse_args().chart), indent=2))
