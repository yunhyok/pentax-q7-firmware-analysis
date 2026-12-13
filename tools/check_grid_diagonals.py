"""Q7 1.01 공개 차트와 색 표로 사면체 보간의 네 공간대각선을 대조한다."""

import argparse
from fractions import Fraction as F
from itertools import product
import json
from math import ceil, floor
from pathlib import Path

if __package__:
    from . import check_monochrome_luma as luma
else:
    import check_monochrome_luma as luma

patch = luma.patch
grid = patch.grid
# firmware-color-studio 7dba646, docs/chart-session-validation.json
# pairs.pentax-q7.patches[*].raw_white_balanced, 1~24번 중앙값 × 10,000.
MEDIANS = (
    (1523, 1041, 849), (5340, 3589, 3052), (1737, 2331, 3383), (1301, 1484, 1046),
    (2777, 2861, 4256), (2637, 4791, 5015), (5429, 2659, 1243), (1145, 1601, 3373),
    (5168, 1997, 1699), (1262, 838, 1363), (3988, 4685, 2371), (6243, 3908, 1670),
    (537, 831, 2092), (1414, 2504, 1632), (4019, 1241, 869), (7665, 5819, 2313),
    (4822, 2175, 2994), (1071, 2555, 3873), (8272, 8306, 8388), (5772, 5902, 6142),
    (3708, 3827, 3997), (1998, 2057, 2135), (915, 959, 1032), (347, 353, 374),
)
INPUTS = {i: tuple(F(x, 10000) for x in row) for i, row in enumerate(MEDIANS, 1)}
# 모드마다 같은 예를 쓴다. 실제 입력을 복원한 값이 아니다.
EXAMPLES = {1: (0, 2, 0), 6: (-3, 0, 0), 10: (0, 1, 0)}  # × 10^-5
MODES = {"bright": "Vivid", "portrait": "Portrait", "vibrant": "Miyabi"}
DIAGONALS = {"000-111": None, "100-011": 0, "010-101": 1, "001-110": 2}
CONTROL = "trilinear"


def matrix(tables, mode):
    # 채도 0에서 첫 인자는 단위행렬이다. 부호 있는 16비트 범위도 확인한다.
    make = tables["matrix_sets_6_s16"][f"cnsMakeUpMatrix{MODES[mode]}6"]["values"]
    sensor = tables["matrices_s16"]["cnsCameraBasicMatrix"]["values"]
    if make != make[:9] * 6:
        raise ValueError("구역별 행렬 불일치")
    rows = []
    for i in range(3):
        row = []
        for j in range(3):
            dot = sum(make[3*i+k] * sensor[3*k+j] for k in range(3))
            q13 = (dot + 4096) // 8192
            if not -32768 <= q13 < 32768:
                raise ValueError("행렬 곱 범위 초과")
            row.append(grid.trunc(q13, 32))
        row[i] += 256 - sum(row)
        rows.append(row)
    return rows


def make_grid(tables, mode):
    mat = matrix(tables, mode)
    lut = tables["chroma_suppression_u16"]["arwCChromaSuppressionRatioLut"]["values"]
    gamma = grid.neutral_gamma(tables)
    nodes = {}
    for v in product(range(9), repeat=3):
        rgb = [grid.AXIS[i] for i in v]
        linear = [grid.trunc(sum(a*b for a, b in zip(row, rgb)), 256) for row in mat]
        # 색 행렬은 이미 적용했다. 항등행렬을 거쳐 기존 색차·복원·감마 식만 쓴다.
        nodes[v] = grid.stages(linear, (0, 0, 0), 256, lut, gamma)[2]
    return nodes


def weights(pos, method):
    if method == CONTROL:
        lower = tuple(min(int(x), 7) for x in pos)
        axes = [[(k, k+1-x), (k+1, x-k)] for x, k in zip(pos, lower)]
        return [((r, g, b), a*c*d) for (r, a), (g, c), (b, d) in product(*axes)]

    def reflect(point):
        return tuple(8-x if j == DIAGONALS[method] else x for j, x in enumerate(point))

    vertices, shares = patch.tetrahedron(reflect(pos))
    return [(reflect(v), w) for v, w in zip(vertices, shares)]


def components(weighted, nodes, yc):
    rgb = [sum(w * nodes[v][i] for v, w in weighted) for i in range(3)]
    y, cb, cr = [sum(a*b for a, b in zip(rgb, yc[i:i+3])) * F(255, 4095*256)
                 for i in (0, 3, 6)]
    if not (0 <= y <= 255 and 2*max(abs(cb), abs(cr)) <= 255):
        raise ValueError("YCbCr 범위 초과")
    return y, [cr*F(1402, 1000), -(344136*cb + 714136*cr)/1000000, cb*F(1772, 1000)]


def rounded(sample):
    y, offsets = sample
    values = [y + patch.chroma_gain(y)*x for x in offsets]
    if any(2*x % 2 == 1 or not 0 <= x <= 255 for x in values):
        raise ValueError("반올림 동점 또는 RGB 범위 초과")
    return list(map(round, values))


def envelope(samples):
    # 각 성분은 고정된 사면체에서 아핀, 삼선형 대조군에서 축별 일차다.
    # Y와 색차 항을 독립적으로 감싸고 하이라이트 억제의 꺾임점도 포함한다.
    light, offsets = zip(*samples)
    ys = {min(light), max(light)}
    if min(light) < 200 < max(light):
        ys.add(200)
    for column in zip(*offsets):
        possible = [y + patch.chroma_gain(y)*c for y in ys for c in (min(column), max(column))]
        yield max(0, ceil(min(possible)-F(1, 2))), min(255, floor(max(possible)+F(1, 2)))


def measure(basic, nodes, yc, method, number, camera):
    def locate(pixel):
        return weights([patch.position(basic, x) for x in pixel], method)

    pix = INPUTS[number]
    center = locate(pix)
    rgb = rounded(components(center, nodes, yc))
    corner_samples = []
    for corner in product(*[(x-patch.HALF_STEP, x+patch.HALF_STEP) for x in pix]):
        points = locate(corner)
        if [v for v, w in points] != [v for v, w in center]:
            raise ValueError("같은 셀 또는 사면체 안에 있지 않은 입력 범위")
        corner_samples.append(components(points, nodes, yc))
    bounds = list(envelope(corner_samples))
    min_error = sum(max(0, lo-x, x-hi) for (lo, hi), x in zip(bounds, camera))
    max_error = sum(max(abs(lo-x), abs(hi-x)) for (lo, hi), x in zip(bounds, camera))
    return rgb, sum(abs(a-b) for a, b in zip(rgb, camera)), min_error, max_error


def analyze(chart=None):
    tables = grid.read_public("color-engine-tables.json")
    record = grid.read_public("q7-color-validation.json")
    basic = patch.basic_gamma(tables)
    yc = tables["ycbcr_s16"]["arcnwYCbCrConversionMatrixDefault"]["values"]
    for key, unit in (("cnarsSatCtlMatrix04", 8192), ("cnsHueShiftMatrix04", 256)):
        if tables["matrices_s16"][key]["values"] != [unit, 0, 0, 0, unit, 0, 0, 0, unit]:
            raise ValueError("채도·색상 조건 불일치")
    if (basic != sorted(basic) or
            tables["chroma_suppression_param_u16"]["arcntChromaSuppression"]["values"][13] != 200):
        raise ValueError("기본 감마 단조성 또는 채도 억제 시작점 불일치")
    methods = [*DIAGONALS, CONTROL]
    totals = {m: {k: 0 for k in ("absolute_error", "lower_bound", "upper_bound",
                                  "matches_offline_rgb")} for m in methods}
    modes, mismatches, exceptions = {}, [], []
    for mode in MODES:
        photo, = (p for p in record["in_camera_developments"]["jpegs"].values()
                  if p["custom_image"] == mode)
        if (photo["color_space"] != "srgb" or any(photo["settings"].values())
                or photo["toning"] is not None or photo["white_balance_differs_from_shot"]):
            raise ValueError("Q7 현상 설정 불일치")
        if chart and luma.chart_inputs(chart, record, photo) != INPUTS:
            raise ValueError("Q7 중앙값 불일치")
        nodes = make_grid(tables, mode)
        modes[mode] = {m: 0 for m in methods}
        for number, target, camera in zip(INPUTS, photo["offline_model"]["per_patch_srgb_255"],
                                           photo["target_srgb_255"], strict=True):
            scores = {}
            for m in methods:
                rgb, err, lo, hi = measure(basic, nodes, yc, m, number, camera)
                scores[m] = (rgb, err)
                modes[mode][m] += err
                for key, value in zip(totals[m], (err, lo, hi, int(rgb == target)), strict=True):
                    totals[m][key] += value
            main, error = scores["000-111"]
            if main != target:
                mismatches.append({"mode": mode, "patch": number, "center": main, "model": target})
            if min(scores[m][1] for m in DIAGONALS) < error:
                exceptions.append({"mode": mode, "patch": number, "camera": camera,
                                   "rgb_and_error": {m: [*scores[m]] for m in DIAGONALS}})
            delta = EXAMPLES.get(number, (0, 0, 0))
            if max(map(abs, delta)) >= 5:
                raise ValueError("입력 반 폭 초과")
            example = [x+F(d, 100000) for x, d in zip(INPUTS[number], delta)]
            w = weights([patch.position(basic, x) for x in example], "000-111")
            if rounded(components(w, nodes, yc)) != target:
                raise ValueError("공통 예시와 공개 모델 불일치")
    return {
        "scope": "Q7 1.01, one public DNG chart, three sRGB settings, v=512. "
                 "Rounded RGB L1 vs published camera JPEG medians. No image, native or device replay.",
        "sha256_lf": {**grid.SOURCES, "chart-session-validation.json": patch.CHART_SHA},
        "patches_per_mode": len(INPUTS), "input_half_step": float(patch.HALF_STEP),
        "camera_absolute_error_by_mode": modes, "totals": totals,
        "center_mismatches_vs_offline_000_111": mismatches,
        "example_changes_1e_minus_5": {str(i): list(x) for i, x in EXAMPLES.items()},
        "example_matches_offline_000_111": len(MODES)*len(INPUTS),
        "other_diagonal_strictly_closer_at_center": exceptions,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chart", type=Path, help="공개 chart-session-validation.json 대조")
    print(json.dumps(analyze(parser.parse_args().chart), indent=2))
