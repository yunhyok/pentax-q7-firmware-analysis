"""Q7 1.01 공개 차트에서 면을 따라 이어지는 사면체 보간의 자유도를 구한다."""

import argparse
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path

if __package__:
    from . import check_grid_diagonals as diag
else:
    import check_grid_diagonals as diag

CELLS = tuple(product(range(8), repeat=3))
# R·G·B에 수직인 면의 대각선 방향은 나머지 두 꼭짓점 비트의 XOR이다.
# 한 칸의 세 비트는 XOR 합이 0이므로 처음 둘만 독립 변수로 둔다.
SIGNS = {key: tuple(int(key[(a+1) % 3]) ^ int(key[(a+2) % 3]) for a in range(3))
         for key in diag.DIAGONALS}
BASE = "000-111"


def forms(cell):
    r, g, b = cell
    x = 1 << (2 * (64*r + 8*g + b))
    return x, 2*x, 3*x


def reduce_row(rows, x):
    while x and x.bit_length() in rows:
        x ^= rows[x.bit_length()]
    return x


def impose(rows, x):
    """GF(2)에서 x가 나타내는 선형식의 값을 0으로 고정한다."""
    tail = reduce_row(rows, x)
    if tail:
        rows[tail.bit_length()] = tail


def allowed(rows, cell):
    # 비트 두 개의 0이 아닌 선형식 세 가지를 모두 검사한다.
    forced = [i for i, f in enumerate(forms(cell)) if not reduce_row(rows, f)]
    return [key for key, bits in SIGNS.items() if not any(bits[i] for i in forced)]


def step(cell, axis, distance=1):
    return tuple(x + distance*(i == axis) for i, x in enumerate(cell))


def flat_face(origin, axis, grids):
    """면의 두 대각선 위 끝점 합이 모든 모드의 세 채널에서 같은가."""
    v = step(origin, (axis+1) % 3)
    w = step(origin, (axis+2) % 3)
    far = step(v, (axis+2) % 3)
    return all(a+d == b+c for g in grids
               for a, b, c, d in zip(g[origin], g[v], g[w], g[far]))


def constraints(grids):
    mesh, continuous = {}, {}
    flat, constant = 0, []
    for cell in CELLS:
        informative = 0
        for axis, form in enumerate(forms(cell)):
            low = flat_face(cell, axis, grids)
            high = flat_face(step(cell, axis), axis, grids)
            informative += int(not (low and high))
            if cell[axis]:
                row = form ^ forms(step(cell, axis, -1))[axis]
                impose(mesh, row)
                if low:
                    flat += 1
                else:
                    impose(continuous, row)
        # 서로 다른 공간대각선 두 개는 세 면 방향 중 둘에서 다르다.
        # 따라서 구별할 수 있는 면 방향이 둘 이상이면 네 함수가 모두 다르다.
        if informative < 2:
            corners = [tuple(a+b for a, b in zip(cell, offset))
                       for offset in product((0, 1), repeat=3)]
            if any(g[v] != [0, 4095, 0] for g in grids for v in corners):
                raise ValueError("구별되지 않은 칸의 보간값을 별도로 검사해야 합니다")
            constant.append(cell)
    return mesh, continuous, flat, constant


def observations(tables, nodes):
    photos = diag.grid.read_public("q7-color-validation.json")["in_camera_developments"]["jpegs"]
    basic = diag.patch.basic_gamma(tables)
    yc = tables["ycbcr_s16"]["arcnwYCbCrConversionMatrixDefault"]["values"]
    groups = defaultdict(list)
    for n, pixel in diag.INPUTS.items():
        cell = tuple(int(diag.patch.position(basic, x)) for x in pixel)
        groups[cell].append(n)
    results = {}
    for cell, indices in sorted(groups.items()):
        scores = {}
        for method in SIGNS:
            center = low = high = 0
            for mode, grid in nodes.items():
                photo, = (p for p in photos.values() if p["custom_image"] == mode)
                for n in indices:
                    camera = photo["target_srgb_255"][n-1]
                    _, error, lo, hi = diag.measure(basic, grid, yc, method, n, camera)
                    center += error
                    low += lo
                    high += hi
            scores[method] = [center, low, high]
        gaps = {k: lo - scores[BASE][2] for k, (_, lo, _) in scores.items() if k != BASE}
        results[cell] = {"patches": indices, "center_lo_hi": scores, "gap_lower_bounds": gaps}
    return results


def certify(rows, results, constant):
    """19칸을 바꾼 비용이 나머지 칸에서 줄일 수 있는 오차보다 큰지 확인한다."""
    optimal = rows.copy()
    margins = {c: min(data["gap_lower_bounds"].values()) for c, data in results.items()}
    strict = [c for c, m in margins.items() if m > 0]
    other = [c for c in results if c not in strict]
    loss = min(margins[c] for c in strict)
    gain = -sum(margins[c] for c in other)
    if loss <= gain:
        raise ValueError("다른 칸의 오차 감소를 배제할 수 없습니다")
    for c in strict:
        for f in forms(c)[:2]:
            impose(optimal, f)
    options = {}
    for c in other:
        options[str(c)] = allowed(optimal, c)
        if any(results[c]["gap_lower_bounds"][k] <= 0 for k in options[str(c)] if k != BASE):
            raise ValueError("남은 칸에서 동점 또는 개선 가능")
    for c in other:
        for f in forms(c)[:2]:
            impose(optimal, f)
    counts = Counter(len(allowed(optimal, c)) for c in CELLS)
    identical = optimal.copy()
    for c in CELLS:
        if c not in constant:
            for f in forms(c)[:2]:
                impose(identical, f)
    variables = 2*len(CELLS)
    return {
        "initial_free_bits": variables - len(rows),
        "strict_cells": len(strict), "min_loss_if_changed": loss,
        "other_cells_max_gain_bound": gain,
        "other_cells_after_strict": options,
        "optimal_free_bits": variables - len(optimal),
        "optimal_layouts": 1 << (variables - len(optimal)),
        "cells_by_possible_diagonals": {str(n): counts[n] for n in (1, 2, 4)},
        "layouts_per_interpolant": 1 << (variables - len(identical)),
        "distinct_optimal_interpolants": 1 << (len(identical) - len(optimal)),
    }


def analyze(chart=None):
    # 이전 계산에서 차트 출처·현상 조건과 반올림 범위의 칸·사면체를 검사한다.
    reference = diag.analyze(chart)
    tables = diag.grid.read_public("color-engine-tables.json")
    nodes = {m: diag.make_grid(tables, m) for m in diag.MODES}
    results = observations(tables, nodes)
    for key in SIGNS:
        values = [sum(col) for col in zip(*(r["center_lo_hi"][key] for r in results.values()))]
        if values != [reference["totals"][key][k] for k in
                      ("absolute_error", "lower_bound", "upper_bound")]:
            raise ValueError("칸별 합계 불일치")
    mesh, continuous, flat, constant = constraints(nodes.values())
    # 관측하지 않은 R=0층 전체에서만 R을 뒤집는다. (0,1,0) 중앙값 대조.
    if any(c[0] == 0 for c in results):
        raise ValueError("반례의 층에 관측점이 있습니다")
    g = nodes["vibrant"]
    witness = [[a+b for a, b in zip(g[x, 1, 0], g[1-x, 2, 1])] for x in (0, 1)]
    return {
        "scope": "Q7 1.01 public model, one layout shared by Bright, Portrait and Vibrant. "
                 "Continuity before YCbCr and rounding. No native, image or device replay.",
        "sha256_lf": reference["sha256_lf"], "input_half_step": reference["input_half_step"],
        "cells": len(CELLS), "visited": len(results),
        "interior_faces": sum(x > 0 for c in CELLS for x in c),
        "equal_diagonal_sum_faces_all_modes": flat,
        "constant_rgb12_0_4095_0_cells": [list(c) for c in constant],
        "matching_face_splits": certify(mesh, results, constant),
        "continuous_rgb": certify(continuous, results, constant),
        "vibrant_cell_010_center_twice_rgb12_before_after_flipping_r0_layer": witness,
        "cells_by_index_rgb": {str(c): item for c, item in results.items()},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chart", type=Path, help="공개 chart-session-validation.json 대조")
    print(json.dumps(analyze(parser.parse_args().chart), indent=2))
