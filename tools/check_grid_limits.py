"""Q7 1.01 공개 보간 모델에서 세 점의 층 조건과 Bright 출력 오차 한계를 계산한다."""

import argparse
from fractions import Fraction as F
from itertools import combinations, product
import json
from pathlib import Path

if __package__:
    from . import check_grid_probes as probes
else:
    import check_grid_probes as probes

diag = probes.diag
CELLS = probes.continuity.CELLS
CONTROL = ((0, 0, 0), (0, 0, 1), (2, 2, 2))


def layers(cell):
    return tuple(axis + str(i) for axis, i in zip("RGB", cell))


def groups_from_chart(curve):
    """패치마다 교차하는 세 층의 부호를 같게 놓는다."""
    groups = [{axis + str(i)} for axis in "RGB" for i in range(8)]
    for raw in diag.INPUTS.values():
        cell = probes.cell_of([diag.patch.position(curve, x) for x in raw])
        seen = set(layers(cell))
        union = set.union(*(s for s in groups if s & seen))
        groups = [s for s in groups if not s & seen] + [union]
    return sorted(sorted(s) for s in groups)


def count_triples(groups, constants):
    # 한 칸에서 네 방향이 가능하려면 서로 다른 세 묶음을 만나야 한다.
    owner = {label: i for i, group in enumerate(groups) for label in group}
    links = {cell: {owner[label] for label in layers(cell)} for cell in CELLS}
    four = [cell for cell in CELLS if len(links[cell]) == 3]
    eligible = [c for c in four if c not in constants]
    touches = connected = 0
    required = set(owner)
    used = set()
    for a, b, c in combinations(eligible, 3):
        x, y, z = links[a], links[b], links[c]
        if len(x | y | z) != len(groups):
            continue
        touches += 1
        # 세 집합 중 어느 것도 나머지 둘에서 고립되지 않으면 전체가 연결된다.
        if x.isdisjoint(y | z) or y.isdisjoint(x | z) or z.isdisjoint(x | y):
            continue
        connected += 1
        required.intersection_update(layers(a) + layers(b) + layers(c))
        used.update((a, b, c))
    if not connected:
        raise ValueError("연결된 세 칸 없음")
    return {
        "four_directions_before_excluding_constant_cells": len(four),
        "excluded_constant_cells": [list(c) for c in four if c in constants],
        "eligible_cells": len(eligible), "triples_touching_all_groups": touches,
        "triples_connecting_all_groups": connected, "required_layers": sorted(required),
    }, sorted(c for c in used if c[1] == 0)


def bright_bound(cell, grid, yc):
    """면 중심과 칸 중심 사이를 4등분한다. 각 구간의 양 끝에 한 쌍을 공통으로 쓴다."""
    for corner in product(*[(i, i+1) for i in cell]):
        y, _ = diag.components([(corner, F(1))], grid, yc)
        if y >= 200:
            raise ValueError("하이라이트 억제 구간에서는 이 증명을 쓸 수 없습니다")

    def colors(pos):
        result = []
        for key in diag.DIAGONALS:
            y, delta = diag.components(diag.weights(pos, key), grid, yc)
            result.append(tuple(y+x for x in delta))
        return result

    center = tuple(i+F(1, 2) for i in cell)
    mid = colors(center)
    pairs = list(combinations(range(4), 2))
    worst = F(0)
    for axis, side in product(range(3), (0, 1)):
        face = colors(tuple(cell[j]+side if j == axis else x for j, x in enumerate(center)))
        distances = []
        for i, j in pairs:
            values = []
            for t in range(5):
                diffs = [((4-t)*(a-b)+t*(c-d))/4
                         for a, b, c, d in zip(face[i], face[j], mid[i], mid[j])]
                values.append(max(map(abs, diffs)))
            distances.append(values)
        for t in range(4):
            worst = max(worst, min(max(row[t], row[t+1]) for row in distances))
    return worst


def analyze(chart=None):
    prior = probes.continuity.analyze(chart)
    path = diag.grid.DATA / "grid-continuity.json"
    if prior != json.loads(path.read_text(encoding="utf-8")):
        raise ValueError("공개 차트의 연속성 결과 불일치")
    tables = diag.grid.read_public("color-engine-tables.json")
    curve = diag.patch.basic_gamma(tables)
    groups = groups_from_chart(curve)
    for key in ("matching_face_splits", "continuous_rgb"):
        if 2**(len(groups)-1) != prior[key]["distinct_optimal_interpolants"]:
            raise ValueError("층으로 표현한 함수 수 불일치")
    constants = set(map(tuple, prior["constant_rgb12_0_4095_0_cells"]))
    counts, cells = count_triples(groups, constants)
    if "G0" not in counts["required_layers"]:
        raise ValueError("G0가 필수인 경우만 해당")
    grid = diag.make_grid(tables, "bright")
    yc = tables["ycbcr_s16"]["arcnwYCbCrConversionMatrixDefault"]["values"]
    bounds = {str(cell): bright_bound(cell, grid, yc) for cell in cells}
    upper = max(bounds.values())
    if upper >= 4:
        raise ValueError("반올림 전 차이의 상한이 충분히 작지 않습니다")

    # 기존 세 점에서 64개 방향 조합과 정확한 입력의 출력 거리를 다시 구한다.
    mesh, _, _, _ = probes.continuity.constraints(
        [diag.make_grid(tables, mode) for mode in diag.MODES])
    observed = {probes.cell_of([diag.patch.position(curve, x) for x in raw])
                for raw in diag.INPUTS.values()}
    points = [probes.probe(p, curve, {"bright": grid}, yc, 0)[0] for p in probes.PROBES]
    nominal = min(p["min_linf_by_input_radius"]["0"]["bright"] for p in points)
    profile = probes.rank_profile(mesh, observed, [p["cell"] for p in points])
    if nominal != 4 or profile != [4, 16, 64]:
        raise ValueError("세 점의 하한을 확인하지 못했습니다")

    inside = [i for i, x in enumerate(curve) if 0 < x < 512]
    if inside != list(range(1, 75)) or curve[0] != 0 or curve[75] != 512:
        raise ValueError("기본 감마의 첫 칸 경계 불일치")
    radius = (len(inside)-1)//2
    return {
        "scope": "Q7 1.01 public model, v=512. Three fixed probes, one shared layout. "
                 "Bright alone. Independent unknown integer errors. No native or device replay.",
        "sha256_lf": prior["sha256_lf"], "layer_groups": groups, **counts,
        "disconnected_control_cells": [list(c) for c in CONTROL],
        "disconnected_control_direction_counts": probes.rank_profile(mesh, observed, CONTROL),
        "bright": {
            "g0_cells": len(cells), "face_center_segments": 6*4*len(cells),
            "unrounded_linf_upper_by_cell": {k: str(v) for k, v in bounds.items()},
            "unrounded_linf_upper": str(upper),
            "attained_minimum_rounded_linf": nominal,
            "optimal_integer_output_radius_exact_input": (nominal-1)//2,
        },
        "independent_input_error": {
            "layer_zero_interior": [min(inside), max(inside)],
            "radius_upper_only": radius,
            "possible_centers_at_upper_bound": inside[radius:len(inside)-radius],
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chart", type=Path, help="공개 chart-session-validation.json 대조")
    print(json.dumps(analyze(parser.parse_args().chart), indent=2))
