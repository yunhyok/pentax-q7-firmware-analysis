"""Q7 공개 모델에서 12비트 입력 ±2와 8비트 출력 ±1을 동시에 허용할 때의 최소 점 수."""

import argparse
from collections import Counter
from fractions import Fraction
from itertools import combinations, product
import json
from math import prod
from pathlib import Path

if __package__:
    from . import check_grid_limits as limits
else:
    import check_grid_limits as limits

probes, diag = limits.probes, limits.diag
FIRST = {"bright": (243, 28, 49), "portrait": (248, 33, 35), "vibrant": (244, 30, 55)}
COMMON = (FIRST["portrait"], FIRST["vibrant"], (40, 122, 228), (788, 250, 250))
PAIRS = list(combinations(diag.DIAGONALS, 2))
SCALE = 4095 * 256 * 1000000


def corners(cell, grid, yc):
    # 이 칸들은 밝기 억제 구간 아래이므로 꼭짓점에서 색 변환을 먼저 해도 된다.
    result = []
    for v in product(*[(i, i+1) for i in cell]):
        y, offsets = diag.components([(v, Fraction(1))], grid, yc)
        values = [(y+c)*SCALE for c in offsets]
        if y >= 200 or any(x.denominator != 1 for x in values):
            raise ValueError("정수 보간 전제 불일치")
        result.append(tuple(map(int, values)))
    return result


def four_colors(nodes, parts):
    """칸 폭 512. 꼭짓점 번호의 R, G, B 비트는 각각 4, 2, 1이다."""
    u, v, w = parts
    for mask, a, b, c in ((0, u, v, w), (4, 512-u, v, w),
                          (2, u, 512-v, w), (1, u, v, 512-w)):
        i, j, k = 4, 2, 1
        if a < b:
            a, b, i, j = b, a, j, i
        if b < c:
            b, c, j, k = c, b, k, j
        if a < b:
            a, b, i, j = b, a, j, i
        rgb = []
        for x, y, z, t in zip(nodes[mask], nodes[mask ^ i], nodes[7 ^ mask ^ k], nodes[7 ^ mask]):
            n = (512-a)*x + (a-b)*y + (b-c)*z + c*t
            q, rem = divmod(n + SCALE*256, SCALE*512)
            if not rem:
                raise ValueError("반올림 동점은 반례로 쓰지 않습니다")
            rgb.append(q)
        yield tuple(rgb)


def collision(nodes, curve, pixels):
    """서로 다른 방향이 출력 ±1에서 겹치는 실제 입력 쌍을 찾는다."""
    seen = [[], [], [], []]
    for pixel in pixels:
        parts = [curve[x] % 512 for x in pixel]
        for i, (r, g, b) in enumerate(four_colors(nodes, parts)):
            for j, earlier in enumerate(seen):
                if i == j:
                    continue
                for old, (x, y, z) in earlier:
                    if abs(r-x) <= 2 and abs(g-y) <= 2 and abs(b-z) <= 2:
                        return ((i, pixel, (r, g, b)), (j, old, (x, y, z)))
            seen[i].append((pixel, (r, g, b)))


def cell_ranges(cell, curve):
    if max(cell) >= 7:
        raise ValueError("마지막 칸에는 폭 512 계산을 쓸 수 없습니다")
    axes = []
    for i in cell:
        values = [x for x, v in enumerate(curve) if v//512 == i]
        if values != list(range(values[0], values[-1]+1)):
            raise ValueError("불연속 입력 구간")
        axes.append((values[0], values[-1]))
    return axes


def cover(cell, curve, grids, yc):
    """모든 명목 입력을 서로 겹치지 않는 작은 상자로 나누고 상자별 반례를 돌려준다."""
    axes = cell_ranges(cell, curve)
    modes = ("bright",)
    if cell in ((0, 0, 2), (1, 0, 5)):
        modes = ("vibrant",)
    elif cell == (2, 0, 0):
        modes = ("bright", "vibrant")
    options = {m: corners(cell, grids[m], yc) for m in modes}

    def visit(box):
        # [a,b]의 모든 중심에서 ±2로 도달 가능한 값 중 같은 칸에 남는 값만 쓴다.
        shared = [(max(lo, b-2), min(hi, a+2)) for (a, b), (lo, hi) in zip(box, axes)]
        single = all(a == b for a, b in box)
        choices = [range(x, y+1) if single else sorted({x, y}) for x, y in shared]
        for mode, nodes in options.items():
            pair = collision(nodes, curve, product(*choices))
            if pair:
                yield box, mode, pair
                return
        if single:
            raise ValueError(f"배제하지 못한 입력 {box}")
        halves = []
        for a, b in box:
            mid = (a+b)//2
            halves.append([(a, mid), (mid+1, b)] if a < b else [(a, b)])
        for part in product(*halves):
            yield from visit(part)

    parts = [[(x, min(x+4, hi)) for x in range(lo, hi+1, 5)] for lo, hi in axes]
    for box in product(*parts):
        yield from visit(box)


def volume(box):
    return prod(b-a+1 for a, b in box)


def exclude(cell, curve, grids, yc):
    covered = Counter()
    count = 0
    for box, mode, _ in cover(cell, curve, grids, yc):
        count += 1
        covered[mode] += volume(box)
    total = volume(cell_ranges(cell, curve))
    if sum(covered.values()) != total:
        raise ValueError("덮지 못한 명목 입력이 있습니다")
    return {"centers": total, "boxes": count, "excluded_by_mode": dict(covered)}


def analyze(chart=None):
    prior = limits.analyze(chart)
    record = json.loads((diag.grid.DATA / "grid-limits.json").read_text(encoding="utf-8"))
    if prior != record:
        raise ValueError("기존 G0 상한 불일치")
    tables = diag.grid.read_public("color-engine-tables.json")
    curve = diag.patch.basic_gamma(tables)
    grids = {m: diag.make_grid(tables, m) for m in diag.MODES}
    yc = tables["ycbcr_s16"]["arcnwYCbCrConversionMatrixDefault"]["values"]
    bounds = prior["bright"]["unrounded_linf_upper_by_cell"]
    cells = [c for c in limits.CELLS if str(c) in bounds and Fraction(bounds[str(c)]) >= 2]
    checked = {str(c): exclude(c, curve, grids, yc) for c in cells}
    mesh, continuous, _, _ = probes.continuity.constraints(grids.values())
    observed = {probes.cell_of([diag.patch.position(curve, x) for x in raw])
                for raw in diag.INPUTS.values()}

    points = {}
    for p in (*COMMON, FIRST["bright"]):
        row, bins = probes.probe(p, curve, grids, yc, 2)
        gaps = {m: [min(probes.distance(a, b) for a, b in product(by[i], by[j]))
                    for i, j in PAIRS] for m, by in bins.items()}
        points[p] = {"rgb12": list(p), "cell": row["cell"], "pair_distances": gaps}

    layouts = [points[p]["cell"] for p in COMMON]
    if len({tuple(points[p]["cell"]) for p in FIRST.values()}) != 1:
        raise ValueError("첫 입력 칸 불일치")
    for rows in (mesh, continuous):
        if probes.rank_profile(rows, observed, layouts) != [4, 4, 16, 64]:
            raise ValueError("방향 조합 수 불일치")
    gaps = {}
    for m, first in FIRST.items():
        a, b, c, d = [points[p]["pair_distances"][m] for p in COMMON]
        common = min(min(map(max, zip(a, b))), min(c), min(d))
        dedicated = min(min(points[first]["pair_distances"][m]), min(c), min(d))
        if min(common, dedicated) < 3:
            raise ValueError("출력 오차 ±1에서 구별되지 않는 방향 쌍")
        gaps[m] = {"common": common, "mode_specific": dedicated}
    return {
        "scope": "Q7 1.01 public model, v=512. Fixed probes, each mode alone, known at decoding. "
                 "Independent integer uncertainties per candidate, point and channel. No native or device replay.",
        "sha256_lf": prior["sha256_lf"],
        "input_radius_rgb12": 2, "output_radius_rgb8": 1,
        "g0_cells_below_two": len(bounds)-len(checked),
        "g0_remaining_cells": checked,
        "centers_excluded": sum(x["centers"] for x in checked.values()),
        "witness_boxes": sum(x["boxes"] for x in checked.values()),
        "diagonal_pairs": [list(p) for p in PAIRS],
        "common_probes": [points[p] for p in COMMON],
        "additional_bright_first": points[FIRST["bright"]],
        "mode_specific_probes": {m: [list(p) for p in (f, *COMMON[2:])] for m, f in FIRST.items()},
        "minimum_linf": gaps, "minimum_common_probes": 4, "minimum_mode_specific_probes": 3,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chart", type=Path, help="공개 chart-session-validation.json 대조")
    print(json.dumps(analyze(parser.parse_args().chart), indent=2))
