"""Q7 1.01 공개 모델에서 64개 보간 함수를 구별하는 정수 입력을 검증한다."""

import argparse
from fractions import Fraction
from itertools import combinations, product
import json
from pathlib import Path

if __package__:
    from . import check_grid_continuity as continuity
else:
    import check_grid_continuity as continuity

diag = continuity.diag
# 기본 감마 전 선형 RGB × 4095. 세 점의 개수만 최소이며 오차 여유의 최적해는 아니다.
PROBES = ((34, 32, 121), (447, 122, 34), (788, 250, 250))
ALTERNATIVE = (788, 250, 122)
RADII = range(4)


def position(curve, pixel):
    return tuple(diag.patch.position(curve, Fraction(x, 4095)) for x in pixel)


def cell_of(pos):
    return tuple(min(int(x), 7) for x in pos)


def rank_profile(rows, observed, cells):
    """관측 칸의 방향을 고정한 뒤 추가 칸에서 읽을 수 있는 독립 비트 수를 센다."""
    rows = rows.copy()

    def fix(cell):
        for form in continuity.forms(cell)[:2]:
            continuity.impose(rows, form)

    for cell in observed:
        fix(cell)
    base = len(rows)
    counts = []
    for cell in cells:
        fix(cell)
        counts.append(1 << (len(rows) - base))
    return counts


def distance(a, b):
    return max(abs(x-y) for x, y in zip(a, b))


def margin(by_direction):
    # 같은 방향의 출력이 여러 개일 수 있다. 서로 다른 방향 사이만 대조한다.
    return min(distance(a, b) for left, right in combinations(by_direction.values(), 2)
               for a, b in product(left, right))


def probe(pixel, curve, nodes, yc, radius):
    """독립 정수 입력 오차의 모든 조합을 계산한다. 범위 밖의 값은 허용하지 않는다."""
    pos = position(curve, pixel)
    cell = cell_of(pos)
    bins = {m: {k: {} for k in diag.DIAGONALS} for m in nodes}
    for raw in product(*(range(x-radius, x+radius+1) for x in pixel)):
        p = position(curve, raw)
        if cell_of(p) != cell:
            raise ValueError("입력 오차가 칸 경계를 넘습니다")
        r = distance(raw, pixel)
        for k in diag.DIAGONALS:
            weights = diag.weights(p, k)
            for mode, grid in nodes.items():
                rgb = tuple(diag.rounded(diag.components(weights, grid, yc)))
                # 같은 RGB에 가장 작은 입력 오차로 도달한 사례 하나만 보관한다.
                examples = bins[mode][k]
                examples[rgb] = min(examples.get(rgb, (r, raw)), (r, raw))

    gaps, nominal = {}, {}
    for r in range(radius+1):
        gaps[str(r)] = {}
        for mode, outputs in bins.items():
            sets = {k: [rgb for rgb, (cost, _) in values.items() if cost <= r]
                    for k, values in outputs.items()}
            gaps[str(r)][mode] = margin(sets)
            if not r:
                nominal[mode] = {k: list(colors[0]) for k, colors in sets.items()}
    if any(gap <= 0 for gap in gaps["0"].values()):
        raise ValueError("정확한 입력의 네 방향이 분리되지 않습니다")
    return {"rgb12": list(pixel), "cell": list(cell), "rgb8_by_diagonal": nominal,
            "min_linf_by_input_radius": gaps}, bins


def analyze(chart=None):
    previous = continuity.analyze(chart)
    saved = json.loads((diag.grid.DATA / "grid-continuity.json").read_text(encoding="utf-8"))
    if previous != saved:
        raise ValueError("기존 연속성 계산과 공개 결과 불일치")
    tables = diag.grid.read_public("color-engine-tables.json")
    curve = diag.patch.basic_gamma(tables)
    nodes = {m: diag.make_grid(tables, m) for m in diag.MODES}
    yc = tables["ycbcr_s16"]["arcnwYCbCrConversionMatrixDefault"]["values"]
    observed = {cell_of([diag.patch.position(curve, x) for x in rgb]) for rgb in diag.INPUTS.values()}
    cells = [cell_of(position(curve, p)) for p in PROBES]
    alternative = [*cells[:-1], cell_of(position(curve, ALTERNATIVE))]
    mesh, continuous, _, _ = continuity.constraints(nodes.values())
    profiles = {}
    for name, rows in (("matching_face_splits", mesh), ("continuous_rgb", continuous)):
        if previous[name]["distinct_optimal_interpolants"] != 64:
            raise ValueError("기존 보간 함수 수가 다릅니다")
        profile = rank_profile(rows, observed, cells)
        control = rank_profile(rows, observed, alternative)
        if profile != [4, 16, 64] or control != [4, 16, 32]:
            raise ValueError("방향 조합 수 불일치")
        profiles[name] = {"probes": profile, "alternative_last": control}

    probes, first = [], None
    for i, pixel in enumerate(PROBES):
        report, bins = probe(pixel, curve, nodes, yc, max(RADII))
        probes.append(report)
        if i == 0:
            first = bins
    alt, _ = probe(ALTERNATIVE, curve, nodes, yc, 0)
    # 모든 방향 조합이 존재하므로 나머지 두 입력은 같은 방향으로 고정할 수 있다.
    # 따라서 세 출력 묶음 전체의 최소 거리는 세 점별 최소 거리의 최솟값이다.
    gaps = {str(r): {m: min(p["min_linf_by_input_radius"][str(r)][m] for p in probes)
                     for m in nodes} for r in RADII}
    a, b = "100-011", "001-110"
    left, right = first["portrait"][a], first["portrait"][b]
    rgb = min(left.keys() & right.keys())
    nominal = probes[0]["rgb8_by_diagonal"]["bright"]
    pair = {k: nominal[k] for k in ("000-111", "100-011")}
    common = [(x+y)//2 for x, y in zip(*pair.values())]
    if any(distance(value, common) > 2 for value in pair.values()):
        raise ValueError("출력 오차 반례 불일치")
    return {
        "scope": "Q7 1.01 public model only. Shared diagonal layout, v=512. Each mode alone. "
                 "Synthetic pre-gamma linear RGB / 4095, independent unknown integer offsets per "
                 "candidate, probe and channel. No native, image or device replay.",
        "sha256_lf": previous["sha256_lf"],
        "optimal_interpolants": 64, "max_outcomes_two_inputs": len(diag.DIAGONALS)**2,
        "minimum_extra_inputs": len(PROBES),
        "direction_tuple_counts_by_prefix": profiles,
        "probes": probes, "alternative_last_probe": alt,
        "min_linf_by_input_radius": gaps,
        "first_probe_collisions": {
            "portrait_input_radius_3": {
                "rgb12_by_diagonal": {a: list(left[rgb][1]), b: list(right[rgb][1])},
                "same_rgb8": list(rgb)},
            "bright_exact_input_output_radius_2": {
                "nominal_rgb8_by_diagonal": pair, "same_observed_rgb8": common},
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chart", type=Path, help="공개 chart-session-validation.json 대조")
    print(json.dumps(analyze(parser.parse_args().chart), indent=2))
