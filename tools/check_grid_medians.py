"""Q7 1.01 Vibrant의 합성 81개 표본에서 채널 결합과 출력 중앙값을 대조한다."""

import argparse
from collections import Counter
from fractions import Fraction
from itertools import permutations, product
import json
from pathlib import Path
from statistics import median

if __package__:
    from . import check_grid_diagonals as diag
else:
    import check_grid_diagonals as diag

LEVELS = range(3)
AXIS = "000-111"


def arrangements():
    # R 순서를 고정한다. 0, 1, 2는 각각 중앙값보다 낮은 값, 중앙값, 높은 값이다.
    triples = [tuple(zip(LEVELS, g, b)) for g, b in product(permutations(LEVELS), repeat=2)]
    # R행, G열, B값인 3차 라틴 방진. 독립 검사에서는 행 순열을 직접 열거한다.
    latin = [tuple((r, g, (u*r + v*g + w) % 3) for r, g in product(LEVELS, repeat=2))
             for u, v, w in product((1, 2), (1, 2), LEVELS)]
    return {"three_colors": triples, "latin_square": latin}


def render(raw, curve, nodes, yc):
    pos = [diag.patch.position(curve, x) for x in raw]
    return {m: diag.rounded(diag.components(diag.weights(pos, m), nodes, yc))
            for m in diag.DIAGONALS}


def compare(rgb, target):
    errors = {m: sum(abs(a-b) for a, b in zip(value, target)) for m, value in rgb.items()}
    best = [m for m, value in errors.items() if value == min(errors.values())]
    return {"median_rgb8": rgb, "l1": errors, "winner": best[0] if len(best) == 1 else "tie"}


def evaluate(group, colors, target):
    # 각 색의 반복 수가 같아서 81개 중 41번째는 세 색 중 둘째 또는 아홉 색 중 다섯째다.
    rgb = {m: [median(channel) for channel in zip(*(colors[p][m] for p in group))]
           for m in diag.DIAGONALS}
    # 각 문자열은 한 채널의 단계들을 표본 순서대로 담는다.
    return {"levels_rgb": ["".join(map(str, x)) for x in zip(*group)], **compare(rgb, target)}


def search(center, target, curve, nodes, yc):
    baseline = compare(render(center, curve, nodes, yc), target)
    if baseline["winner"] in ("tie", AXIS):
        raise ValueError("중앙값 비교에서 다른 대각선이 단독으로 앞서야 합니다")
    found = {}
    groups = arrangements()
    for step in range(1, 65):
        delta = Fraction(step, 4095)
        colors = {p: render([x + (k-1)*delta for x, k in zip(center, p)], curve, nodes, yc)
                  for p in product(LEVELS, repeat=3)}
        for name, cases in groups.items():
            if name in found:
                continue
            rows = [evaluate(g, colors, target) for g in cases]
            wins = Counter(r["winner"] for r in rows)
            if not wins[AXIS]:
                continue
            # 첫 단독 승리와 같은 간격에서 중앙값 비교의 출력도 그대로 재현할 수 있는가?
            same = next((r for r in rows if r["median_rgb8"] == baseline["median_rgb8"]), None)
            if same is None:
                raise ValueError("같은 분포에서 원래 결과를 재현하지 못했습니다")
            found[name] = {
                "first_strict_000_111_step": step,
                "arrangements_per_step": len(rows),
                "earlier_arrangements_without_strict_000_111_win": (step-1)*len(rows),
                "repeat_each_color": 81//len(cases[0]),
                "counts_at_first_step": dict(wins),
                "same_as_center": same,
                "reversal": next(r for r in rows if r["winner"] == AXIS),
            }
        if len(found) == len(groups):
            return {"target_rgb8": target, "center_only": baseline, **found}
    raise ValueError("검사 범위 안에서 두 표본군 모두의 반례를 찾지 못했습니다")


def analyze(chart=None):
    tables = diag.grid.read_public("color-engine-tables.json")
    record = diag.grid.read_public("q7-color-validation.json")
    photo, = (p for p in record["in_camera_developments"]["jpegs"].values()
              if p["custom_image"] == "vibrant")
    if (photo["color_space"] != "srgb" or any(photo["settings"].values())
            or photo["toning"] is not None or photo["white_balance_differs_from_shot"]):
        raise ValueError("Vibrant 현상 조건 불일치")
    if chart and diag.luma.chart_inputs(chart, record, photo) != diag.INPUTS:
        raise ValueError("공개 차트 중앙값 불일치")
    curve = diag.patch.basic_gamma(tables)
    nodes = diag.make_grid(tables, "vibrant")
    yc = tables["ycbcr_s16"]["arcnwYCbCrConversionMatrixDefault"]["values"]
    return {
        "scope": "Q7 1.01 Vibrant, v=512. Four diagonals. Synthetic samples only. "
                 "First positive integer step within each specified family, not a sensor threshold.",
        "sha256_lf": {**diag.grid.SOURCES, "chart-session-validation.json": diag.patch.CHART_SHA},
        "level_rule": "center_1e4 / 10000 + (level - 1) * step / 4095",
        "patches": {str(i): {"center_1e4": list(diag.MEDIANS[i-1]),
                             **search(diag.INPUTS[i], photo["target_srgb_255"][i-1], curve, nodes, yc)}
                    for i in (11, 14)},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chart", type=Path, help="공개 chart-session-validation.json 대조")
    print(json.dumps(analyze(parser.parse_args().chart), indent=2))
