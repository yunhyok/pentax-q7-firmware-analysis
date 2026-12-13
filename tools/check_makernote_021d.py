"""Q7 1.01 공개 기록 대조. DNG나 펌웨어를 읽지 않는다."""

from fractions import Fraction
from hashlib import sha256
from itertools import combinations_with_replacement, permutations, product
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
TABLES = "analysis/color-engine-tables.json"
NOTE = "docs/color-engine-tables.md"
TABLE_SHA = "48079adfd1feea4c782134fd43998b7ae6ddeffdb7d92d239d6669b0991ada17"
NOTE_VALUES_SHA = "75082ec0aa77d196a52620a40dcaeb466d5a2c8bb26fee913b5b6699d8a4ae1e"
MODES = ("Natural", "Vivid", "Portrait", "Landscape", "Miyabi", "Honoka",
         "Reversal", "BleachBypass", "PopTune", "Vivid", "Monotone")
ORDERS = tuple("".join(p) for p in permutations("RGB"))

# 선형계획으로 찾은 상한의 가중치와 하한의 선형식. 아래에서 정수로 둘을 검산한다.
# 키는 (모드 번호, 채도 또는 필터 번호), 식의 인덱스는 행 우선으로 0~8이다.
WITNESSES = {
    "RGB": (
        {(4, 4): 389477857, (4, 8): 111340985, (5, 4): 130341822,
         (10, 4): 102499646, (10, 8): 28082310},
        {0: 150069207, 2: -28493162, 4: -122518345, 6: -175625460, 7: 94600791},
    ),
    "BGR": (
        {(2, 8): 125269068, (5, 8): 136073657, (7, 8): 38473897,
         (10, 1): 23078263, (10, 7): 43413535},
        {2: -113194695, 3: -60134035, 5: 71690662, 6: -109820517, 7: 11468511},
    ),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_inputs(root=ROOT):
    raw = (root / TABLES).read_text(encoding="utf-8")
    require(sha256(raw.encode()).hexdigest() == TABLE_SHA, "색 표 해시 불일치")
    note = (root / NOTE).read_text(encoding="utf-8")
    records = re.findall(r"`0x021d`\(`([\d /-]+)`", note)
    require(len(records) == 1 and sha256(records[0].encode()).hexdigest() == NOTE_VALUES_SHA,
            "메이커노트 전사값 불일치")
    rows = [[int(v) for v in line.split()] for line in records[0].split("/")]
    require(len(rows) == 3 and all(len(row) == 3 and sum(row) == 8192
            and all(v % 32 == 0 for v in row) for row in rows), "단위 또는 행 합 불일치")
    return json.loads(raw), tuple(v // 32 for row in rows for v in row)


def multiply(a, b):
    """각 내적에 4096을 더하고 32비트 논리 시프트 뒤 하위 16비트를 부호 있게 읽는다."""
    out = []
    for r, c in product(range(3), repeat=2):
        dot = sum(a[3*r+k] * b[3*k+c] for k in range(3))
        bits = ((dot + 4096) % (1 << 32) >> 13) & 65535
        out.append(bits - 65536 if bits >= 32768 else bits)
    return out


def candidates(data, alternate=False):
    matrices = data["matrices_s16"]
    camera = matrices["cnsCameraBasicMatrix"]["values"]
    results = {}
    for mode, name in enumerate(MODES):
        key = "cnsMakeUpMatrix" + name
        look = matrices[key]["values"]
        require(data["matrix_sets_6_s16"][key+"6"]["values"] == look * 6, "구역별 행렬 불일치")
        family = "cnarsFilterEffectMatrix" if mode == 10 else "cnarsSatCtlMatrix"
        for index in range(9):
            selected = matrices[f"{family}{index:02d}"]["values"]
            raw = (multiply(selected, multiply(look, camera)) if alternate
                   else multiply(multiply(selected, look), camera))
            values = [v // 32 if v >= 0 else -((-v) // 32) for v in raw]
            for i in range(3):
                values[4*i] += 256 - sum(values[3*i:3*i+3])
            results[mode, index] = tuple(values)
    return results


def reorder(tag, rows, cols):
    return tuple(tag[3*"RGB".index(r) + "RGB".index(c)] for r in rows for c in cols)


def distance(a, b):
    return max(abs(x-y) for x, y in zip(a, b, strict=True))


def prove(target, primary, pool, weights, form):
    """직접 만든 조합의 거리와 모든 조합에 대한 하한이 정확히 같은지 검사한다."""
    require(all(w > 0 for w in weights.values()), "양의 가중치 필요")
    total = sum(weights.values())
    mix = [Fraction(sum(w * primary[k][i] for k, w in weights.items()), total) for i in range(9)]
    upper = distance(target, mix)

    def score(matrix):
        return sum(coef * matrix[i] for i, coef in form.items())

    cap = max(map(score, pool))
    norm = sum(abs(coef) for coef in form.values())
    lower = Fraction(score(target) - cap, norm)
    require(upper == lower > 0, "최적 거리 검증 실패")
    return {
        "max_error_optimum": str(upper),
        "components_mode_index_weight": [[*k, v] for k, v in weights.items()],
        "weight_sum": total,
        "linear_form_by_index": {str(i): v for i, v in form.items()},
        "target_score": score(target), "candidate_max_score": cap, "sum_abs_coefficients": norm,
    }


def remaining_bound(tag, pool):
    """한 항을 두 번 택해도 되는 부호 있는 두 항의 합으로 나머지 순서를 배제한다."""
    pairs = combinations_with_replacement(product(range(9), (-1, 1)), 2)
    caps = {(i, u, j, v): max(u*m[i] + v*m[j] for m in pool)
            for (i, u), (j, v) in pairs}
    bounds = {}
    for rows, cols in product(ORDERS, repeat=2):
        if rows == cols and rows in WITNESSES:
            continue
        t = reorder(tag, rows, cols)
        gap = max(u*t[i] + v*t[j] - cap for (i, u, j, v), cap in caps.items())
        bounds[rows + "/" + cols] = Fraction(gap, 2)
    return bounds


def analyze(data, tag):
    main, alt = candidates(data), candidates(data, alternate=True)
    pool = set(main.values()) | set(alt.values())
    require(all(sum(m[r:r+3]) == 256 for m in pool for r in (0, 3, 6)), "행 합 불일치")
    factory = tuple(data["custom_image_records_u8"]["cntCustomImageUnitLandscape"]["values"][:2])
    require(factory == (3, 4), "촬영 설정과 다른 Landscape 기본값")
    details = {}
    for order, (weights, form) in WITNESSES.items():
        target = reorder(tag, order, order)
        best = min(distance(target, m) for m in pool)
        matches = [list(k) for k, m in main.items() if distance(m, target) == best]
        require(matches, "대조군에만 존재하는 최단 후보")
        details[order] = {
            "landscape_default_error": distance(target, main[factory]),
            "best_single_error": best, "best_primary_mode_index": matches,
            "best_alternate_error": min(distance(target, m) for m in alt.values()),
            "convex": prove(target, main, pool, weights, form),
        }
    other = remaining_bound(tag, pool)
    transpose = Fraction(max(abs(sum(tag[i::3]) - 256) for i in range(3)), 3)
    require(min(min(other.values()), transpose) > details["BGR"]["best_single_error"], "나머지 배치의 하한 부족")
    return {
        "scope": "Q7 1.01 공개 표와 0x021d 전사값 대조. 태그 용도와 실제 저장 순서는 미확인.",
        "tables_sha256_lf": TABLE_SHA, "transcribed_values_sha256": NOTE_VALUES_SHA,
        "unit": 256, "mode_index_cases": len(main), "distinct_primary": len(set(main.values())),
        "alternate_order_changed_cases": sum(main[k] != alt[k] for k in main),
        "distinct_union": len(pool), "layouts": details,
        "other_orders": {"count": len(other), "max_error_lower_bound": str(min(other.values()))},
        "transposed": {"count": len(ORDERS)**2, "max_error_lower_bound": str(transpose)},
    }


if __name__ == "__main__":
    print(json.dumps(analyze(*read_inputs()), ensure_ascii=False, indent=2))
