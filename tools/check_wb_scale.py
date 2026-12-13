"""Q7 태양광 합성 통계의 양의 정수 배수별 이득을 공개 기록만으로 대조한다."""

from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "37f485477c0f9cdb2f8612e64485b1c2868dff945654b306d24e7de861c60267"
PERIOD = 256  # 행렬 곱 나머지의 주기
OFFSETS = range(22)


def gain(rgb, rule, coefficients, d):
    divisor, grid, step, bias = rule
    red, green, blue = (value // divisor for value in rgb)
    pair = []
    for k, c in zip(coefficients, (red, blue), strict=True):
        num, den = (green * grid // c, grid) if grid else (green, c)
        # 최종 버림 안의 정수 덧셈과 단위 나눗셈을 한 식으로 계산한다.
        top = 256 * k * num + (d + 256 * bias) * den
        pair.append(step * (top // (256 * den * step)))
    return pair


def analyze():
    data = (ROOT / "analysis/wb-scene.json").read_bytes().replace(b"\r\n", b"\n")
    if sha256(data).hexdigest() != SOURCE:
        raise ValueError("공개 모델 기준 파일 변경")
    doc = json.loads(data)
    point, = doc["search"]["inputs"]
    rgb = [sum(a*b for a, b in zip(row, point, strict=True)) for row in doc["matrix"]]
    rules = [row["parameters"] for row in doc["models"]]
    if (rgb != doc["probe_rgb"] or doc["d_inclusive"] != [0, 21] or
            any(a[0] != 1 or b != [256, *a[1:]] for a, b in zip(rules[:5], rules[5:], strict=True))):
        raise ValueError("모델 순서 또는 입력 불일치")
    counts = Counter()
    seven, ten, matching = set(), set(), set()
    exceptions = {}
    last = 0
    # 첫 256배를 검사하고, 마지막 차이 이후 연속 256개가 같을 때까지 진행한다.
    # 한 나머지류에서 나눈 뒤의 비율은 첫 비율과 나누기 전 비율 사이에 있다.
    for n in range(1, 4097):
        scaled = [n * value for value in rgb]
        for d in OFFSETS:
            pairs = [gain(scaled, rule, doc["coefficients_RB"], d) for rule in rules]
            size = len({tuple(p) for p in pairs})
            if n <= PERIOD:
                counts[str(size)] += 1
            if size == 7:
                seven.add(n)
            if size == 10:
                ten.add(n)
            if doc["observed_RB"] in pairs:
                matching.add(n)
            if pairs[:5] != pairs[5:]:
                last = n
                if n > PERIOD:
                    exceptions.setdefault(str(n), []).append(d)
            if n == 1 and d == 0:
                base = pairs[:5]
            if pairs[:5] != base or len({tuple(p) for p in base}) != 5:
                raise ValueError("행렬 곱을 그대로 쓴 다섯 쌍이 바뀌거나 중복됨")
        if n - last == PERIOD:
            break
    else:
        raise ValueError("나머지류 전체 일치 구간 미확인")
    return {
        "scope": "Q7 1.01 공개 정수 모델과 합성 통계. 원본 실행과 실기 측정 없음.",
        "wb_scene_sha256_lf": SOURCE, "point": point, "rgb": rgb,
        "d_inclusive": [0, 21], "checked_n_inclusive": [1, n],
        "distinct_pair_counts_by_n_and_d_1_to_256": dict(sorted(counts.items())),
        "seven_pair_n": sorted(seven), "ten_pair_n": sorted(ten),
        "observed_RB_n": sorted(matching),
        "after_256_mismatched_d_by_n": exceptions,
        "all_residue_witnesses_inclusive": [last + 1, n],
        "always_five_from_n": last + 1, "five_RB_in_model_order": base,
    }


if __name__ == "__main__":
    print(json.dumps(analyze(), ensure_ascii=False, indent=2))
