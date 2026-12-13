"""공개 Q7 기록에서 태양광 합성 통계 하나로 구별할 수 있는 연산 순서를 찾는다."""

from hashlib import sha256
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
HASHES = {
    "wb-jpeg": "b435d1d6dbd0ead94f5052c4ad24d92bbb5eebf76399ecda5badd0a0a8a83e42",
    "deep-evidence": "40be3bc856df72900c5b78dab896915a011b92348a7d6abfb96d392cfcdcf3a5",
}
MATRIX = ((256, -268, 268), (256, 77, -196), (256, 305, 305))
K = (8755, 26829)
GOAL = (13056, 15552)
OFFSETS = range(22)
# (행렬 곱의 제수, 비율 분모 또는 0, 최종 단위, 버림 전 덧셈)
MODELS = [(scale, den, step, add) for scale in (1, 256)
          for den in (0, 512) for step, add in ((32, 0), (32, 16), (1, 0))
          if den == 0 or step == 32]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sources():
    records = {}
    for name, digest in HASHES.items():
        data = (ROOT / "analysis" / (name + ".json")).read_bytes().replace(b"\r\n", b"\n")
        require(sha256(data).hexdigest() == digest, "기준 입력 불일치 " + name)
        records[name] = json.loads(data)
    wb = records["wb-jpeg"]
    require(tuple(wb["observed"]["reversal"]["RB"]) == GOAL and
            tuple(wb["coefficients_RB"]) == K and wb["shared_d_inclusive"] == [0, 21],
            "이득 또는 계수 불일치")
    note = (ROOT / "docs/color-engine-tables.md").read_text(encoding="utf-8")
    values, = re.findall(r"그 합에 행렬 `([0-9 /-]+)`를 곱해 G/R, G/B", note)
    require(tuple(tuple(map(int, row.split())) for row in values.split("/")) == MATRIX,
            "태양광 행렬 불일치")
    service, = [f for f in records["deep-evidence"]["functions"]
                if f["name"] == "CWhiteBalanceService_vCalclation"]
    require(service["segment"] == "E04" and service["address"] == 0x804103B8, "서비스 위치")
    sites = []
    for site, kind, name in [(0x8041054C, "call", "bGainCalclationPreset"),
                             (0x8041057C, "jump", "FineTune")]:
        t, = [t for t in service["transfers"] if t["site"] == site]
        require(t["kind"] == kind and "CWhiteBalanceAlgorithm_" + name in t["target_names"],
                "호출 기록 불일치")
        sites.append([hex(site), kind, name, hex(t["target"])])
    return sites


def transform(x):
    return tuple(sum(c * value for c, value in zip(row, x, strict=True)) for row in MATRIX)


def output(rgb, model, d):
    scale, den, step, add = model
    r, g, b = (v // scale for v in rgb)
    require(min(r, g, b) > 0, "행렬 변환 뒤에는 양수가 필요함")
    pair = []
    for k, c in zip(K, (r, b)):
        num, div = (den * g // c, den) if den else (g, c)
        z = (256 * k * num + d * div) // (256 * div)
        pair.append((z + add) // step * step)
    return tuple(pair)


def exclude():
    # 512분의 1 선처리 후 최종 32단계 생략. B의 인접한 두 분자만으로 배제한다.
    x = GOAL[1] * 512 // K[1]
    rows = [[n, K[1] * n // 512, (K[1] * n + 2 * OFFSETS[-1]) // 512] for n in (x, x+1)]
    require(rows[0][2] < GOAL[1] < rows[1][1], "B 목표를 배제할 수 없음")
    return rows


def search(limit):
    # 어떤 모델이 목표에 맞으면 2G > B-255, 1.48(R-255) < G < 1.5R+255.
    # 여기서 대문자는 나누기 전 행렬 곱이다. 첫 식은 151u+697v < 256l+255.
    hits, counts = [], [0, 0, 0, 0]
    for l in range(1, limit + 1):
        bound = 256 * l + 254
        for v in range(bound // 697 + 1):
            for u in range((bound - 697 * v) // 151 + 1):
                counts[0] += 1
                # 행렬 곱 전체를 계산하기 전 R, G 조건으로 범위를 좁힌다.
                r, g = 256*l - 268*u + 268*v, 256*l + 77*u - 196*v
                if 100*g <= 148*(r - 255) or 2*g >= 3*r + 510:
                    continue
                x = (l, u, v)
                rgb = transform(x)
                if min(rgb) < 256:
                    continue
                counts[1] += 1
                pairs = [output(rgb, m, 0) for m in MODELS]
                if GOAL not in pairs:
                    continue
                counts[2] += 1
                # d에 따라 단조 증가하므로 양 끝의 일치가 전 구간 일치를 보장한다.
                if len(set(pairs)) == len(MODELS) and pairs == [
                        output(rgb, m, OFFSETS[-1]) for m in MODELS]:
                    hits.append(list(x))
                    counts[3] += 1
    return dict(first_max=limit, after_blue=counts[0], after_red_and_positive=counts[1],
                any_match_d0=counts[2], distinct_and_stable=counts[3], inputs=hits)


def analyze():
    sites = sources()
    excluded = exclude()
    scan = search(162)
    point, = scan["inputs"]
    double = [2*i for i in point]
    # 각 조합에 대한 별도 해. 실제 카메라 블록의 측정값이 아니다.
    witnesses = [(141, 66, 23), (92, 43, 15), (1953, 914, 319), (105, 49, 17), (105, 49, 17),
                 (93, 43, 15), (90, 42, 15), (1770, 828, 289), (99, 46, 16), (93, 43, 15)]
    rows = []
    for model, witness in zip(MODELS, witnesses, strict=True):
        require(all(output(transform(witness), model, d) == GOAL for d in OFFSETS),
                "장면 합성값 불일치")
        pairs = []
        for x in (point, double):
            pair, = {output(transform(x), model, d) for d in OFFSETS}
            pairs.append(list(pair))
        rows.append(dict(parameters=list(model), matching_input=list(witness),
                         probe_RB=pairs[0], double_RB=pairs[1]))
    return {
        "scope": "Q7 1.01 태양광 공개 기록과 합성 통계의 정수 모델. 원본 실행·실기 측정 없음.",
        "input_sha256_lf": HASHES, "static_sites": sites, "matrix": [list(row) for row in MATRIX],
        "observed_RB": list(GOAL), "coefficients_RB": list(K), "d_inclusive": [0, 21],
        "excluded_512_without_final_step_numerator_B_d0_B_d21": excluded,
        "search": scan, "probe_rgb": list(transform(point)),
        "probe_rgb_div256": [v // 256 for v in transform(point)],
        "parameters": ["matrix_divisor", "ratio_denominator_or_zero", "final_step", "add"],
        "models": rows,
        "distinct_pairs": {key: len({tuple(row[key]) for row in rows})
                           for key in ("probe_RB", "double_RB")},
    }


if __name__ == "__main__":
    print(json.dumps(analyze(), ensure_ascii=False, indent=2))
