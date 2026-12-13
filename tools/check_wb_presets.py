"""Q7 1.01 화이트밸런스 프리셋의 공개 전사값과 정수 모델을 대조한다."""

from hashlib import sha256
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
NOTE = "docs/color-engine-tables.md"
ROWS_SHA = "171435b3cc52e2ac845495f6e49044b86709cf5e46ce3ad0acd668bff4e7ecf1"
# firmware-color-studio 7dba646의 Q7 DNG 기록. 정규화 절차는 docs/wb-presets.md 참조.
DNG_SHA = "87a70e24af09e2e8809f636d0924ab0919d9192031f6df8d98c371d6e5fbbf6a"
MODES = (1, 2, 3, 4, 5, 6, 7, 8, 15)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_inputs(root=ROOT):
    note = (root / NOTE).read_text(encoding="utf-8")
    marker = "| 모드 | 프리셋 값 |"
    daylight = re.findall(r"표의 태양광\((\d+), (\d+)\)", note)
    require(note.count(marker) == len(daylight) == 1, "프리셋 표 또는 태양광 이득 확인 필요")
    rows = note.split(marker)[1].split("\n\n")[0].splitlines()[2:]
    payload = "\n".join(rows) + "\n" + ",".join(daylight[0])
    require(sha256(payload.encode()).hexdigest() == ROWS_SHA, "공개 프리셋 기록 불일치")
    entries, ratios, observed = {}, {}, {}
    for row in rows:
        mode, raw, direct, dng = (s.strip() for s in row.split("|")[1:-1])
        mode = int(mode)
        r, g1, g2, b = map(int, raw.strip("`").split())
        require(g1 == g2 == 256, "프리셋의 G 기준값 불일치")
        entries[mode] = (r, b)
        for target, field in ((ratios, direct), (observed, dng)):
            target[mode] = tuple(int(x.replace(".", "")) for x in re.findall(r"\d+\.\d{4}", field))
    require(tuple(entries) == MODES, "프리셋 번호 불일치")
    return entries, ratios, observed, tuple(map(int, daylight[0]))


def ratio(value, base):
    """네 자리 반올림. 이 자료에서는 동률이 없음을 확인한다."""
    q, rem = divmod(value * 10000, base)
    require(2 * rem != base, "반올림 동률 처리 필요")
    return q + int(2 * rem > base)


def infer(entries, observed, daylight):
    # 태양광 이득 둘과 형광등 L의 B 비율 하나만 사용한다.
    options = []
    for x, y in zip(entries[1], daylight, strict=True):
        lo = (256*y + x - 1) // x
        hi = (256*(y+1) - 1) // x
        options.append(list(range(lo, hi+1)))
    r, b = options
    remaining = [k for k in b if ratio(entries[15][1]*k // 256, daylight[1]) == observed[15][1]]
    require(len(r) == len(remaining) == 1, "정수 계수가 하나로 정해지지 않음")
    return options, (r[0], remaining[0])


def transcript_hash(predicted):
    rows = [[m, *predicted[m]] for m in MODES]
    return sha256(json.dumps(rows, separators=(",", ":")).encode()).hexdigest()


def thresholds(left, right):
    """공통 덧셈값의 남은 후보를 두 경계로 나눈다. 양 끝 포함."""
    n = right - left + 1
    return left + (n+2)//3, left + (2*n+2)//3


def probes(coeffs, highest):
    # 5*K_R와 -5*K_B가 모두 256으로 나누어 -1과 합동인 점을 이용한다.
    def response(a, b, offset):
        pair = (256 + 5*a, 256 - 5*b)
        return tuple((x*k + offset)//256 for x, k in zip(pair, coeffs, strict=True))

    def locate(offset):
        left, right, steps = 0, highest, 0
        while left < right:
            a, b = thresholds(left, right)
            r, blue = response(a, b, offset)
            r0, blue0 = response(a, b, 0)
            if r == r0:
                right = a - 1
            elif blue == blue0:
                left, right = a, b - 1
            else:
                left = b
            require(left <= offset <= right, "분기 결과 오류")
            steps += 1
        return steps

    fixed = [(a, a+1) for a in range(1, highest+1, 2)]
    offsets = range(highest+1)
    signals = {tuple(response(a, b, d) for a, b in fixed) for d in offsets}
    worst = max(map(locate, offsets))
    require(len(signals) == highest+1 and 3**(worst-1) < len(signals) <= 3**worst,
            "합성 입력으로 모든 후보를 구별하지 못함")
    return {
        "fixed_input_pairs": [[256+5*a, 256-5*b] for a, b in fixed],
        "fixed_distinct_outputs": len(signals),
        "adaptive_first_thresholds": list(thresholds(0, highest)),
        "adaptive_worst_case_pairs": worst,
    }


def analyze(entries, ratios, observed, daylight):
    options, coeffs = infer(entries, observed, daylight)
    channels = range(2)
    products = {m: [entries[m][c]*coeffs[c] for c in channels] for m in MODES}
    predicted = {m: [v//256 for v in p] for m, p in products.items()}
    require(transcript_hash(predicted) == DNG_SHA, "공개 DNG 정수 전사값과 불일치")
    by_channel = {}
    for c, name in enumerate("RB"):
        for m in MODES:
            require(ratio(entries[m][c], entries[1][c]) == ratios[m][c], "프리셋 비율 불일치")
            require(ratio(predicted[m][c], daylight[c]) == observed[m][c], "DNG 비율 불일치")
        peak = max(products[m][c] % 256 for m in MODES)
        by_channel[name] = {
            "daylight_candidates": options[c],
            "coefficient": coeffs[c],
            "different_ratio_modes": [m for m in MODES if observed[m][c] != ratios[m][c]],
            "nearest_mismatch_modes": [m for m in MODES if products[m][c] % 256 >= 128],
            "max_remainder": peak,
            "max_remainder_modes": [m for m in MODES if products[m][c] % 256 == peak],
            "offset_inclusive": [0, 255-peak],
        }
    highest = min(record["offset_inclusive"][1] for record in by_channel.values())
    return {
        "scope": "Q7 1.01 공개 프리셋과 DNG 전사값의 정수 모델. 실기·원본 실행 없음.",
        "note_rows_sha256": ROWS_SHA, "mode_r_b_sha256": DNG_SHA,
        "matched_channels": len(MODES)*2, "denominator": 256, "channels": by_channel,
        "shared_offset_inclusive": [0, highest],
        "synthetic_shared_offset_tests": probes(coeffs, highest),
    }


if __name__ == "__main__":
    print(json.dumps(analyze(*read_inputs()), ensure_ascii=False, indent=2))
