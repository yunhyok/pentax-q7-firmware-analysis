"""Q7 1.01 JPEG 화이트밸런스 기록과 DNG 프리셋 계수 모델의 한계를 비교한다."""

from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]
HASHES = {
    "q7-color-validation": "83cd42c117eae39bbfb121bc98f68d179280ac3f1fc3c9269a9d19b03eab49ca",
    "wb-presets": "10074d5a7332809080c59c8e823ecf6acd1b5d446d7fd92223c2c4bec3641382",
}
GROUPS = ("reversal", "other")
DENOMINATORS = tuple(1 << p for p in range(8, 16))
OFFSETS = range(22)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_record(name):
    raw = (ROOT / "analysis" / (name + ".json")).read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == HASHES[name], "공개 기록 불일치 " + name)
    return json.loads(raw, parse_float=Fraction)


def gains(values):
    # 6자리 반올림 오차의 양 끝을 포함한다. 녹색은 8192로 고정한다.
    r, g, b = values
    require(g == 1, "녹색 기준값")
    result = [round(v * 8192) for v in (r, b)]
    require(all(abs(Fraction(n, 8192) - v) <= Fraction(1, 2_000_000)
                for n, v in zip(result, (r, b))), "정수 이득을 복원할 수 없음")
    return result


def observations(record, note):
    sample = record["sample"]
    require(sample["camera_firmware"] == "1.01" and
            sample["metadata"]["model"] == "PENTAX Q7", "촬영본 기종 또는 버전")
    r, g, b, g2 = sample["metadata"]["white_balance"]
    shot = gains((r, g, b))
    require(g2 == 1, "두 번째 녹색 기준값")
    groups = {key: {"files": []} for key in GROUPS}
    rows = record["in_camera_developments"]["jpegs"]
    require(set(rows) == {f"IMGP{i}.JPG" for i in range(1142, 1153)}, "JPEG 목록")
    for name, row in sorted(rows.items()):
        pair = gains(row["white_balance"])
        distinct = pair != shot
        require(row["file"] == name and row["camera_id"] == "pentax-q7" and
                row["white_balance_differs_from_shot"] is distinct and
                (row["custom_image"] == "reversal-film") == distinct == (name == "IMGP1150.JPG"),
                "JPEG 메타데이터 불일치")
        group = groups["reversal" if distinct else "other"]
        require(group.setdefault("RB", pair) == pair, "그룹 이득 불일치")
        group["files"].append(name)
    transcribed = re.findall(r"`(\d+) 8192 8192 (\d+)`", note)
    require([list(map(int, pair)) for pair in transcribed] == [groups[g]["RB"] for g in GROUPS],
            "메이커노트 정수 전사값 불일치")
    return groups


def span(k, y, n, d, step, a):
    """y = step * floor((floor(k*x/n + d/256) + a)/step)의 모든 정수 x."""
    require(n % 256 == 0 and y % step == 0 and 0 <= a < step, "계산 단위")
    bias = d * (n // 256)
    lo = ((y - a) * n - bias + k - 1) // k
    hi = ((y + step - a) * n - bias - 1) // k
    return [max(0, lo), hi] if hi >= max(0, lo) else []


def predictions(x, k, n, d):
    z = (x * k + d * (n // 256)) // n
    return dict(x=x, integer=z, down=z // 32 * 32, nearest=(z + 16) // 32 * 32)


def analyze():
    source = read_record("q7-color-validation")
    note = (ROOT / "docs/color-engine-tables.md").read_text(encoding="utf-8")
    groups = observations(source, note)
    preset = read_record("wb-presets")
    require(preset["denominator"] == 256 and preset["matched_channels"] == 18 and
            preset["shared_offset_inclusive"] == [0, 21], "기존 정수 모델의 범위")
    kr, kb = (preset["channels"][c]["coefficient"] for c in "RB")
    channels = [(k, y) for g in GROUPS for k, y in zip((kr, kb), groups[g]["RB"])]

    def fits(n, step, a):
        result = [all(span(k, y, n, d, step, a) for k, y in channels) for d in OFFSETS]
        require(all(result) or not any(result), "d에 따라 가능 여부가 바뀜")
        return all(result)

    phases, direct = {}, []
    for n in DENOMINATORS:
        feasible = [a for a in range(32) if fits(n, 32, a)]
        require(feasible == list(range(len(feasible))), "연속 범위가 아닌 a")
        phases[str(n)] = [0, feasible[-1]] if feasible else []
        if fits(n, 1, 0):
            direct.append(n)

    def examples(xs, n, blue=kb):
        return [predictions(x, k, n, 0) for x, k in zip(xs, (kr, blue) * 2, strict=True)]

    bounds, brackets = {}, {}
    for key in GROUPS:
        y = groups[key]["RB"][1]
        below = y * 256 // kb
        brackets[key] = [predictions(x, kb, 256, 0) for x in (below, below + 1)]
        for x, value in zip((below, below + 1), brackets[key]):
            require(predictions(x, kb, 256, 21) == value, "B의 경계가 이동함")
    for name, n, a in (("down", 512, 0), ("nearest", 512, 16), ("up_after_floor", 1024, 31)):
        ranges = [[span(k, y, n, d, 32, a) for k, y in channels] for d in OFFSETS]
        require(all(row == ranges[0] and all(row) for row in ranges), "분자 범위")
        bounds[name] = dict(denominator=n, inclusive=ranges[0])

    return {
        "scope": "Q7 1.01 공개 기록과 가설 비교. 원본 실행·사진 재처리·실기 확인 없음.",
        "input_sha256_lf": HASHES, "green": 8192, "observed": groups,
        "model": "z=floor(k*x/n + d/256), y=32*floor((z+a)/32) 또는 y=z",
        "coefficients_RB": [kr, kb], "shared_d_inclusive": [0, 21],
        "order": ["reversal_R", "reversal_B", "other_R", "other_B"],
        "blue_brackets_n256": brackets,
        "feasible_a_inclusive_for_every_d": phases,
        "feasible_n_without_final_step_for_every_d": direct,
        "numerator_ranges_for_every_d": bounds,
        "examples_d0": {
            "n512": examples([764, 297, 758, 305], 512),
            "n32768_no_final_step": examples([48866, 18995, 48507, 19503], 32768),
            "n256_changed_blue_coefficient_26901": examples([382, 148, 379, 152], 256, 26901),
        },
    }


if __name__ == "__main__":
    print(json.dumps(analyze(), ensure_ascii=False, indent=2))
