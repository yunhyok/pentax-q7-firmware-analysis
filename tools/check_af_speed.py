"""Check the published Q7 1.01 AF speed model with integer arithmetic only."""

from collections import Counter
from hashlib import sha256
import json
from pathlib import Path


DATA = Path(__file__).resolve().parents[1] / "analysis"
ELF = "a973912dbce5c8e09422c0009892dd47e1d7088e8bd8c9020f2a9c8804149796"
PACKAGE = "8a928b574623c28624127501526d8496a98a42eac3d843def6d3b5ceb074ff3b"
SCALE = 1 << 31  # Exact units for the stored coefficient and both rounded products.


def read_source():
    return json.loads((DATA / "lens-foundation.json").read_text(encoding="utf-8"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def coefficient(source):
    """Check the field, constants and earlier replay scope before modeling the math."""
    replay = source["replay"]
    require(source["input_sha256"] == PACKAGE and
            source["analysis_elf_sha256"] == replay["analysis_elf_sha256"] == ELF,
            "source identity")
    field, = [r for r in source["cached_fields"]["fields"] if r["name"] == "maximum speed"]
    require((field["function"], field["offset"], field["encoding"]) ==
            ("0x8011264c", "0x91", "BE u16"), "speed field")
    require(replay["modeled_boundaries"]["speed"] == [], "speed replay boundary")
    words = {}
    for group in source["evidence"]:
        for row in group["words"]:
            if row["va"] in ("0x803b6d84", "0x803b6d88"):
                require(row["segment"] == "E04" and row["va"] not in words, "constant source")
                words[row["va"]] = int(row["u32le_word"], 16)
    require(words == {"0x803b6d84": 0x3B888889, "0x803b6d88": 0x42C80000},
            "speed constants")
    # The first binary32 exponent is -8, so its 24-bit significand is in 2^-31 units.
    return (1 << 23) | (words["0x803b6d84"] & ((1 << 23) - 1))


def round24(numerator, denominator=1):
    """Round a nonnegative ratio in SCALE units, retaining 24 significant bits."""
    if not numerator:
        return 0
    shift = (numerator // denominator).bit_length() - 24
    require(shift >= 0, "below scaled domain")
    divisor = denominator << shift
    q, r = divmod(numerator, divisor)
    if 2 * r > divisor or (2 * r == divisor and q % 2):
        q += 1
    return q << shift


def stages(raw, factor):
    """Compare stored reciprocal multiplication with direct division by 240."""
    first = round24(raw * factor), round24(raw * SCALE, 240)
    second = tuple(round24(value * 100) for value in first)
    return first, second


def outputs(raw, factor):
    return tuple(value // SCALE for value in stages(raw, factor)[1])


def analyze(source):
    factor = coefficient(source)
    fixtures = source["replay"]["speed_cases"]
    keys = {(f["status"], f["raw_u16"]) for f in fixtures}
    expected = {(0, 0), (1, 0), (0, 240), (1, 240), (7, 32768), (1, 65535), (1, 33059)}
    require(len(fixtures) == len(expected) and keys == expected, "prior fixture coverage")
    for case in fixtures:
        pair = outputs(case["raw_u16"], factor) if case["status"] else (0, 0)
        require(pair == (case["expected_steps"],) * 2, "prior fixture result")

    counts = Counter()
    digest = sha256()
    differences = []
    for raw in range(1 << 16):
        product, quotient = outputs(raw, factor)
        require(product == 5 * raw // 12, f"integer rule fails at {raw}")
        counts[product] += 1
        digest.update(product.to_bytes(2, "little"))
        if product != quotient:
            require(raw % 12 == 0 and quotient == product - 1, "unexpected division result")
            differences.append(raw)
    first = differences[0]
    return {
        "scope": "Q7 1.01 공개 AF 최대 속도 모델. 0이 아닌 캐시 상태. 원본 재실행·실기 확인 없음.",
        "prior_cases_matching_both": len(fixtures),
        "scale": SCALE,
        "coefficient_scaled": factor,
        "matches_floor_5x_over_12": sum(counts.values()),
        "output_range": [min(counts), max(counts)],
        "outputs_by_input_count": {str(n): v for n, v in sorted(Counter(counts.values()).items())},
        "product_steps_le_u16_sha256": digest.hexdigest(),
        "division_one_lower": {
            "count": len(differences), "first_raw": first, "last_raw": differences[-1],
            "columns": ["stored_reciprocal", "direct_division"],
            "first_stage_scaled": list(stages(first, factor)[0]),
            "second_stage_scaled": list(stages(first, factor)[1]),
            "first_steps": list(outputs(first, factor)),
            "last_steps": list(outputs(differences[-1], factor)),
        },
    }


if __name__ == "__main__":
    print(json.dumps(analyze(read_source()), ensure_ascii=False, indent=2))
