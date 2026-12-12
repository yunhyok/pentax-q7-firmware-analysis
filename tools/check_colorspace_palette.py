"""Q7 1.01: compare palette counts in separate public sRGB draw records."""

from fractions import Fraction
import json

if __package__:
    from .check_colorspace_sampling import read_record, require
else:
    from check_colorspace_sampling import read_record, require


def counts(histogram, changed, size, fill):
    """Only the two painted indices count. The fill covers the whole frame."""
    require(set(histogram) == {"1", "2", str(fill)}, "unexpected palette index")
    painted = [histogram["1"], histogram["2"]]
    require(min(painted) >= 0 and sum(painted) == changed
            and sum(histogram.values()) == size, "inconsistent histogram")
    return painted


def subtract(total, first):
    tail = [a - b for a, b in zip(total, first, strict=True)]
    require(min(tail) >= 0, "first glyph exceeds full string")
    return tail


def summary(before, after):
    return {
        "before": before,
        "after": after,
        "omitted": subtract(before, after),
        "retained": [str(Fraction(a, b)) for a, b in zip(after, before, strict=True)],
    }


def width_model(before, after, painted, ratios):
    """Bound width-only scaling without assuming the R/G/B palette split."""
    r, g, b = ratios
    require(r == b and g > r and sum(painted) == sum(before), "tail geometry")
    # Since R and B have the same ratio, only the split inside G matters.
    # Any remaining count can be distributed between R and B up to capacity.
    low = max(0, painted[1] - before[1])
    high = min(painted[1], before[0])
    bounds = []
    for i, ends in enumerate(((low, high), (painted[1] - high, painted[1] - low))):
        expected = [(before[i] - n) * r + n * g for n in ends]
        bounds.append({
            "expected_min_max": [str(x) for x in expected],
            "observed_minus_expected_min_max": [str(after[i] - x) for x in reversed(expected)],
        })
    return {
        "width_ratios_R_G_B": [str(x) for x in ratios],
        "G_index_1_min_max": [low, high],
        "G_splits": high - low + 1,
        "by_index": bounds,
    }


def analyze(glyph, attributes, clip):
    require(glyph["analysis_elf_sha256"] == attributes["analysis_elf_sha256"] == clip["elf_sha256"]
            and glyph["input_sha256"] == attributes["input_sha256"] == clip["input_sha256"]
            and glyph["resource"]["sha256"] == attributes["resource"]["sha256"] == clip["font_sha256"],
            "different input records")
    context = glyph["context"]
    surface = clip["surface"]
    require(context == attributes["context_template"]
            and context["pixel_indices"] == surface["initial_index_map"] == [None, 2, 1, 3]
            and context["initial_index"] == surface["fill"] == 165
            and context["stride"] == surface["pitch"] and context["height"] == surface["height"],
            "incompatible drawing context")
    size = surface["pitch"] * surface["height"]
    first, whole = glyph["cases"]
    scaled = attributes["scaled"]
    single, = [case for case in clip["cases"] if case["name"] == "interior"]
    letter = clip["font_selection"]["glyph"]
    require(first["units"] == [letter["unit"]] == [84]
            and whole["units"] == attributes["units"] == [84, 51, 40, 35]
            and first["glyphs"] == whole["glyphs"][:1]
            and single["origin"] == context["origin"]
            and scaled["attributes"] == clip["captured_attrs"]
            and scaled["whole_frame_equal"] and single["returned"], "incompatible draws")
    x, y = context["origin"]
    dx = x
    ratios = []
    painted = []
    for unit, src, call in zip(whole["units"], whole["glyphs"], scaled["renderer_calls"], strict=True):
        width, height = src["width"], src["height"]
        dest = call["args"][7]
        require(src["unit"] == unit and src["x"] == x and src["y"] == y and height == 48
                and call["args"][2:] == [64, dx, y, width, height, dest, height]
                and dest == width * 3 // 4, "overlapping or mismatched draw")
        x += width
        dx += dest
        painted.append(src["changed_bytes"])
        ratios.append(Fraction(dest, width))
    require(0 <= context["origin"][0] < dx < x <= surface["pitch"]
            and 0 <= y <= surface["height"] - 48
            and sum(painted) == whole["changed_bytes"] and painted[0] == first["changed_bytes"]
            and first["glyphs"][0]["width"] == letter["source_width"]
            and letter["dest_width"] == scaled["renderer_calls"][0]["args"][7]
            and single["sample_count"] == letter["dest_width"] * 48, "invalid coverage")

    def frame(case):
        return counts(case["indexed_histogram"], case["changed_bytes"], size, surface["fill"])

    before, after = frame(whole), frame(scaled)
    s0 = frame(first)
    s1 = counts(single["histogram"], single["store_count"], size, surface["fill"])
    tail0, tail1 = subtract(before, s0), subtract(after, s1)
    return {
        "scope": "Q7 1.01 public indexed-frame counts. No new native run, RGB values or LCD observations.",
        "source_commit": "9732ee50c6f4dbd74ac3846b9813a92c93865890",
        "palette_indices": [1, 2],
        "sRGB": summary(before, after),
        "s": summary(s0, s1),
        "RGB_letters": summary(tail0, tail1),
        "RGB_letters_width_model": width_model(tail0, tail1, painted[1:], ratios[1:]),
    }


def result():
    return analyze(read_record("glyph")["bounded_replay"],
                   read_record("attributes")["bounded_replay"], read_record("clip"))


if __name__ == "__main__":
    print(json.dumps(result(), indent=2))
