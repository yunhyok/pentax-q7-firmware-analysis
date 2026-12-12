"""Q7 1.01 public option hashes and conditional AdobeRGB interior-row test."""

from hashlib import sha256
import json
from struct import pack

if __package__:
    from . import check_colorspace_highlight_order as shapes
    from . import check_colorspace_palette as palette
    from . import check_colorspace_sampling as letters
else:
    import check_colorspace_highlight_order as shapes
    import check_colorspace_palette as palette
    import check_colorspace_sampling as letters


require = letters.require


def check_options(render, glyph):
    """Test the offset inferred from the four published sRGB units, without exporting units."""
    refreshes = render["replay"]["refresh_cases"]
    require([(r["locale"], r["setting"]) for r in refreshes] ==
            [(0, 0), (0, 1), (0, 0), (1, 1)], "refresh coverage")
    source = glyph["cases"][1]
    offsets = {ord(c) - u for c, u in zip("sRGB", source["units"], strict=True)}
    require(offsets == {31}, "nonuniform sRGB offset")
    offset = offsets.pop()
    matches = {}
    for text, widget, y in (("sRGB", 0x191D00B, 64), ("AdobeRGB", 0x191D010, 112)):
        digest = sha256(b"".join(pack("<H", ord(c) - offset) for c in text)).hexdigest()
        if text == "sRGB":
            require(digest == source["text_draw_call"]["text_sha256"], "sRGB draw hash")
        label, = [v for v in render["labels"] if v["role"] == text + " option"]
        descriptors = label["descriptors"]
        require(int(label["widget"], 16) == widget and sorted(d["locale"] for d in descriptors) == [0, 1],
                "label widget or locales")
        for d in descriptors:
            line, = d["lines"]
            require(d["glyph_unit_bytes"] == 2 and line["length_bytes"] == 2 * len(text)
                    and line["sha256"] == digest, "descriptor hash or length")
        for case in refreshes:
            row, = [v for v in case["text"] if v["widget"] == widget]
            require(row["xy"] == [96, y] and row["glyph_units"] == len(text)
                    and row["staged_sha256"] == digest, "staged text or origin")
        matches[text] = dict(descriptors=len(descriptors), staged=len(refreshes))
    return dict(ascii_offset_subtracted=offset, unit_format="uint16-le", matches=matches)


def check_region(render, raster, ctx):
    case, = [c for c in raster["replay"]["cases"] if c["name"] == "adobergb-highlight"]
    commands = [s["command"] for s in case["steps"]]
    fill = commands[-1]
    require(len(commands) == 5 and fill == [4, 116, 712, 40, 78, 0]
            and raster["replay"]["buffer"] == dict(stride=ctx["stride"], height=ctx["height"],
                                                     fill=ctx["initial_index"])
            and ctx["font_cell"] == [64, 48] and ctx["origin"] == [96, 64]
            and ctx["orientation"] == 0 and ctx["spacing_control"] == 1, "incompatible extent")
    icon = render["replay"]["icon"]
    require(icon["bitmap_size"] == [21, 48], "marker extent")
    for r in render["replay"]["refresh_cases"]:
        if r["setting"] == 1:
            require(r["frame_commands"] == commands and r["marker_command"] == [icon["id"], 16, 112, 0, 0],
                    "AdobeRGB highlight or marker")
    return fill


def analyze(render, raster, glyph, attrs, clip):
    require(render["analysis_elf_sha256"] == raster["analysis_elf_sha256"] == glyph["analysis_elf_sha256"]
            and render["input_sha256"] == raster["input_sha256"] == glyph["input_sha256"], "input mismatch")
    labels = check_options(render, glyph)
    counts = palette.analyze(glyph, attrs, clip)["RGB_letters"]
    ctx = glyph["context"]
    x, y, w, h, index, _ = check_region(render, raster, ctx)
    cell, height = ctx["font_cell"]
    original = glyph["cases"][1]["glyphs"][1:]
    base = [g["width"] for g in original]
    inks = [g["changed_bytes"] for g in original]
    small = [r["args"][7] for r in attrs["scaled"]["renderer_calls"][1:]]
    require(attrs["scaled"]["attributes"][0][1:4] == [7, 48, 48]
            and sum(inks) == sum(counts["before"]), "size or RGB total")
    for width, scaled in zip(base, small, strict=True):
        cols = letters.compare(width)[0]
        require(len(set(cols)) == len(cols) == scaled and min(cols) >= 0 and max(cols) < width,
                "reused or invalid source column")

    # Separate bounds for the three default-size letters. At scaled size
    # only their aggregate is recorded. The unobserved prefix contributes zero to the bound.
    def default_min(n):
        return sum(max(0, ink - (height - n) * b) for ink, b in zip(inks, base, strict=True))

    def scaled_min(n):
        return max(0, sum(counts["after"]) - (height - n) * sum(small))

    first = next(n for n in range(1, h + 1) if min(default_min(n), scaled_min(n)) > 0)
    first_x = ctx["origin"][0]
    prefix = len("Adobe")
    right = first_x + prefix * cell + sum(base) - 1
    small_right = first_x + prefix * (cell * 3 // 4) + sum(small) - 1
    require(x <= first_x <= small_right <= right < x + w and y >= 112 and y + h <= 112 + height
            and 16 + render["replay"]["icon"]["bitmap_size"][0] <= first_x
            and index not in ctx["pixel_indices"] and all(not first_x <= px <= right for px, _ in shapes.PROBES),
            "uncovered text, palette collision or covered probe")

    def prediction(widths, painted, end, lower):
        return dict(rgb_width=sum(widths), rgb_painted=painted, rightmost_x_upper_bound=end,
                    min_different_if_text_last={str(n): lower(n) for n in (first - 1, first, h)})

    return {
        "scope": "Q7 1.01 public hashes and conditional sRGB glyph transfer only. "
                 "No AdobeRGB font attributes, native rerun or LCD observations.",
        "source_commit": "72e9f7746731ec955992cc6aa6ff1d34dcc56139",
        "labels": labels,
        "interior": dict(x_inclusive=[first_x, right], y_inclusive=[y, y + h - 1],
                         fill_index=index, different_if_fill_last=0, sufficient_rows=first),
        "default": prediction(base, sum(inks), right, default_min),
        "scaled": prediction(small, sum(counts["after"]), small_right, scaled_min),
    }


def result():
    return analyze(shapes.read_record("render"), shapes.read_record("raster"),
                   letters.read_record("glyph")["bounded_replay"],
                   letters.read_record("attributes")["bounded_replay"], letters.read_record("clip"))


if __name__ == "__main__":
    print(json.dumps(result(), indent=2))
