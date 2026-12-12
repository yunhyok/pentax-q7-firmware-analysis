"""Compare Q7 1.01 horizontal Q16 source columns with exact center-floor sampling."""

from hashlib import sha256
import json
from pathlib import Path


DATA = Path(__file__).resolve().parents[1] / "analysis"
PINS = {
    "glyph": "be6667479381038bef41253c0cfb14b156f77096218fbddfa13ace6b630d7f1c",
    "attributes": "7604d1cb9649e705b8bb6f2a381841c3bf183eac3268432cac5a5bff0dba5305",
    "clip": "0732a75bb63eba9913f15603a14967304d82f3f047292c0f9bfa1dc80ced13ec",
}
Q = 1 << 16


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_record(kind):
    path = DATA / f"colorspace-{kind}.json"
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == PINS[kind], path.name)
    return json.loads(raw)


def compare(width):
    """Use a Q16 accumulator and exact integer division, with zero-based columns."""
    require(2 <= width <= 64, "width outside positive-output 64→48 model")
    dest = 3 * width // 4
    step = width * Q // dest
    acc = step // 2
    columns, differences = [], []
    ties = 0
    for j in range(dest):
        exact, remainder = divmod((2 * j + 1) * width, 2 * dest)
        ties += remainder == 0
        col = acc // Q
        columns.append(col)
        if col != exact:
            require(remainder == 0 and col == exact - 1, "unexpected discrepancy")
            differences.append([j, col, exact])
        acc += step
    return columns, differences, ties


def result():
    glyph = read_record("glyph")["bounded_replay"]
    attrs = read_record("attributes")["bounded_replay"]
    clip = read_record("clip")
    require(glyph["analysis_elf_sha256"] == attrs["analysis_elf_sha256"] == clip["elf_sha256"]
            and glyph["input_sha256"] == attrs["input_sha256"] == clip["input_sha256"]
            and glyph["resource"]["sha256"] == attrs["resource"]["sha256"] == clip["font_sha256"],
            "inconsistent Q7 evidence")
    source = glyph["cases"][1]
    scaled = attrs["scaled"]
    first = clip["font_selection"]["glyph"]
    require(source["units"] == attrs["units"] and source["units"][0] == first["unit"]
            and scaled["attributes"] == clip["captured_attrs"]
            and scaled["attributes"][0][1:4] == [7, 48, 48], "text and size")

    start, y = glyph["context"]["origin"]
    x = start
    rows = []
    for call, recorded in zip(source["renderer_calls"], scaled["renderer_calls"], strict=True):
        width = call["width"]
        cols, diff, _ = compare(width)
        require(recorded["args"][2:] == [64, x, y, width, 48, len(cols), 48], "draw geometry")
        if not rows:
            require(cols == first["source_columns"] and width == first["source_width"]
                    and len(cols) == first["dest_width"], "first glyph columns")
        rows.append(dict(x=x, width=width, dest_width=len(cols), differences=diff))
        x += len(cols)

    sweep = {w: compare(w) for w in range(2, 65)}
    return {
        "scope": "Q7 1.01 public records and arithmetic model only",
        "source_commit": "4f1b971e42e17d08f6649d7f09c4708086c32871",
        "difference_fields": ["local_output_column", "q16_source", "exact_center_floor_source"],
        "srgb": {
            "first_glyph_columns_checked": len(first["source_columns"]),
            "output_columns": x - start,
            "different_x": [r["x"] + j for r in rows for j, _, _ in r["differences"]],
            "glyphs": rows,
        },
        "model_widths_2_to_64": {
            "output_columns": sum(len(c) for c, _, _ in sweep.values()),
            "integer_centers": sum(t for _, _, t in sweep.values()),
            "different_columns": sum(len(d) for _, d, _ in sweep.values()),
            "different_widths": [w for w, (_, d, _) in sweep.items() if d],
        },
    }


if __name__ == "__main__":
    print(json.dumps(result(), indent=2))
