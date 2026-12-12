"""Conditional Q7 1.01 overlay checks from public records, without pixel assets."""

from hashlib import sha256
import json
from struct import pack

if __package__:
    from . import check_colorspace_highlight_order as shapes
    from . import check_colorspace_sampling as letters
else:
    import check_colorspace_highlight_order as shapes
    import check_colorspace_sampling as letters


require = shapes.require


def in_box(point, box):
    x, y, width, height = box
    return x <= point[0] < x + width and y <= point[1] < y + height


def corner_evidence(clip, origin, width):
    """Translate only the explicitly reported skipped interval, not the glyph."""
    cases = {c["name"]: c for c in clip["cases"]}
    witness = clip["rectangular_counterexample"]
    inside, left, corner = cases["interior"], cases["left"], cases[witness["case"]]
    dx, dy = corner["origin"]
    row = witness["source_row"]
    lo, hi = witness["visible_x_inclusive"]
    lost = witness["skipped_index_count"]
    require(inside["origin"] == origin and left["origin"] == [dx, origin[1]]
            and (dx, dy) == (-9, -12) and width == 18
            and dy + row == witness["destination_row"] == 0
            and witness["glyph_row_start_relative_to_frame"] == dx
            and witness["original_store_count"] == corner["store_count"]
            and witness["ordinary_rectangle_store_count"] == corner["store_count"] + lost
            and lo == 0 and hi + 1 == lost == width + dx - 1, "invalid skipped interval")
    for c in (inside, left, corner):
        require(c["returned"] and c["samples_sha256"] == inside["samples_sha256"]
                and c["sample_count"] == width * 48
                and c["store_count"] == c["histogram"]["1"] + c["histogram"]["2"]
                == c["sample_count"] - sum(c["rejected_candidates"].values()),
                "inconsistent glyph samples or stores")
    require(corner["rejected_candidates"]["row_start"] == (row + 1) * width,
            "corner row-start check")
    prefix = left["store_count"] - corner["store_count"] - lost
    require(0 <= prefix <= (width + dx) * row, "prefix count")
    x, y = origin
    return [x + lo - dx, x + hi - dx], y + row, [x + width - 1, y + row], width + dx, prefix


def analyze(render, raster, attrs, clip, order):
    require(render["input_sha256"] == raster["input_sha256"] == attrs["input_sha256"]
            == clip["input_sha256"] and render["analysis_elf_sha256"] == raster["analysis_elf_sha256"]
            == attrs["analysis_elf_sha256"] == clip["elf_sha256"]
            and attrs["resource"]["sha256"] == clip["font_sha256"], "different inputs")
    ctx, scaled, surface = attrs["context_template"], attrs["scaled"], clip["surface"]
    require(raster["replay"]["buffer"] == {"stride": ctx["stride"], "height": ctx["height"],
                                           "fill": ctx["initial_index"]}
            and (ctx["stride"], ctx["height"], ctx["initial_index"])
            == (surface["pitch"], surface["height"], surface["fill"]) == (736, 176, 165)
            and ctx["pixel_indices"] == surface["initial_index_map"] == [None, 2, 1, 3]
            and scaled["attributes"] == clip["captured_attrs"] and scaled["whole_frame_equal"]
            and attrs["units"][:1] == clip["stage_units"], "incompatible glyph setup")
    x, y = ctx["origin"]
    end = x
    widths = []
    for call in scaled["renderer_calls"]:
        a = call["args"]
        require(call["pc"] == clip["native_draw_entry"] and a[3:5] == [end, y]
                and a[6] == a[8] == 48 and a[7] == a[5] * 3 // 4, "text geometry")
        widths.append(a[7])
        end += a[7]
    text = [x, y, end - x, 48]
    require(widths == [18, 21, 25, 21] and widths[0] == clip["font_selection"]["glyph"]["dest_width"],
            "scaled glyph widths")
    hist = scaled["indexed_histogram"]
    painted = hist["1"] + hist["2"]
    require(painted == scaled["changed_bytes"] and painted + hist["165"] == 736 * 176,
            "unexpected text indices")
    payload = sha256(pack("<4H", *attrs["units"])).hexdigest()
    replay = render["replay"]
    icon = replay["icon"]
    require(icon["logical_size"] == [16, 48] and icon["bitmap_size"] == [21, 48]
            and (icon["synthetic_stride"], icon["synthetic_height"], icon["initial_palette_index"])
            == (96, 160, 165), "icon setup")
    rows = {}
    for setting, name in enumerate(("srgb-highlight", "adobergb-highlight")):
        top = order[name]["row_y"]
        commands = [s["command"] for s in next(c for c in raster["replay"]["cases"]
                                               if c["name"] == name)["steps"]]
        require(commands == [[0, top, 720, 6, 77, 0], [0, top, 4, 44, 77, 0],
                             [0, top + 44, 720, 4, 79, 0], [716, top + 4, 4, 44, 79, 0],
                             [4, top + 4, 712, 40, 78, 0]], "highlight geometry")
        draws = [r for r in replay["refresh_cases"] if r["setting"] == setting]
        pixel, = [p for p in replay["pixel_cases"] if p["xy"] == [16, top]]
        marker = [*pixel["xy"], *icon["bitmap_size"]]
        require(len(draws) == 2 and pixel["changed_bytes"] == 330 and marker[0] + marker[2] <= x
                and top == y + setting * 48, "marker placement")
        for r in draws:
            line, = [t for t in r["text"] if t["xy"] == [x, y]]
            require(r["frame_commands"] == commands and r["marker_command"] == [icon["id"], 16, top, 0, 0]
                    and line["glyph_units"] == 4 and line["staged_sha256"] == payload
                    and any(t["xy"] == [96, 112] and t["glyph_units"] == 8 for t in r["text"]),
                    "refresh mismatch")
        probes = sorted({(u, top + v) for u, v in order["probe_x_relative_y_after_steps_1_to_4"]})
        require(len(probes) == 3 and not any(in_box(p, b) for p in probes for b in (text, marker)),
                "covered order probe")
        rows[name] = {"marker_box_xywh": marker, "uncovered_probes_xy": [list(p) for p in probes]}
        if setting == 0:
            upper, inside = commands[0], commands[-1]
            max_icon = pixel["changed_bytes"]

    interval, probe_y, control, right_width, prefix = corner_evidence(clip, ctx["origin"], widths[0])
    require(all(in_box((u, probe_y), inside[:4]) for u in range(interval[0], control[0] + 1)),
            "probe outside fill")
    # The final inner fill erases every earlier write except in the two border strips.
    border_rows = text[3] - inside[3]
    top_rows = inside[1] - y
    outer_text = text[2] * border_rows - max(0, right_width * top_rows - prefix)
    outer_icon = min(max_icon, icon["bitmap_size"][0] * border_rows)
    # When both overlays are last, the same writes mask both compared orders.
    overlap_rows = upper[3] - top_rows
    hidden_text = text[2] * overlap_rows - max(0, right_width * overlap_rows - prefix)
    hidden_marker = icon["bitmap_size"][0] * overlap_rows
    overlap = inside[2] * overlap_rows
    bounds = []
    for after_text, after_marker in ((False, False), (False, True), (True, False), (True, True)):
        low = painted if after_text else 0
        high = (painted if after_text else outer_text) + (max_icon if after_marker else outer_icon)
        bounds.append({"text_after_fill": after_text, "marker_after_fill": after_marker,
                       "different_bytes_bounds": [low, high]})
    return {
        "scope": "Q7 1.01 public records. Separate draws mapped to common coordinates. "
                 "Fixed rectangle order, one sRGB block and one marker. No AdobeRGB glyph model, native rerun or LCD.",
        "source_commit": "0d7ccd6f5450fc532d2e815e6a32a3c350bad1f2",
        "sRGB_text_box_xywh": text,
        "rows": rows,
        "sRGB": {
            "probe_x_inclusive": interval, "probe_y": probe_y,
            "index_if_text_first": inside[4], "indices_if_text_last": [1, 2],
            "transparent_control_xy": control, "control_index": inside[4],
            "right_half_s_first_12_rows_painted": prefix,
            "max_text_outside_fill": outer_text, "max_marker_outside_fill": outer_icon,
            "compared_to_highlight_only": bounds,
            "both_overlays_last": {
                "top_inside_overlap_bytes": overlap,
                "max_hidden_by_text": hidden_text, "max_hidden_by_marker": hidden_marker,
                "min_remaining_difference_if_top_follows_inside": overlap - hidden_text - hidden_marker,
            },
        },
    }


def result():
    raw = (shapes.DATA / "colorspace-highlight-order.json").read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == "746b03e899747d4af9cf204e61fc67d5d7f903d771b5151005fa3866432e15b3",
            "changed order record")
    return analyze(shapes.read_record("render"), shapes.read_record("raster"),
                   letters.read_record("attributes")["bounded_replay"], letters.read_record("clip"),
                   json.loads(raw))


if __name__ == "__main__":
    print(json.dumps(result(), indent=2))
