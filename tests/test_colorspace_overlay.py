"""Asset-free cross-checks for the Q7 1.01 sRGB overlay bounds."""

from collections import Counter
from itertools import permutations
import json
from pathlib import Path
import unittest

from tools import check_colorspace_overlay as model


def read(name):
    p = Path(__file__).resolve().parents[1] / "analysis" / f"colorspace-{name}.json"
    return json.loads(p.read_text(encoding="utf-8"))


def points(x, y, width, height):
    return {(i, j) for i in range(x, x + width) for j in range(y, y + height)}


class OverlayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = read("overlay")
        cls.report = cls.result["sRGB"]
        steps = read("raster")["replay"]["cases"][0]["steps"]
        cls.rectangles = {str(i): points(*step["command"][:4]) for i, step in enumerate(steps, 1)}

    def test_saved_and_probe_coverage(self):
        self.assertEqual(model.result(), self.result)
        text = points(96, 64, 85, 48)
        for name, top in (("srgb-highlight", 64), ("adobergb-highlight", 112)):
            item = self.result["rows"][name]
            self.assertEqual(item["marker_box_xywh"], [16, top, 21, 48])
            marker = points(*item["marker_box_xywh"])
            probes = {(0, top + 6), (0, top + 44), (716, top + 4)}
            self.assertEqual(set(map(tuple, item["uncovered_probes_xy"])), probes)
            self.assertTrue(probes.isdisjoint(text | marker) and marker.isdisjoint(text))

    def test_projected_corner_and_control(self):
        clip = read("clip")
        source = clip["rectangular_counterexample"]
        c = {row["name"]: row for row in clip["cases"]}
        x, y = c[source["case"]]["origin"]
        # Map every output column forward at both origins. The corner's
        # first visible row is rejected before the horizontal check.
        visible = {(96 + j, 64 + i): x + j for i in range(48) for j in range(18)
                   if y + i == 0 and x + j >= 0}
        lo, hi = source["visible_x_inclusive"]
        ink = {p for p, col in visible.items() if lo <= col <= hi}
        self.assertEqual(len(ink), source["ordinary_rectangle_store_count"] - c[source["case"]]["store_count"])
        a, b = self.report["probe_x_inclusive"]
        self.assertEqual(ink, points(a, self.report["probe_y"], b - a + 1, 1))
        self.assertEqual(set(visible) - ink, {tuple(self.report["transparent_control_xy"])})
        self.assertEqual(set(visible) & self.rectangles["5"], set(visible))
        self.assertTrue(set(visible).isdisjoint(set().union(*(self.rectangles[k] for k in "1234"))))
        self.assertEqual(c["left"]["store_count"] - source["ordinary_rectangle_store_count"], 16)

    def test_all_42_interleavings(self):
        # Count visible cells by subtracting every later rectangle. The first
        # 12 rows in the right half of s have an additional occupancy cap.
        marker, text = points(16, 64, 21, 48), points(96, 64, 85, 48)
        capped = points(105, 64, 9, 12)
        maxima = Counter()
        groups = Counter()
        for order in permutations("12345TM"):
            if "".join(k for k in order if k.isdigit()) != "12345":
                continue
            def surviving(box, key):
                return box.difference(*(self.rectangles[k] for k in order[order.index(key)+1:] if k.isdigit()))

            after = (order.index("T") > order.index("5"), order.index("M") > order.index("5"))
            groups[after] += 1
            t, m = surviving(text, "T"), surviving(marker, "M")
            self.assertEqual((105, 76) in t, after[0])
            bound = min(2464, len(t - capped) + min(16, len(t & capped))) + min(330, len(m))
            maxima[after] = max(maxima[after], bound)
        self.assertEqual(sum(groups.values()), 42)
        self.assertEqual(sum(n for (late, _), n in groups.items() if late), 7)
        self.assertEqual(len(self.report["compared_to_highlight_only"]), 4)
        for case in self.report["compared_to_highlight_only"]:
            key = case["text_after_fill"], case["marker_after_fill"]
            self.assertEqual(case["different_bytes_bounds"], [2464 if key[0] else 0, maxima[key]])
        self.assertEqual(max(n for (late, _), n in maxima.items() if not late), 990)

    def test_globally_visible_order_differences(self):
        marker, text = points(16, 64, 21, 48), points(96, 64, 85, 48)
        capped = points(105, 64, 9, 12)
        right = self.rectangles["1"] & self.rectangles["4"]
        self.assertEqual(len(right - marker - text), 8)
        overlap = self.rectangles["1"] & self.rectangles["5"]
        visible = len(overlap - marker - text) + max(0, len(overlap & capped) - 16)
        self.assertEqual(visible, 1214)
        self.assertEqual(self.report["both_overlays_last"], {
            "top_inside_overlap_bytes": len(overlap),
            "max_hidden_by_text": len(overlap & (text - capped)) + 16,
            "max_hidden_by_marker": len(overlap & marker),
            "min_remaining_difference_if_top_follows_inside": visible,
        })

    def test_reject_mixed_inputs(self):
        for defect in ("width", "glyph", "corner", "samples", "palette", "probe", "placement"):
            with self.subTest(defect=defect):
                render, raster, clip, order = map(read, ("render", "raster", "clip", "highlight-order"))
                attrs = read("attributes")["bounded_replay"]
                if defect == "width":
                    render["replay"]["icon"]["bitmap_size"][0] = 16
                elif defect == "glyph":
                    attrs["scaled"]["renderer_calls"][1]["args"][3] -= 1
                elif defect == "corner":
                    clip["rectangular_counterexample"]["visible_x_inclusive"][1] += 1
                elif defect == "samples":
                    clip["cases"][-1]["samples_sha256"] = "0" * 64
                elif defect == "palette":
                    attrs["context_template"]["pixel_indices"][2] = 78
                elif defect == "probe":
                    order["probe_x_relative_y_after_steps_1_to_4"][1] = [36, 6]
                else:
                    render["replay"]["refresh_cases"][0]["marker_command"][1] += 1
                with self.assertRaises(ValueError):
                    model.analyze(render, raster, attrs, clip, order)
