"""Cross-check the Q7 1.01 AdobeRGB model using only public counts and hashes."""

from hashlib import sha256
import json
from pathlib import Path
import unittest

from tools import check_colorspace_adobergb as model


def read(name):
    p = Path(__file__).resolve().parents[1] / "analysis" / f"colorspace-{name}.json"
    return json.loads(p.read_text(encoding="utf-8"))


class AdobeRGBTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = read("adobergb")
        cls.widths = [g["width"] for g in read("glyph")["bounded_replay"]["cases"][1]["glyphs"][1:]]
        cls.small = [3 * w // 4 for w in cls.widths]
        cls.inks = [g["changed_bytes"] for g in read("glyph")["bounded_replay"]["cases"][1]["glyphs"][1:]]
        cls.rgb = read("palette")["RGB_letters"]

    def test_saved_and_staged(self):
        self.assertEqual(model.result(), self.report)
        frames = read("render")["replay"]["refresh_cases"]
        for name, y in (("sRGB", 64), ("AdobeRGB", 112)):
            digests = [t["staged_sha256"] for f in frames for t in f["text"] if t["xy"] == [96, y]]
            transformed = "".join(chr(ord(c) - 31) for c in name)
            self.assertEqual(digests, [sha256(transformed.encode("utf-16le")).hexdigest()] * 4)
            other_case = "".join(chr(ord(c) - 31) for c in name.swapcase())
            for wrong in (name.encode("utf-16le"), transformed.encode("utf-16be"),
                          other_case.encode("utf-16le")):
                self.assertNotIn(sha256(wrong).hexdigest(), digests)

    def test_prefix_and_fill(self):
        region = self.report["interior"]
        self.assertEqual(region["x_inclusive"], [96, 507])
        self.assertEqual(region["y_inclusive"], [116, 155])
        steps = read("raster")["replay"]["cases"][1]["steps"]
        x, y, w, h, color, _ = steps[-1]["command"]
        self.assertEqual((color, region["different_if_fill_last"]), (78, 0))
        self.assertTrue(set(range(116, 156)) <= set(range(y, y+h)))
        self.assertTrue(set(range(96, 508)) <= set(range(x, x+w)))
        for mode, widths in (("default", self.widths), ("scaled", self.small)):
            advances = {k if mode == "default" else 3*k//4 for k in range(1, 65)}
            starts = {96}
            for _ in range(5):
                starts = {p + a for p in starts for a in advances}
            last = {p + sum(widths) - 1 for p in starts}
            self.assertEqual(max(last), self.report[mode]["rightmost_x_upper_bound"])
            self.assertTrue(last <= set(range(96, 508)))

    def test_aggregate_limits(self):
        # Independent allocation: distribute the scaled total among letters,
        # bounded by selected slots and by the original ink left after omissions.
        self.assertEqual(self.report["interior"]["sufficient_rows"], 18)
        for rows in (17, 18, 40):
            possible = {0: 0}
            base = 0
            for w, d, ink in zip(self.widths, self.small, self.inks, strict=True):
                base += ink - min(ink, (48-rows)*w)
                lo, hi = max(0, ink - (w-d)*48), min(ink, d*48)
                costs = {}
                for kept in range(lo, hi+1):
                    needed = kept - min(kept, (48-rows)*d)
                    for n, old in possible.items():
                        costs[n+kept] = min(old + needed, costs.get(n+kept, 10_000))
                possible = costs
            small = possible[sum(self.rgb["after"])]
            for mode, lower in (("default", base), ("scaled", small)):
                self.assertEqual(self.report[mode]["min_different_if_text_last"][str(rows)], lower)

    def test_17_row_counterexample_counts_only(self):
        # Feasible totals, not a reconstruction of glyph pixels or frame hashes.
        kept = [(348, 292), (348, 411), (348, 292)]
        removed = [(145, 113), (145, 46), (145, 150)]
        self.assertEqual(list(map(sum, zip(*kept))), self.rgb["after"])
        self.assertEqual(list(map(sum, zip(*removed))), self.rgb["omitted"])
        self.assertEqual([sum(a+b) for a, b in zip(kept, removed)], self.inks)
        for w, d, a, b in zip(self.widths, self.small, kept, removed, strict=True):
            self.assertLessEqual(sum(a), 31*d)
            self.assertLessEqual(sum(b), 48*(w-d))
        self.assertEqual(sum(max(0, sum(a)-30*d) for a, d in zip(kept, self.small)), 29)

    def test_mixed_evidence_rejected(self):
        for defect in ("locale", "position", "digest", "height", "fill", "marker", "elf", "scale"):
            with self.subTest(defect=defect):
                render, raster, clip = map(read, ("render", "raster", "clip"))
                attrs, glyph = (read(k)["bounded_replay"] for k in ("attributes", "glyph"))
                label = next(v for v in render["labels"] if v["role"] == "AdobeRGB option")
                frame = render["replay"]["refresh_cases"][-1]
                line = next(t for t in frame["text"] if t["xy"] == [96, 112])
                if defect == "locale":
                    label["descriptors"][1]["locale"] = 0
                elif defect == "position":
                    line["xy"][0] += 1
                elif defect == "digest":
                    line["staged_sha256"] = "0" * 64
                elif defect == "height":
                    glyph["context"]["font_cell"][1] -= 1
                elif defect == "fill":
                    raster["replay"]["cases"][1]["steps"][-1]["command"][4] = 2
                elif defect == "marker":
                    frame["marker_command"][1] = 96
                elif defect == "elf":
                    render["analysis_elf_sha256"] = "0" * 64
                else:
                    attrs["scaled"]["renderer_calls"][-1]["args"][7] -= 1
                with self.assertRaises(ValueError):
                    model.analyze(render, raster, glyph, attrs, clip)
