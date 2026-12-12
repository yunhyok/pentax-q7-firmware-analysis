"""Cross-check the AF event survey without using its traversal or decoder."""

import json
import unittest

from tools import check_af_exit_sites as af


class ExitSitesTests(unittest.TestCase):
    def setUp(self):
        self.inputs = af.read_sources()

    def test_snapshot_and_closure_from_recorded_targets(self):
        report = af.analyze(self.inputs)
        expected = json.loads((af.DATA / "af-exit-sites.json").read_text(encoding="utf-8"))
        self.assertEqual(report, expected)
        # Take the union by address and use the recorded names and destinations.
        rows = {row["address"]: row for source in self.inputs.values()
                for row in source.get("selected_functions", source.get("functions"))
                if row["name"].startswith("CAutoFocusService_")}
        self.assertEqual(len(rows), 42)
        linked = {0x804114B0}
        while True:
            targets = {t["target"] for addr in linked for t in rows[addr]["transfers"]
                       if t["kind"] == "call" and t["target"] in rows}
            if targets <= linked:
                break
            linked.update(targets)
        self.assertEqual(len(linked), 30)
        transfers = [t for row in rows.values() for t in row["transfers"]]
        self.assertEqual(sum(t["target"] is not None for t in transfers), 765)
        self.assertEqual(sum(t["target"] is None for t in transfers), 17)
        external = {t["target"] for addr in linked for t in rows[addr]["transfers"]
                    if t["target"] not in rows and any(
                        n.startswith("CAutoFocusService_") for n in t["target_names"])}
        self.assertEqual(len(external), 9)
        by_name = {hex(t["site"]): addr in linked for addr, row in rows.items()
                   for t in row["transfers"] if "EventFlag_Set" in t["target_names"]}
        self.assertEqual((len(by_name), sum(by_name.values())), (8, 4))
        self.assertEqual(by_name, {r["set_site"]: r["thread_call_sites"] is not None
                                   for r in report["set_sites"]})

    def test_neighbors_and_wakeup_counterexample(self):
        report = af.analyze(self.inputs)
        pairs = {(r["previous_data_stop"], r["set_site"], r["gap_bytes"])
                 for r in report["set_sites"] if "previous_data_stop" in r}
        self.assertEqual(pairs, {("0x80381e54", "0x80381e64", 16),
                                 ("0x80384330", "0x8038433c", 12)})
        for case in report["prior_modeled_events"].values():
            self.assertLess(int(case["wait_site"], 16), int(case["set_site"], 16))
            self.assertEqual(case["set_then_wait_masks"], ["0x10", "0x08"])

    def test_reject_inconsistent_inputs(self):
        self.inputs["portability-evidence"]["analysis_elf_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "unexpected analysis ELF"):
            af.analyze(self.inputs)
        self.inputs = af.read_sources()
        sub = next(f for f in self.inputs["deep-evidence"]["functions"]
                   if f["address"] == 0x80383DFC)
        sub["transfers"].pop()
        with self.assertRaisesRegex(ValueError, "inconsistent AF records"):
            af.analyze(self.inputs)

    def test_reject_false_target_or_relabeling(self):
        wobble = next(f for f in self.inputs["deep-evidence"]["functions"]
                      if f["address"] == 0x80381C30)
        item = next(t for t in wobble["transfers"] if t["site"] == 0x80381E64)
        item["target"] += 4
        with self.assertRaisesRegex(ValueError, "JAL target mismatch"):
            af.analyze(self.inputs)
        item["target"] -= 4
        item["target_names"] = ["EventFlag_Wait"]
        with self.assertRaisesRegex(ValueError, "wrong target name"):
            af.analyze(self.inputs)

    def test_reject_substitution_of_exit_for_wake(self):
        case = next(c for c in self.inputs["af-completion"]["replay"]["abort_cases"]
                    if c["name"] == "notify-active-sleeping")
        case["events"][0][1] = 8
        with self.assertRaisesRegex(ValueError, "wake/exit"):
            af.analyze(self.inputs)
