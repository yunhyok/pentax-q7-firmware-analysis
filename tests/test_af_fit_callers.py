"""Independent checks of the AF caller report from the same public inputs."""

from collections import Counter
import json
import struct
import unittest

from tools import check_af_fit_callers as af


class FitCallerTests(unittest.TestCase):
    def setUp(self):
        self.data = af.sources.read_sources()
        self.rows = {f["address"]: f for doc in self.data.values()
                     for f in doc.get("functions", doc.get("selected_functions"))}
        self.words = {int(w["va"], 16): w for g in self.data["portability-evidence"]["evidence"]
                      for w in g["words"]}
        self.report = af.analyze(self.data)

    def fields(self, pc):
        bits = format(int(self.words[pc]["u32le_word"], 16), "032b")
        return [int(bits[a:b], 2) for a, b in
                ((0, 6), (6, 11), (11, 16), (16, 21), (21, 26), (26, 32))]

    def test_saved_report_and_direct_references(self):
        saved = af.sources.DATA / "af-fit-callers.json"
        self.assertEqual(self.report, json.loads(saved.read_text(encoding="utf-8")))
        ts = [t for f in self.rows.values() for t in f["transfers"]]
        self.assertEqual(len(self.rows), 390)
        self.assertEqual(Counter(t["kind"] for t in ts),
                         {"call": 2763, "jump": 76, "indirect-call": 105, "indirect-jump": 37})
        for name, expected in (("CalcFocus", [0x80384F88]), ("WobbCalcFocus", [])):
            row, = [f for f in self.rows.values() if f["name"] == "CAutoFocusService_" + name]
            actual = [t["site"] for t in ts if t["target"] in range(row["address"], row["candidate_end"])]
            self.assertEqual(actual, expected)
            self.assertEqual(self.report["callers"][name]["incoming_direct_calls_or_jumps_to_extent"],
                             list(map(hex, expected)))
        self.assertEqual(len(self.report["wobble_thread_indirect_sites"]), 4)

    def test_slot_fields_and_call_positions(self):
        self.assertEqual(self.fields(0x8037DCD0), [0, 9, 0, 4, 0, 33])
        self.assertEqual(self.fields(0x80381498), [35, 30, 5, 0, 0, 28])
        callers = self.report["callers"]
        self.assertEqual(callers["CalcFocus"]["from_register"], "t1")
        self.assertEqual(callers["WobbCalcFocus"]["byte_offset"], 28)
        for name, addr, low, high in (("CalcFocus", 0x8037D848, 19, 20),
                                      ("WobbCalcFocus", 0x8038118C, 22, 5)):
            row = callers[name]
            self.assertEqual((row["calls_at_lower_addresses"], row["calls_at_higher_addresses"]),
                             (low, high))
            ts = self.rows[addr]["transfers"]
            self.assertEqual(len(ts), low + high + 1)
            self.assertEqual(ts[low]["target_names"], ["CAutoFocusService_Approximation"])
            self.assertEqual(ts[low]["site"] + 4, int(row["delay_slot"], 16))
        self.assertEqual(callers["CalcFocus"]["other_named_calls"]["0x8037dcd4"],
                         "DataHelper_IsEnableAfAssistBeam")
        self.assertEqual(callers["WobbCalcFocus"]["other_named_calls"], {})

    def test_worker_branch_and_omissions(self):
        pc = 0x80384FB8
        self.assertEqual(self.fields(pc)[:3], [4, 2, 25])
        self.assertEqual(self.fields(0x80384FAC), [13, 0, 25, 16, 0, 0])
        value = int(self.words[pc]["u32le_word"], 16)
        displacement, = struct.unpack_from("<h", value.to_bytes(4, "little"))
        branch = self.report["worker_branch"]
        self.assertEqual((int(branch["equal"], 16) - pc - 4) // 4, displacement)
        self.assertEqual((branch["equal"], branch["unequal"]), ("0x80384840", "0x80384fc0"))
        missing = [hex(p) for p in range(0x80384F8C, pc, 4) if p not in self.words]
        self.assertEqual(len(missing), 9)
        self.assertEqual(missing[-2:], ["0x80384fb0", "0x80384fb4"])
        self.assertEqual(branch["missing_between_call_and_test"], missing)
        self.assertNotIn(pc + 4, self.words)
        self.assertFalse(branch["branch_delay_slot_recorded"])

    def test_maximal_runs_by_pairwise_symbol_comparison(self):
        # Extend matching starts by name. Do not use the analyzer's target-window sets.
        def names(addr):
            return [t["target_names"][0] if t["kind"] == "call" else None
                    for t in self.rows[addr]["transfers"]]

        left, right = names(0x8037D848), names(0x8038118C)
        matches = set()
        for i in range(len(left)):
            for j in range(len(right)):
                n = 0
                while i + n < len(left) and j + n < len(right) and left[i+n] == right[j+n]:
                    n += 1
                matches.add(tuple(left[i:i+n]))
        self.assertEqual(max(map(len, matches)), 5)
        runs = self.report["longest_common_direct_call_runs"]
        self.assertEqual({tuple(r["targets"]) for r in runs}, {m for m in matches if len(m) == 5})
        self.assertEqual(sorted(len(r["occurrences"]) for r in runs), [2, 5])
        for run in runs:
            hits = []
            for addr, f in sorted(self.rows.items()):
                seq, ts = names(addr), f["transfers"]
                for i in range(len(seq)):
                    if seq[i:i+5] == run["targets"]:
                        hits.append([f["name"].removeprefix("CAutoFocusService_"),
                                     hex(ts[i]["site"]), hex(ts[i+4]["site"])])
            self.assertEqual(run["occurrences"], hits)

    def test_reject_wrong_slot_and_missing_word(self):
        word = self.words[0x80381498]
        word["u32le_word"] = hex(int(word["u32le_word"], 16) + 4)
        with self.assertRaisesRegex(ValueError, "unexpected fit argument"):
            af.analyze(self.data)
        word["va"], word["decoded_offset"] = "0x8038149c", "0x253a1c"
        with self.assertRaisesRegex(ValueError, "missing fit call or slot"):
            af.analyze(self.data)

    def test_reject_inconsistent_branch_and_offset(self):
        self.words[0x80384FB8]["u32le_word"] = "0"
        with self.assertRaisesRegex(ValueError, "comparison"):
            af.analyze(self.data)
        self.words[0x80384FAC]["decoded_offset"] = "0"
        with self.assertRaisesRegex(ValueError, "E04"):
            af.analyze(self.data)

    def test_reject_false_caller_or_changed_input(self):
        self.rows[0x8038118C]["transfers"][0]["target"] = 0x8038118C
        with self.assertRaisesRegex(ValueError, "target mismatch"):
            af.analyze(self.data)
        self.data["portability-evidence"]["analysis_elf_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "unexpected ELF"):
            af.analyze(self.data)
