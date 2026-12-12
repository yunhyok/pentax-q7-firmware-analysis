"""Independent checks on the public Q7 shutter routing records."""

import json
import struct
import unittest

from tools import check_shutter_routes as routes


class ShutterRoutesTest(unittest.TestCase):
    def setUp(self):
        self.records = routes.read_sources()

    def test_snapshot_and_named_edges(self):
        report = routes.analyze(self.records)
        expected = json.loads((routes.DATA / "shutter-routes.json").read_text(encoding="utf-8"))
        self.assertEqual(report, expected)
        # Compare by symbol from the transfer lists, without decoding the J/JAL words.
        rows = self.records["deep-evidence"]["functions"] + self.records["lens-foundation"]["selected_functions"]
        names = {r["address"]: r["name"] for r in rows}
        wanted = {"LensDataServer_ComSetReleaseShutterOpen", "LensDataServer_ComSetReleaseShutterClose"}
        edges = {(r["name"], hex(t["site"]), t["target_names"][0]) for r in rows
                 for t in r["transfers"] if t["kind"] == "call" and wanted.intersection(t["target_names"])}
        observed = {(caller, t["site"], names[int(t["target"], 16)])
                    for caller, calls in report["selected_transfers"].items()
                    for t in calls if t["kind"] == "call" and names[int(t["target"], 16)] in wanted}
        self.assertEqual(observed, edges)
        self.assertEqual({site for _, site, _ in edges}, {"0x80116a4c", "0x80116a5c", "0x80115e24"})

    def test_release_and_plain_requests(self):
        transfers = routes.analyze(self.records)["selected_transfers"]
        release = transfers["CaptureLensControlService_ReqestReleaseShutterOpen"]
        self.assertEqual([(t["kind"], t["target"]) for t in release],
                         [("jump", "0x80113860"), ("call", "0x80116af8"), ("jump", "0x80113860")])
        for upper, lower in (("ReqestShutterOpen", "Open"), ("RequestShutterClose", "Close")):
            jump, = transfers["CaptureLensControlService_" + upper]
            call, = transfers["LensDataServer_SetReleaseShutter" + lower + "MoveOnly"]
            self.assertEqual((jump["kind"], call["kind"], call["target"]), ("jump", "call", "0x80116af8"))
        self.assertEqual(transfers["CaptureLensControlService_RequestReleaseShutterClose"], [])

    def test_signed_offsets_and_complementary_outcomes(self):
        # Derive destinations in word coordinates, including the non-taken delay slot.
        words = {int(w["va"], 16): bytes.fromhex(w["u32le_word"][2:])
                 for g in self.records["lens-readiness"]["evidence"] for w in g["words"]}
        report = routes.analyze(self.records)
        for row in report["vd_branch_successors"]:
            pc = int(row["site"], 16)
            upper, delta = struct.unpack(">Hh", words[pc])
            self.assertEqual((upper >> 10, (upper >> 5) & 31, upper & 31),
                             (5 if pc == 0x80115D74 else 4, 18, 19))
            for equal, key in ((True, "equal"), (False, "unequal")):
                step = delta if equal == (upper >> 10 == 4) else 1
                destination = 4 * (pc // 4 + 1 + step)
                self.assertEqual(destination, 0x80115D7C if equal else 0x80115ED4)
                self.assertEqual(row[key], hex(destination))

    def test_worker_dispatch_is_not_uniform(self):
        report = routes.analyze(self.records)
        self.assertEqual(report["missing_slot_ids"], [5, 9, 10, 11, 12, 13, 14])
        entries = report["vd_worker_entries"]
        self.assertEqual(entries["2"]["entry"], entries["2"]["call"])
        self.assertEqual(entries["3"], {"entry": "0x80116acc", "call": "0x80116ad0",
                                      "gap_bytes": 4, "entry_word_known": False})

    def test_reject_offset_and_register_changes(self):
        word = next(w for g in self.records["lens-readiness"]["evidence"]
                    for w in g["words"] if w["va"] == "0x80115ecc")
        base = int(word["u32le_word"], 16)
        for mask in (1, 1 << 16, 1 << 26):
            word["u32le_word"] = hex(base ^ mask)
            with self.assertRaisesRegex(ValueError, "VD branches disagree"):
                routes.analyze(self.records)

    def test_reject_duplicate_disagreement_and_jump_as_call(self):
        worker = next(r for r in self.records["af-completion"]["selected_functions"]
                      if r["name"].endswith("_LensComThreadMain"))
        worker["transfers"].pop()
        with self.assertRaisesRegex(ValueError, "conflicting transfer lists"):
            routes.analyze(self.records)
        records = routes.read_sources()
        upper = next(r for r in records["deep-evidence"]["functions"]
                     if r["name"].endswith("_ReqestShutterOpen"))
        upper["transfers"][0]["kind"] = "call"
        with self.assertRaisesRegex(ValueError, "transfer mismatch"):
            routes.analyze(records)

    def test_reject_wrong_firmware(self):
        self.records["lens-routing"]["analysis_elf_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "ELF hash"):
            routes.analyze(self.records)
