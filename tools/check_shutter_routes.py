"""PENTAX Q7 1.01. Reconcile published shutter transfers and two VD branches."""

from collections import Counter
import json
from pathlib import Path


DATA = Path(__file__).resolve().parents[1] / "analysis"
SOURCES = ("deep-evidence", "threadx-shutter-transfers", "lens-foundation",
           "lens-readiness", "af-completion", "lens-routing")
INPUT = "8a928b574623c28624127501526d8496a98a42eac3d843def6d3b5ceb074ff3b"
ELF = "a973912dbce5c8e09422c0009892dd47e1d7088e8bd8c9020f2a9c8804149796"
WORKER, VD, VD_AF = 0x80116980, 0x80115C8C, 0x80114700
OPEN, CLOSE, SEND = 0x801139F4, 0x80113A40, 0x80116AF8
# The four upper requests, lower setters, communication helpers and queue boundary.
SELECTED = {WORKER, VD, VD_AF, OPEN, CLOSE, SEND, 0x80125D0C, 0x80111214,
         0x8042DF7C, 0x8042DF90, 0x8042E1A4, 0x8042E1AC,
         0x801137FC, 0x80113860, 0x801138C4, 0x8011395C}


def read_sources():
    return {s: json.loads((DATA / f"{s}.json").read_text(encoding="utf-8"))
            for s in SOURCES}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def functions(records):
    rows, copies = {}, Counter()
    for key in SOURCES:
        source = records[key]
        require(source["input_sha256"] == INPUT, "input hash")
        if key not in SOURCES[:2]:
            require(source["analysis_elf_sha256"] == ELF, "ELF hash")
        if key == "lens-routing":
            continue  # This source provides dispatch evidence, not transfer lists.
        seen = set()
        for row in source.get("functions", source.get("selected_functions")):
            addr = row["address"]
            if addr not in SELECTED:
                continue
            require(addr not in seen and addr + row["size"] == row["candidate_end"],
                    "duplicate or invalid extent")
            seen.add(addr)
            require(rows.setdefault(addr, row) == row, "conflicting transfer lists")
            copies[addr] += 1
    require(rows.keys() == SELECTED, "missing function")
    return rows, copies


def transfers(rows):
    """Decode direct JAL and J separately. Do not infer queue deliveries."""
    graph = {}
    for addr, row in rows.items():
        graph[addr] = []
        last = addr - 4
        for t in row["transfers"]:
            site, word = t["site"], int(t["word"], 16)
            require(last < site < row["candidate_end"] and site % 4 == 0
                    and 0 <= word < 2**32, "transfer coordinates")
            last = site
            if word >> 26 in (2, 3):
                kind = "jump" if word >> 26 == 2 else "call"
                dest = ((site + 4) & 0xF0000000) | ((word & 0x3FFFFFF) << 2)
                if dest in rows:
                    require(rows[dest]["name"] in t["target_names"], "target name")
            else:
                require(word >> 26 == 0 and word & 63 == 8, "unexpected transfer")
                kind, dest = "indirect-jump", None
            require((kind, dest) == (t["kind"], t["target"]), "transfer mismatch")
            graph[addr].append((site, kind, dest))
    return graph


def evidence(records):
    queue = records["lens-routing"]["queue"]
    groups = [g for key in ("lens-foundation", "lens-readiness", "af-completion")
              for g in records[key]["evidence"]]
    groups.extend(queue["evidence"])
    for mode in queue["modes"]:
        groups.extend(mode["evidence"])
    words = {}
    for group in groups:
        for w in group["words"]:
            pc, word = int(w["va"], 16), int(w["u32le_word"], 16)
            require(words.setdefault(pc, word) == word, "conflicting evidence")
    return words


def decode_branch(pc, word):
    """Local successors after the delay slot, assuming normal completion."""
    opcode, offset = word >> 26, word & 0xFFFF
    require(opcode in (4, 5), "expected BEQ or BNE")
    if offset >= 0x8000:
        offset -= 0x10000
    taken, fall = pc + 4 + 4 * offset, pc + 8
    eq, ne = (taken, fall) if opcode == 4 else (fall, taken)
    return {"site": hex(pc), "branch": "BEQ" if opcode == 4 else "BNE",
            "registers": [(word >> 21) & 31, (word >> 16) & 31],
            "equal": hex(eq), "unequal": hex(ne)}


def analyze(records):
    rows, copies = functions(records)
    graph, words = transfers(rows), evidence(records)
    for row in rows.values():
        for t in row["transfers"]:
            if t["site"] in words:
                require(words[t["site"]] == int(t["word"], 16), "call word mismatch")

    queue = records["lens-routing"]["queue"]
    base = int(queue["table_base"], 16)
    require(base == 0x8011F0A8 and queue["allowed_nonzero_id_range"] == [1, 17],
            "unexpected dispatch table")
    slots = {i: words[base + 4*i] for i in range(1, 18) if base + 4*i in words}
    require(all(WORKER <= v < rows[WORKER]["candidate_end"] and v % 4 == 0
                for v in slots.values()), "invalid worker entry")
    vd_entries = {}
    for i, func in ((2, VD_AF), (3, VD)):
        site, = [s for s, kind, dest in graph[WORKER] if kind == "call" and dest == func]
        require(site in words and site - slots[i] in (0, 4), "VD dispatch entry")
        vd_entries[str(i)] = {"entry": hex(slots[i]), "call": hex(site),
                              "gap_bytes": site - slots[i], "entry_word_known": slots[i] in words}

    branches = [decode_branch(pc, words[pc]) for pc in (0x80115D74, 0x80115ECC)]
    first, second = branches
    require(all(first[k] == second[k] for k in ("registers", "equal", "unequal")),
            "VD branches disagree")
    close_site, = [s for s, k, d in graph[VD] if k == "call" and d == CLOSE]
    require(VD <= int(first["equal"], 16) < close_site < int(first["unequal"], 16)
            < rows[VD]["candidate_end"], "close outside VD interval")

    # Keep only transfers within the selected group, plus its queue endpoint.
    selected = {}
    for addr in sorted(rows):
        if addr == 0x80111214:  # local communication boundary
            continue
        name = rows[addr]["name"]
        selected[name] = [{"site": hex(s), "kind": k, "target": hex(d)}
                          for s, k, d in graph[addr] if d in rows or d == 0x800D7C04]
    return {
        "scope": "Q7 1.01 공개 자료의 정적 전송 관계. 큐 전달, 분기 실행, 셔터 동작은 미확인.",
        "function_count": len(rows),
        "copies_worker_vd_vd_af": [copies[i] for i in (WORKER, VD, VD_AF)],
        "transfer_counts": dict(Counter(k for events in graph.values() for _, k, _ in events)),
        "recorded_slot_ids": sorted(slots),
        "missing_slot_ids": sorted(set(range(1, 18)) - slots.keys()),
        "vd_worker_entries": vd_entries,
        "vd_branch_successors": branches,
        "selected_transfers": selected,
    }


if __name__ == "__main__":
    print(json.dumps(analyze(read_sources()), ensure_ascii=False, indent=2))
