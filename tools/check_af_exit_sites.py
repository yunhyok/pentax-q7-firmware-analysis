"""Q7 1.01 AF event calls in public transfer lists. No firmware input."""

from collections import Counter, deque
import json
from pathlib import Path


DATA = Path(__file__).resolve().parents[1] / "analysis"
SOURCES = ("deep-evidence", "portability-evidence", "lens-foundation", "af-completion")
INPUT_SHA = "8a928b574623c28624127501526d8496a98a42eac3d843def6d3b5ceb074ff3b"
ELF_SHA = "a973912dbce5c8e09422c0009892dd47e1d7088e8bd8c9020f2a9c8804149796"
PREFIX = "CAutoFocusService_"
THREAD, DATA_STOP = 0x804114B0, 0x804112CC
SET, WAIT = 0x80125C24, 0x80125BE0
NAMES = {THREAD: PREFIX + "AfMain_Thread", DATA_STOP: "CAFDataServer_AFStop",
         SET: "EventFlag_Set", WAIT: "EventFlag_Wait"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_sources():
    return {name: json.loads((DATA / f"{name}.json").read_text(encoding="utf-8"))
            for name in SOURCES}


def functions(records):
    """Merge identical extents only. File and decoded offsets use different bases."""
    merged, counts = {}, {}
    for key in SOURCES:
        source = records[key]
        require(source["input_sha256"] == INPUT_SHA, "unexpected input")
        if key != "deep-evidence":
            require(source["analysis_elf_sha256"] == ELF_SHA, "unexpected analysis ELF")
        rows = source["functions" if key == "deep-evidence" else "selected_functions"]
        seen = set()
        for row in rows:
            if not row["name"].startswith(PREFIX):
                continue
            addr = row["address"]
            require(addr not in seen and row["candidate_end"] == addr + row["size"],
                    "duplicate or inconsistent extent")
            seen.add(addr)
            summary = {field: row[field] for field in
                       ("address", "candidate_end", "name", "sha256", "transfers")}
            require(merged.setdefault(addr, summary) == summary, "inconsistent AF records")
        counts[key] = len(seen)
    previous_end = 0
    for addr in sorted(merged):
        require(previous_end <= addr, "overlapping AF functions")
        previous_end = merged[addr]["candidate_end"]
    require(merged[THREAD]["name"] == NAMES[THREAD], "wrong thread")
    return merged, counts


def calls(rows):
    """Decode direct JAL targets separately from the published target / symbol."""
    graph = {}
    names = {addr: row["name"] for addr, row in rows.items()} | NAMES
    for addr, row in rows.items():
        graph[addr] = []
        previous = addr - 4
        for item in row["transfers"]:
            site, word = item["site"], int(item["word"], 16)
            require(previous < site < row["candidate_end"] and site % 4 == 0
                    and 0 <= word < 1 << 32, "invalid transfer location or word")
            previous = site
            if word >> 26 == 3:
                target = ((site + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
                require(item["kind"] == "call" and target == item["target"],
                        "JAL target mismatch")
                if target in names:
                    require(names[target] in item["target_names"], "wrong target name")
            else:
                # Only register-indirect transfers remain in these AF records.
                kind = {8: "indirect-jump", 9: "indirect-call"}.get(word & 63)
                require(word >> 26 == 0 and kind and item["kind"] == kind
                        and item["target"] is None, "unsupported transfer")
                target = None
            graph[addr].append((site, target))
    return graph


def thread_paths(graph):
    """Shortest static paths restricted to the AF extents in the four sources."""
    paths, work = {THREAD: []}, deque([THREAD])
    while work:
        addr = work.popleft()
        for site, target in graph[addr]:
            if target in graph and target not in paths:
                paths[target] = paths[addr] + [hex(site)]
                work.append(target)
    return paths


def wake_controls(rows, graph, cases):
    masks = {}
    for name, caller in (("notify-active-sleeping", "StopAF"),
                         ("separate-exit-wait", "WaitAFComplete")):
        addr, = (a for a, row in rows.items() if row["name"] == PREFIX + caller)
        wait, send = graph[addr]
        require(wait[1] == WAIT and send[1] == SET, "unexpected wait/set pair")
        case, = (c for c in cases if c["name"] == name)
        events = case["events"]
        require(case["sleeping"] == case["sequence"] == 1 and len(events) == 2
                and events[0] == ["set", 16] and events[1][:2] == ["wait", 8],
                "wake/exit counterexample changed")
        masks[name] = {
            "caller": caller, "wait_site": hex(wait[0]), "set_site": hex(send[0]),
            "set_then_wait_masks": [f"0x{event[1]:02x}" for event in events],
        }
    return masks


def analyze(records):
    rows, counts = functions(records)
    graph = calls(rows)
    paths = thread_paths(graph)
    sites, indirect = [], 0
    missing = set()
    for addr in sorted(graph):
        row, edges = rows[addr], graph[addr]
        for i, (site, target) in enumerate(edges):
            if target is None:
                indirect += 1
            elif addr in paths and target not in graph:
                if any(n.startswith(PREFIX) for n in row["transfers"][i]["target_names"]):
                    missing.add(target)
            if target != SET:
                continue
            entry = {"function": row["name"].removeprefix(PREFIX), "set_site": hex(site),
                     "thread_call_sites": paths.get(addr)}
            if i and edges[i - 1][1] == DATA_STOP:
                stop = edges[i - 1][0]
                entry.update(previous_data_stop=hex(stop), gap_bytes=site - stop)
            if i + 1 < len(edges) and edges[i + 1][1] in rows:
                if rows[edges[i + 1][1]]["name"] == PREFIX + "StopAF":
                    entry.update(next_stop_af=hex(edges[i + 1][0]))
            sites.append(entry)
    return {
        "scope": "Q7 1.01 공개 기록 네 건의 정적 호출 관계. 주소 순서만 비교했으며 종료 이벤트 발신자는 미확정.",
        "af_rows": counts, "distinct_functions": len(graph),
        "direct_calls": sum(map(len, graph.values())) - indirect,
        "indirect_transfers": indirect,
        "thread_functions_by_depth": dict(sorted(Counter(str(len(p)) for p in paths.values()).items())),
        "unlisted_af_targets_from_thread": len(missing),
        "set_sites": sites,
        "prior_modeled_events": wake_controls(rows, graph, records["af-completion"]["replay"]["abort_cases"]),
    }


if __name__ == "__main__":
    print(json.dumps(analyze(read_sources()), indent=2, ensure_ascii=False))
