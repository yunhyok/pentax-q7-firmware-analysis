"""Compare the two Q7 1.01 fit callers in public records. No firmware input."""

from collections import Counter
import json

if __package__:
    from . import check_af_exit_sites as sources
else:
    import check_af_exit_sites as sources

require = sources.require
FIT, NORMAL, WOBBLE = 0x8037D704, 0x8037D848, 0x8038118C
WORKER, WOBBLE_THREAD = 0x80383DFC, 0x80381C30
E04 = 0x8012DA80
BRANCH = 0x80384FB8


def transfer_target(site, word, kind):
    """Decode direct J/JAL targets. Never resolve register-indirect transfers."""
    require(0 <= word < 2**32, "invalid word")
    op = word >> 26
    if op in (2, 3):
        require(kind == {2: "jump", 3: "call"}[op], "incorrect direct kind")
        return ((site + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
    require(op == 0 and {8: "indirect-jump", 9: "indirect-call"}.get(word & 63) == kind
            and kind is not None, "unsupported transfer")
    return None


def inventory(records):
    """Check the same four inputs as the AF exit survey, including non-AF rows."""
    merged, labels, counts = {}, {}, Counter()
    for key in sources.SOURCES:
        data = records[key]
        require(data["input_sha256"] == sources.INPUT_SHA, "unexpected firmware")
        if key != "deep-evidence":
            require(data["analysis_elf_sha256"] == sources.ELF_SHA, "unexpected ELF")
        seen = set()
        for row in data["functions" if key == "deep-evidence" else "selected_functions"]:
            start = row["address"]
            require(start not in seen and row["candidate_end"] == start + row["size"],
                    "duplicate or inconsistent extent")
            seen.add(start)
            summary = {k: row[k] for k in ("name", "sha256", "candidate_end", "transfers")}
            require(merged.setdefault(start, summary) == summary, "conflicting function records")

    previous_end = 0
    for start, row in sorted(merged.items()):
        end = row["candidate_end"]
        require(previous_end <= start < end, "overlapping or empty extents")
        previous_end = end
        previous = start - 4
        for t in row["transfers"]:
            pc = t["site"]
            require(previous < pc < end and pc % 4 == 0, "invalid transfer site")
            previous = pc
            dest = transfer_target(pc, int(t["word"], 16), t["kind"])
            require(dest == t["target"], "transfer target mismatch")
            names = t["target_names"]
            require(labels.setdefault(dest, names) == names, "inconsistent target names")
            if dest in merged:
                require(merged[dest]["name"] in names, "target name mismatch")
            counts[t["kind"]] += 1
    return merged, labels, dict(sorted(counts.items()))


def windows(rows, length):
    """Require consecutive calls in the transfer list, never crossing a jump."""
    for offset in range(len(rows) - length + 1):
        group = rows[offset:offset + length]
        if all(t["kind"] == "call" for t in group):
            yield tuple(t["target"] for t in group), group[0]["site"], group[-1]["site"]


def longest_matches(rows, labels):
    left, right = [rows[addr]["transfers"] for addr in (NORMAL, WOBBLE)]
    for length in range(min(len(left), len(right)), 0, -1):
        matches = {w for w, _, _ in windows(left, length)} & {w for w, _, _ in windows(right, length)}
        if matches:
            break
    else:
        raise ValueError("no common direct calls")
    hits = {w: [] for w in matches}
    for _, row in sorted(rows.items()):
        for w, start, end in windows(row["transfers"], length):
            if w in hits:
                hits[w].append([row["name"].removeprefix(sources.PREFIX), hex(start), hex(end)])
    return [{"targets": [labels[t][0] for t in w], "occurrences": hits[w]} for w in sorted(hits)]


def evidence_words(data):
    words = {}
    for group in data["evidence"]:
        for item in group["words"]:
            if item["segment"] == "E04":
                pc, word = int(item["va"], 16), int(item["u32le_word"], 16)
                require(pc % 4 == 0 and pc - E04 == int(item["decoded_offset"], 16)
                        and 0 <= word < 2**32, "bad E04 location or word")
                require(words.setdefault(pc, word) == word, "conflicting words")
    return words


def signed_half(word):
    return ((word & 0xFFFF) ^ 0x8000) - 0x8000


def fit_argument(word):
    """Decode only the two argument forms present in the published delay slots."""
    op, rs, rt = word >> 26, (word >> 21) & 31, (word >> 16) & 31
    rd, shift, fn = (word >> 11) & 31, (word >> 6) & 31, word & 63
    if (op, rs, rt, rd, shift, fn) == (0, 9, 0, 4, 0, 33):
        return {"argument": "a0", "role": "sample_count", "from_register": "t1"}
    if (op, rs, rt) == (35, 30, 5):
        return {"argument": "a1", "role": "positions_pointer",
                "load_base": "r30", "byte_offset": signed_half(word)}
    raise ValueError("unknown delay slot")


def worker_branch(words, calls, rows):
    """Resolve the branch itself without assuming values survive omitted words."""
    load, test = words[BRANCH - 12], words[BRANCH]
    require(load >> 26 == 13 and (load >> 21) & 31 == 0 and (load >> 16) & 31 == 25,
            "expected constant definition")
    require(test >> 26 == 4 and (test >> 21) & 31 == 2 and (test >> 16) & 31 == 25,
            "expected v0/t9 comparison")
    taken = BRANCH + 4 + 4 * signed_half(test)
    require(WORKER <= taken < rows[WORKER]["candidate_end"], "branch leaves worker")
    first, last = 0x80384F88, 0x80384FDC
    require(calls[first] == NORMAL and rows[calls[last]]["name"] == sources.PREFIX + "LensCorrect_cm",
            "wrong worker targets")
    return {"normal_call": hex(first), "t9_definition": hex(BRANCH - 12),
            "constant": hex(load & 0xFFFF), "compare_v0_t9": hex(BRANCH),
            "equal": hex(taken), "unequal": hex(BRANCH + 8), "correction_call": hex(last),
            "missing_between_call_and_test": [hex(pc) for pc in range(first + 4, BRANCH, 4)
                                               if pc not in words],
            "branch_delay_slot_recorded": BRANCH + 4 in words}


def analyze(records):
    rows, labels, counts = inventory(records)
    data = records["portability-evidence"]
    words = evidence_words(data)
    calls = {t["site"]: t["target"] for row in rows.values()
             for t in row["transfers"] if t["kind"] == "call"}
    for pc, dest in calls.items():
        if pc in words:
            require(transfer_target(pc, words[pc], "call") == dest, "inconsistent call evidence")
    est = data["af"]["estimator"]
    require(int(est["entry"], 16) == FIT and est["symbol"] == rows[FIT]["name"]
            and est["direct_call_sites"] == [hex(s) for s, t in sorted(calls.items()) if t == FIT],
            "estimator sites differ")
    callers = {}
    for addr in (NORMAL, WOBBLE):
        row = rows[addr]
        name = row["name"].removeprefix(sources.PREFIX)
        transfers = row["transfers"]
        require(all(t["kind"] == "call" for t in transfers), "unexpected indirect or jump")
        (site,) = [t["site"] for t in transfers if t["target"] == FIT]
        require(site in words and site + 4 in words, "missing fit call or slot")
        slot = fit_argument(words[site + 4])
        require((addr == NORMAL and slot["argument"] == "a0")
                or (addr == WOBBLE and slot.get("byte_offset") == 28), "unexpected fit argument")
        callers[name] = {
            "fit_call": hex(site), "delay_slot": hex(site + 4), **slot,
            "calls_at_lower_addresses": sum(t["site"] < site for t in transfers),
            "calls_at_higher_addresses": sum(t["site"] > site for t in transfers),
            "other_named_calls": {hex(t["site"]): labels[t["target"]][0] for t in transfers
                                  if t["target"] != FIT and not labels[t["target"]][0].startswith("__")},
            "incoming_direct_calls_or_jumps_to_extent": sorted(
                hex(t["site"]) for f in rows.values() for t in f["transfers"]
                if t["target"] is not None and addr <= t["target"] < row["candidate_end"]),
        }
    require(words.keys() >= {0x80384F88, 0x80384FDC}, "missing worker evidence")
    return {
        "scope": "Q7 1.01 공개 기록 대조. 주소 순서와 분기 목적지만으로 실제 경로·표본 수·보정식은 미확정.",
        "sources": list(sources.SOURCES), "distinct_functions": len(rows), "transfers": counts,
        "fit_entry": hex(FIT), "callers": callers, "worker_branch": worker_branch(words, calls, rows),
        "longest_common_direct_call_runs": longest_matches(rows, labels),
        "wobble_thread_indirect_sites": [hex(t["site"]) for t in rows[WOBBLE_THREAD]["transfers"]
                                         if t["target"] is None],
    }


if __name__ == "__main__":
    print(json.dumps(analyze(sources.read_sources()), ensure_ascii=False, indent=2))
