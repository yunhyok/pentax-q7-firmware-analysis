"""Q7 1.01. Compare published AF polls and model *independent* cache snapshots."""

from collections import Counter
from hashlib import sha256
import json
from pathlib import Path


DATA = Path(__file__).resolve().parents[1] / "analysis"
ELF = "a973912dbce5c8e09422c0009892dd47e1d7088e8bd8c9020f2a9c8804149796"
PACKAGE = "8a928b574623c28624127501526d8496a98a42eac3d843def6d3b5ceb074ff3b"
HASHES = {
    "lens-readiness": "9516435e4609576717f714d99e8ceeddc97b23fecd57914d680cfcf849025966",
    "lens-foundation": "f8aa128169d5c571c6c5a59a558f25e4c6e1867b12276f68551e456d658a3b72",
    "af-completion": "0f3ea72ba242a88b09a0ea934b3991e12f2a6051fc551355aac5a9ba5ac59534",
}
CASES = dict(S="single-failed-reply", V="vd-sync-failed-reply",
             P="vd-sync-failed-prefix", R="primary-refresh-failed")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sources():
    records = {}
    for name, digest in HASHES.items():
        raw = (DATA / (name + ".json")).read_bytes().replace(b"\r\n", b"\n")
        require(sha256(raw).hexdigest() == digest, "unexpected record " + name)
        doc = json.loads(raw)
        require(doc["input_sha256"] == PACKAGE and
                doc["analysis_elf_sha256"] == doc["replay"]["analysis_elf_sha256"] == ELF,
                "source identity")
        records[name] = doc
    return records


def branch_checks(docs):
    """Decode only the published observations near the state-1 comparison."""
    words = {}
    for name in ("lens-foundation", "af-completion"):
        for group in docs[name]["evidence"]:
            for row in group["words"]:
                pc = int(row["va"], 16)
                if 0x8042E5AC <= pc < 0x8042E71C:
                    require(row["segment"] == "E04" and words.setdefault(pc, row) == row,
                            "callback records disagree")

    def fields(pc):
        w = int(words[pc]["u32le_word"], 16)
        return w >> 26, (w >> 21) & 31, (w >> 16) & 31, (w & 65535)

    require(fields(0x8042E69C) == (0x24, 29, 11, 16), "unsigned stack byte")
    require(fields(0x8042E6AC) == (0x0A, 4, 12, 6), "signed threshold")
    targets = {}
    for pc, registers in ((0x8042E600, (3, 9)), (0x8042E6A0, (11, 3)), (0x8042E6B0, (12, 0))):
        op, rs, rt, imm = fields(pc)
        require(op == 4 and (rs, rt) == registers, "equality branch")
        disp = imm if imm < 32768 else imm - 65536
        targets[hex(pc)] = hex(pc + 4 + 4 * disp)
    return targets


def poll(state, count, motion, bypass=False, *, odd=False):
    """Return next state, start count and completion pulse. No other events."""
    if state == 1:
        start = bool(motion & 1) if odd else motion == 1
        return (2 if start or count >= 6 or bypass else 1), count + 1, 0
    if state == 2 and motion == 0:
        return 0, count, 1
    return state, count, 0


def compare_polls(docs, *, odd=False):
    """Compare transitions, preserving the two harnesses' different output records."""
    base = docs["lens-foundation"]["replay"]["completion_cases"]
    cmd = docs["af-completion"]["replay"]["command_cases"]
    inputs = {1: set(), 2: set()}
    seen = Counter()
    for case in base:
        state, count = case["initial_state"], case["initial_count"]
        for row in case["steps"]:
            if state in inputs:
                inputs[state].add(row["motion"])
            state, count, pulse = poll(state, count, row["motion"],
                                       case["disable_start_wait"], odd=odd)
            require((state, count, pulse) == (row["state"], row["start_poll_count"],
                                             row["af_complete"]), "lens poll")
            require(row["commands"] == ([[0x6003F, 0]] if pulse else []), "lens command")
            seen["foundation"] += 1
    for case in cmd:
        previous = None
        for row in case["steps"]:
            if row["action"] == "poll":
                require(previous is not None and not previous["af_complete"], "poll boundary")
                state, count = previous["motion_check_state"], previous["start_count"]
                if state in inputs:
                    inputs[state].add(row["cached_motion"])
                predicted = poll(state, count, row["cached_motion"], odd=odd)
                require(predicted == (row["motion_check_state"], row["start_count"],
                                      row["af_complete"]), "command poll")
                require(row["notifications"] == ([0x6003F, 0x10060032] if predicted[2] else []),
                        "callback notifications")
                seen["command"] += 1
            # A drive, stop, failure or reset is a new observed boundary, not a poll.
            previous = row
    return {"foundation_cases": len(base), "foundation_polls": seen["foundation"],
            "command_cases": len(cmd), "command_cases_with_polls": sum(
                any(s["action"] == "poll" for s in c["steps"]) for c in cmd),
            "command_polls": seen["command"],
            "motion_by_state": {str(k): sorted(v) for k, v in inputs.items()}}


def survey(values, length):
    """Merge prefixes that have the same model state, counts and time of first zero."""
    # The final symbol only matters for the comparison of complete sequences.
    groups = Counter({(1, 0, None, (0,) * len(values), None, None): 1})
    for i in range(1, length + 1):
        out = Counter()
        for (state, count, first, freq, zero, _), n in groups.items():
            for k, m in enumerate(values):
                s, c, pulse = (state, count, 0) if first else poll(state, count, m)
                totals = list(freq)
                totals[k] += 1
                first_zero = i if zero is None and m == 0 else zero
                out[s, c, i if pulse else first, tuple(totals), first_zero, k] += n
        groups = out
    by_first = Counter()
    outcomes = {}
    for (_, _, first, freq, zero, last), n in groups.items():
        completion = str(first) if first else "none"
        by_first[completion] += n
        outcomes.setdefault((freq, zero, last), set()).add(completion)
    ambiguous = Counter("/".join(sorted(v)) for v in outcomes.values() if len(v) > 1)
    return {"by_first_completion": dict(sorted(by_first.items())),
            "same_first_zero_counts_last": len(outcomes),
            "ambiguous_groups": dict(sorted(ambiguous.items()))}


def first_event(values, *, odd=False):
    state, count = 1, 0
    for i, motion in enumerate(values, 1):
        state, count, pulse = poll(state, count, motion, odd=odd)
        if pulse:
            return i
    return None


def analyze(docs):
    snapshots = {}
    rows = docs["lens-readiness"]["replay"]["cache_cases"]
    require(len(rows) == len(CASES), "cache case count")
    for key, name in CASES.items():
        case, = (r for r in rows if r["case"] == name)
        after = case["after"]
        snapshots[key] = dict(case=name, motion=after["motion"], vd_validity=after["validity"][2])
    motion = {k: v["motion"] for k, v in snapshots.items()}
    require(motion == dict(S=0, V=2, P=3, R=2), "snapshot inputs")
    coverage = compare_polls(docs)
    require(coverage == compare_polls(docs, odd=True), "odd-start control differs")
    examples = {}
    for seq in ("SVVVVVSVV", "SVVVVVVSV", "PS", "VS"):
        values = [motion[k] for k in seq]
        examples[seq] = {"first_completion": first_event(values),
                         "odd_start_control": first_event(values, odd=True)}
    return {
        "scope": "Q7 1.01 공개 기록 대조 및 합성 입력 모델. 연속 통신, 원본 실행, 실기 관측은 미확인.",
        "input_sha256_lf": HASHES, "beq_taken_targets": branch_checks(docs),
        "published_polls_matching_both_start_rules": coverage,
        "independent_snapshots": snapshots,
        "model": "상태 1, 횟수 0에서 시작. 시작 대기 생략과 중간 명령 없음. 계획된 입력열에서 첫 완료 뒤에는 콜백 계산을 멈춤.",
        "first_completion_counts": {
            chars: {str(n): survey([motion[k] for k in chars], n) for n in (7, 8, 9)}
            for chars in ("SV", "SVPR")},
        "examples": examples,
    }


if __name__ == "__main__":
    result = analyze(sources())
    expected = json.loads((DATA / "af-cache-order.json").read_text(encoding="utf-8"))
    require(expected == result, "saved report differs")
    print("Q7 1.01 AF cache order OK")
