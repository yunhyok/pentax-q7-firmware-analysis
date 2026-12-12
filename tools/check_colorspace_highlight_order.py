"""Test what the Q7 1.01 public highlight frames reveal about rectangle order."""

from collections import Counter
from hashlib import sha256
from itertools import permutations
import json
from pathlib import Path


DATA = Path(__file__).resolve().parents[1] / "analysis"
PINS = {
    "render": "80a0ef0e4ef262cd70a56efe6ffb2c82e20553b56ebf93b44945478b2a667117",
    "raster": "46981c50fe8078c8b40d8062b98aca4b0e8e556eb7032dde044e468077bec79b",
}
STRIDE, HEIGHT, FILL = 736, 176, 165
SIZE = STRIDE * HEIGHT
# Coordinates relative to the top of the selected row, after steps 1 through 4.
PROBES = [(716, 4), (0, 6), (0, 44), (716, 4)]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_record(name):
    raw = (DATA / f"colorspace-{name}.json").read_bytes().replace(b"\r\n", b"\n")
    require(sha256(raw).hexdigest() == PINS[name], f"changed {name} record")
    return json.loads(raw)


def draw(commands, order):
    """Return the complete indexed buffer after each opaque rectangle."""
    frame = bytearray([FILL]) * SIZE
    snapshots = []
    for i in order:
        x, y, w, h, index, style = commands[i]
        require(style == 0 and index != FILL and 0 <= x < x + w <= STRIDE
                and 0 <= y < y + h <= HEIGHT, "unsupported rectangle")
        for row in range(y, y + h):
            start = row * STRIDE + x
            frame[start:start + w] = bytes([index]) * w
        snapshots.append(bytes(frame))
    return snapshots


def check_case(steps, refreshes):
    commands = [s["command"] for s in steps]
    require(len(steps) == 5 and len(refreshes) == 2 and
            all(r["frame_commands"] == commands for r in refreshes), "refresh mismatch")
    reference = draw(commands, range(5))
    counts = []
    for step, frame in zip(steps, reference, strict=True):
        counts.append(SIZE - frame.count(FILL))
        require(counts[-1] == step["changed_bytes"]
                and sha256(frame).hexdigest() == step["frame_sha256"], "recorded frame mismatch")
        require(step["branch"] in ("halfword", "gdi") and step["cache_requests"] ==
                ([[0x22000000, SIZE]] if step["branch"] == "gdi" else []), "cache request mismatch")

    fixed = [i for i, step in enumerate(steps) if step["cache_requests"]]
    top = commands[0][1]
    probes = [(top + y) * STRIDE + x for x, y in PROBES]
    observed = [reference[i][p] for i, p in enumerate(probes)]
    final_frames = Counter()
    fixed_matches, moving_matches, probe_matches = [], [], []
    targets = [counts[i] for i in fixed]
    single_matches = [0] * len(fixed)
    first_two_matches = []
    schedule_matches = 0
    for order in permutations(range(5)):
        frames = draw(commands, order)
        code = "".join(str(i + 1) for i in order)
        final_frames[frames[-1]] += 1
        if all(frames[i] == reference[i] for i in fixed):
            fixed_matches.append(code)
        # Carry each recorded command's request flag along with it. Compare
        # counts after return, never the contents or timing of a cache call.
        moving = [i for i, command in enumerate(order) if command in fixed]
        schedule_matches += moving == fixed
        sampled = [SIZE - frames[i].count(FILL) for i in moving]
        for i, value in enumerate(sampled):
            single_matches[i] += value == targets[i]
        if sampled[:2] == targets[:2]:
            first_two_matches.append(code)
        if sampled == targets:
            moving_matches.append(code)
        if [frames[i][p] for i, p in enumerate(probes)] == observed:
            probe_matches.append(code)

    # Each adjacent swap leaves every checkpoint except the intervening one intact.
    witnesses = []
    for i in range(4):
        order = list(range(5))
        order[i], order[i + 1] = order[i + 1], order[i]
        frames = draw(commands, order)
        require([j for j in range(5) if frames[j] != reference[j]] == [i], "swap witness")
        witnesses.append("".join(str(j + 1) for j in order))

    def distance(frame):
        return sum(a != b for a, b in zip(frame, reference[-1], strict=True))

    return {
        "row_y": top,
        "refreshes_checked": len(refreshes),
        "verified_frame_hashes": len(reference),
        "changed_bytes": counts,
        "orders": final_frames.total(),
        "final_frames": sorted([distance(frame), n] for frame, n in final_frames.items()),
        "request_steps": [i + 1 for i in fixed],
        "matches_request_steps_alone": schedule_matches,
        "matches_frames_at_fixed_steps": fixed_matches,
        "matches_each_request_count_in_isolation": single_matches,
        "matches_first_two_request_counts": first_two_matches,
        "matches_counts_following_requests": moving_matches,
        "probe_values": observed,
        "matches_four_probes": probe_matches,
        "swaps_hidden_if_step_omitted": witnesses,
    }


def analyze(render, raster):
    require(render["input_sha256"] == raster["input_sha256"]
            and render["analysis_elf_sha256"] == raster["analysis_elf_sha256"]
            == render["replay"]["analysis_elf_sha256"] == raster["replay"]["analysis_elf_sha256"],
            "inconsistent firmware or ELF")
    require(raster["replay"]["buffer"] == {"stride": STRIDE, "height": HEIGHT, "fill": FILL},
            "incompatible buffer")
    refreshes = render["replay"]["refresh_cases"]
    require(len(refreshes) == 4, "refresh count")
    result = {
        "scope": "Q7 1.01 public records and opaque rectangle permutations only. No new native run, cache data or LCD.",
        "source_commit": "5f112334991f4b4bd5f6e954180159f6ec2915e9",
        "order_digits": ["top", "left", "bottom", "right", "inside"],
        "final_frames_fields": ["different_bytes_from_reference", "orders"],
        "probe_x_relative_y_after_steps_1_to_4": [list(p) for p in PROBES],
    }
    for setting, name in enumerate(("srgb-highlight", "adobergb-highlight")):
        case, = [c for c in raster["replay"]["cases"] if c["name"] == name]
        result[name] = check_case(case["steps"], [r for r in refreshes if r["setting"] == setting])
    return result


def result():
    return analyze(read_record("render"), read_record("raster"))


if __name__ == "__main__":
    print(json.dumps(result(), indent=2))
