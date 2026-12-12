"""Q7 1.01 Cross Processing shuffle and slot readback, offline MIPS replay."""

import argparse
from collections import Counter
from hashlib import sha256
from itertools import permutations
import json
import math
from pathlib import Path
import struct

ELF_SHA = "a973912dbce5c8e09422c0009892dd47e1d7088e8bd8c9020f2a9c8804149796"
CREATE, LOOKUP, CURRENT, AS_SHOT = 0x804219C8, 0x804217A8, 0x8040D5C4, 0x8042B538
WORK, RECORD_PTR, RECENT = 0x80C53FAC, 0x80C53FC8, 0x80C53FCC
DICE, TABLES = 0x80445ADD, 0x80445AD0
CLOCK, PRIVATE_STORAGE = 0x800D9AC8, 0x80001DF0
CFG, STATE, SHOT, USER = 0x10000000, 0x10002000, 0x10003000, 0x10009000
SP, STOP = 0x100F0000, 0x100FE000
RGB = tuple(permutations(range(3)))
CODES = (0, 8, 9)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def seeds():
    # Spread inputs across the 32-bit range, then check boundaries, first
    # draw zero (retry) and third draw zero (all five divisibility tests).
    return [(i * 0x9E3779B9) & 0xFFFFFFFF for i in range(256)] + [
        0x80000000, 0xFFFFFFFF, 2088216195, 80477501]


def predict(seed, code):
    """Independent model. Fixed records are identified by address only."""
    check(code in CODES, "not a shuffle input")

    def draw():
        nonlocal seed
        seed = (1103515245 * seed + 12345) & 0xFFFFFFFF
        return seed & 0x7FFFFFFF

    def pair():
        u = draw()
        while u == 0:
            u = draw()
        radius = math.sqrt(-2 * math.log(u / 2147483647))
        angle = (draw() / 2147483647) * 6.2831853076
        return tuple(abs(int(radius * f(angle) * 1000)) for f in (math.sin, math.cos))

    dice = pair()[1] % 6
    choice = draw()
    for n in range(8, 13):
        if choice % n == 0:
            bank = 0x804DBCF0 if code == 9 else 0x804DBD7C
            return bank - 28 * (n - 8), dice, None, seed

    mode = pair()[0] % 6
    saturation = pair()[0] % 8
    hue = pair()[0] % 9
    key = pair()[1] % 5 + 4
    contrast = pair()[0] % 9
    sharpness = pair()[0] % 5
    row = (mode, saturation, contrast, sharpness, key, hue, *RGB[dice])
    return WORK, dice, row, seed


def replay(elf, *, inputs=None, observe=None):
    """Optionally record (seed, code, raw selector, record address) on a custom sample."""
    inputs = seeds() if inputs is None else list(inputs)
    check(sha256(elf).hexdigest() == ELF_SHA, "expected Q7 1.01 main-expanded.elf")
    import unicorn as u
    from unicorn import mips_const as reg

    cpu = u.Uc(u.UC_ARCH_MIPS, u.UC_MODE_MIPS32 | u.UC_MODE_LITTLE_ENDIAN)
    cpu.mem_map(0, 0xD00000)
    cpu.mem_map(CFG, 0x100000)
    cpu.reg_write(reg.UC_MIPS_REG_GP, 0x80135800)
    for i in range(8):
        _, offset, va, _, size = struct.unpack_from("<5I", elf, 52 + i * 32)
        if 0x80000000 <= va < 0x80D00000:
            cpu.mem_write(va & 0x1FFFFFFF, elf[offset:offset + size])

    calls = []

    def hook(uc, pc, size, data):
        if pc in (0x8042B6F0, 0x8042B5D0):
            uc.emu_stop()
            return
        if pc == CREATE:
            calls.append(uc.reg_read(reg.UC_MIPS_REG_A0))
            return
        # Use a single thread's synthetic counter and rand state storage.
        uc.reg_write(reg.UC_MIPS_REG_V0, seed if pc == CLOCK else STATE)
        uc.reg_write(reg.UC_MIPS_REG_PC, uc.reg_read(reg.UC_MIPS_REG_RA))

    for pc in (CLOCK, PRIVATE_STORAGE, CREATE, 0x8042B6F0, 0x8042B5D0):
        cpu.hook_add(u.UC_HOOK_CODE, hook, begin=pc, end=pc)

    selectors = []
    if observe is not None:
        # At each bank's first divisibility test the original rand result is in v0.
        def capture(uc, pc, size, data):
            selectors.append(uc.reg_read(reg.UC_MIPS_REG_V0))

        for pc in (0x80421C8C, 0x80421E08):
            cpu.hook_add(u.UC_HOOK_CODE, capture, begin=pc, end=pc)

    def call(pc, *args, end=STOP):
        calls.clear()
        cpu.reg_write(reg.UC_MIPS_REG_SP, SP)
        cpu.reg_write(reg.UC_MIPS_REG_RA, STOP)
        for i, value in enumerate(args):
            cpu.reg_write(reg.UC_MIPS_REG_A0 + i, value)
        cpu.emu_start(pc, STOP, count=500000)
        check(cpu.reg_read(reg.UC_MIPS_REG_PC) == end, f"stop at {end:#x}")
        if end == STOP:
            check(cpu.reg_read(reg.UC_MIPS_REG_SP) == SP, "stack")

    def read(va, fmt):
        return struct.unpack(fmt, cpu.mem_read(va & 0x1FFFFFFF, struct.calcsize(fmt)))

    def selected():
        ptr, = read(RECORD_PTR, "<I")
        row = read(ptr, "<6B10x3I")
        check(read(CFG + 0x34, "<6B10x3I") == row, "active parameters")
        call(LOOKUP, STATE + 4, STATE + 8, STATE + 12)
        check(read(STATE + 4, "<3I") == tuple(tables[j] for j in row[6:]), "tone pointers")
        return ptr, row

    tables = read(TABLES, "<3I")
    digest = sha256()
    counts = {str(c): Counter() for c in CODES}
    orders = Counter()
    for seed in inputs:
        for code in CODES:
            expected, dice, generated, state = predict(seed, code)
            cpu.mem_write(CFG, b"\xff" * 0x60)
            cpu.mem_write(SHOT + 0x1860, bytes(32))
            selectors.clear()
            call(CREATE, code, CFG, SHOT, 1)
            ptr, row = selected()
            if observe is not None:
                check(len(selectors) == 1, "one raw selector per shuffle")
                observe(seed, code, selectors[0], ptr)
            check(ptr == expected and read(DICE, "B") == (dice,), "shuffle selection")
            check(read(STATE, "<I") == (state,), "PRNG state")
            if generated is not None:
                check(row == generated, "generated record")
                orders["".join(map(str, row[6:]))] += 1
            packed = (row[0], row[1], row[5], row[4], row[2], row[3], 0, *row[6:])
            check(read(SHOT + 0x1860, "<6I4B") == read(RECENT, "<6I4B") == packed, "snapshot")
            counts[str(code)][hex(ptr)] += 1
            digest.update(struct.pack("<IBII10B", seed, code, ptr, state, dice, *row))
    check(len(orders) == 6 and all(len(c) == 6 for c in counts.values()), "branch coverage")

    # The harness copies three generated shots into synthetic user slots.
    # Keep the fourth as the shot input and a fifth in the recent buffer.
    records = {}
    for code, seed in enumerate((0, 4, 9, 10), 4):
        call(CREATE, 0, CFG, SHOT, 1)
        records[code] = selected()[1]
        if code < 7:
            cpu.mem_write(USER + 0xC2 + (code - 4) * 16, bytes(read(SHOT + 0x1860, "<6I4B")))
    check(len(set(records.values())) == 4, "distinct inputs")
    snapshot = bytes(cpu.mem_read(SHOT + 0x1860, 32))
    seed = 11
    call(CREATE, 0, CFG, SHOT, 1)
    recent = selected()[1]
    check(recent not in records.values(), "recent control")
    cpu.mem_write(SHOT + 0x1860, snapshot)

    def prepare(code, context):
        cpu.mem_write(CFG, bytes(0x300))
        cpu.mem_write(USER + 0xA4, b"\x09")
        cpu.mem_write(USER + 0x17E, bytes([code if code != 7 else 0]))
        cpu.mem_write(CFG + 0x22C, bytes([int(code == 7)]))
        cpu.mem_write(CFG + 0x218, struct.pack("<I", context))
        call(CURRENT, CFG, SHOT, USER)
        check(read(CFG + 0x40, "B") == (code,), "parameter selector")

    for code in records:
        for context in (0, 8):
            prepare(code, context)
            # Stop at the first instruction after CreateImageId returns.
            call(AS_SHOT, CFG, 0, end=0x8042B6F0)
            check(calls == [7 if context == 8 else code], "as-shot dispatch")
            check(selected()[1] == (recent if context == 8 else records[code]), "readback")

    for code, gate in ((0, 0), (4, 2)):
        prepare(code, 0)
        cpu.mem_write(CFG + 0x1EC, struct.pack("<I", gate))
        call(AS_SHOT, CFG, 0, end=0x8042B5D0)
        check(not calls, "disabled as-shot path")

    return {"elf_sha256": ELF_SHA, "seeds_per_code": len(inputs),
            "shuffle_cases": len(inputs) * len(CODES), "record_counts": counts,
            "generated_rgb_orders": dict(sorted(orders.items())), "shuffle_sha256": digest.hexdigest(),
            "user_slots": [4, 5, 6], "shot_code": 7, "recent_context": 8,
            "readback_cases": 8, "disabled_controls": 2,
            "scope": "Synthetic counter, private storage and user slots. As-shot prefix only. "
                     "No UI, persistence, real seed distribution, ISP or JPEG."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    data = replay(args.elf.read_bytes())
    if args.compare:
        check(data == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(json.dumps(data, indent=2))
