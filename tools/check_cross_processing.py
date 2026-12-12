"""Q7 1.01: replay preset selection, gamma setup and 3D grid generation on MIPS."""

import argparse
import hashlib
import itertools
import json
from pathlib import Path
import struct


E04_SHA = "e7d06ec99f6e95025721b62d42f39845a2f2277991f4dfcabc3e3f930ff5bd5b"
BASE = 0x8012DA80
CREATE, LOOKUP, CROSS, SETUP, GRID = 0x804219C8, 0x804217A8, 0x8041E19C, 0x8041E27C, 0x8041C7DC
RECORD_PTR, TABLE_PTRS = 0x80C53FC8, 0x80445AD0
PRESETS = {1: (0, 1, 2), 2: (2, 1, 0), 3: (2, 0, 1)}
SP, STOP = 0x100F0000, 0x100FE000
CFG, DESC, MATRICES, OUTPUT = 0x10000000, 0x10002000, 0x10004000, 0x10006000
A, B, C, D, RAMP = (0x10010000 + n * 0x3000 for n in range(5))
U16 = struct.Struct("<4096H")


def check(ok, label):
    if not ok:
        raise ValueError(label)


def compose(tables, ids, a, b, c):
    # The first word selects the input for the entire channel, independently.
    sources = (a, a if b[0] == 65535 else b, a if c[0] == 65535 else c)
    return tuple(tuple(tables[i][x] for x in values) for i, values in zip(ids, sources))


def replay(image):
    check(hashlib.sha256(image).hexdigest() == E04_SHA, "expected Q7 1.01 decoded E04.bin")
    import unicorn as u
    from unicorn import mips_const as reg

    cpu = u.Uc(u.UC_ARCH_MIPS, u.UC_MODE_MIPS32 | u.UC_MODE_LITTLE_ENDIAN)
    cpu.mem_map(0, 0xD00000)  # physical backing of kseg0
    cpu.mem_write(BASE & 0x1FFFFFFF, image)
    cpu.mem_map(CFG, 0x100000)
    trace = []

    def service(uc, pc, size, data):
        trace.append(pc)
        uc.reg_write(reg.UC_MIPS_REG_V0, 0)
        uc.reg_write(reg.UC_MIPS_REG_PC, uc.reg_read(reg.UC_MIPS_REG_RA))

    for pc in (0x800D9AC8, 0x80B0106C):  # counter and srand only
        cpu.hook_add(u.UC_HOOK_CODE, service, begin=pc, end=pc)
    for pc in (CROSS, LOOKUP):
        cpu.hook_add(u.UC_HOOK_CODE, lambda uc, addr, size, data: trace.append(addr), begin=pc, end=pc)

    def call(pc, *args):
        trace.clear()
        cpu.reg_write(reg.UC_MIPS_REG_SP, SP)
        cpu.reg_write(reg.UC_MIPS_REG_RA, STOP)
        for n, value in enumerate(args):
            if n < 4:
                cpu.reg_write(reg.UC_MIPS_REG_A0 + n, value)
            else:
                cpu.mem_write(SP + 4 * n, struct.pack("<I", value))
        cpu.emu_start(pc, STOP, count=3000000)
        check(cpu.reg_read(reg.UC_MIPS_REG_PC) == STOP and cpu.reg_read(reg.UC_MIPS_REG_SP) == SP,
              f"return or stack at {pc:#x}")

    def read(va, fmt):
        return struct.unpack(fmt, cpu.mem_read(va & 0x1FFFFFFF, struct.calcsize(fmt)))

    def abc():
        return tuple(U16.unpack(cpu.mem_read(x, U16.size)) for x in (A, B, C))

    def grid(a, b, c):
        cpu.mem_write(OUTPUT, bytes([0xA5]) * 0x19C0)
        call(GRID, CFG, 0, OUTPUT, MATRICES, a, b, c, D)
        return read(OUTPUT + 0x18, "<2187H")

    ptrs = struct.unpack_from("<3I", image, TABLE_PTRS - BASE)
    tables = [U16.unpack_from(image, p - BASE) for p in ptrs]
    stats = [{"address": hex(p), "peak": max(t), "last": t[-1],
              "descending_steps": sum(x > y for x, y in zip(t, t[1:]))}
             for p, t in zip(ptrs, tables)]
    ramp = tuple(range(4096))
    cpu.mem_write(RAMP, U16.pack(*ramp))
    cpu.mem_write(MATRICES, struct.pack("<9h", 256, 0, 0, 0, 256, 0, 0, 0, 256) * 6)
    cpu.mem_write(CFG + 0x34, bytes([9, 4, 4, 4, 4, 4]))
    for off in (0x164, 0x174):
        cpu.mem_write(CFG + off, struct.pack("<I", 0x2000))
    cpu.mem_write(CFG + 0x40, b"\xff")
    call(SETUP, CFG, 0, DESC, A, B, C, D)
    common, blank_b, blank_c = abc()
    check(not trace and blank_b[0] == blank_c[0] == 65535, "disabled gate")
    basic = bytes(cpu.mem_read(D, U16.size))
    indices = grid(RAMP, RAMP, RAMP)
    check(min(indices) == 0 and max(indices) == 4095, "identity grid domain")
    rows = []
    digest = hashlib.sha256()
    cases = 0
    for preset, ids in PRESETS.items():
        call(CREATE, preset, CFG, 0, 0)
        record, = read(RECORD_PTR, "<I")
        check(trace == [0x800D9AC8, 0x80B0106C] and read(record + 16, "<3I") == ids, "preset")
        cpu.mem_write(CFG + 0x40, bytes([preset]))
        call(SETUP, CFG, 0, DESC, A, B, C, D)
        check(trace == [CROSS, LOOKUP], "setup calls")
        expected = compose(tables, ids, common, blank_b, blank_c)
        check(abc() == expected and cpu.mem_read(D, U16.size) == basic, "setup outputs")
        result = grid(A, B, C)
        check(result == tuple(expected[i % 3][x] for i, x in enumerate(indices)), "3D grid RGB")
        rows.append({"preset": preset, "record": hex(record), "rgb_indices": ids,
                     "rgb_at_input_2048": [t[2048] for t in expected],
                     "grid_sha256": hashlib.sha256(struct.pack("<2187H", *result)).hexdigest()})
        for b_missing, c_missing in itertools.product((False, True), repeat=2):
            b = blank_b if b_missing else ramp[::-1]
            c = blank_c if c_missing else tuple((j + 197) % 4096 for j in ramp)
            for addr, values in zip((A, B, C), (ramp, b, c)):
                cpu.mem_write(addr, U16.pack(*values))
            call(CROSS, A, B, C)
            check(trace == [CROSS, LOOKUP] and abc() == compose(tables, ids, ramp, b, c), "source gate")
            for values in abc():
                digest.update(U16.pack(*values))
            cases += 1
    return {"e04_sha256": E04_SHA, "tables": stats, "presets": rows,
            "direct_cases": cases, "direct_u16_matches": cases * 3 * 4096,
            "direct_sha256": digest.hexdigest(), "setup_u16_matches": len(rows) * 3 * 4096,
            "grid_rgb_nodes_checked": len(rows) * 729, "basic_gamma_unchanged": True,
            "scope": "Synthetic settings and identity matrices. Counter and srand stubbed. No random selection, hardware interpolation or JPEG."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("e04", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    data = json.dumps(replay(args.e04.read_bytes()), indent=2)
    if args.compare:
        check(json.loads(data) == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(data)
