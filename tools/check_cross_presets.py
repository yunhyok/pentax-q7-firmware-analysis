"""Q7 1.01: settings of Cross Processing presets 1 to 3 and what the selection routine copies."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

if __package__:
    from . import check_cross_shuffle as shuffle
else:
    import check_cross_shuffle as shuffle

CFG, SHOT, check = shuffle.CFG, shuffle.SHOT, shuffle.check

FIELDS = ("mode", "saturation", "contrast", "sharpness", "key", "hue")  # record bytes 0..5; byte 8: toning colour
# In-camera development of the ColorChecker DNG with Cross Processing: what ExifTool prints for the JPEG.
JPEG = {"sha256": "3d0e7da977aab60a6661e72e2c48d791e933373710d534ca8599648fc71ca330", "firmware": "1.01",
        "cross_process_0x007b": "Favorite 3", "cross_process_params_0x0235": [5, 8, 8, 4, 0, 6, 0, 0, 1, 2]}


def snapshot(record, rgb):
    """The ten values the selection routine leaves in the shot record."""
    mode, saturation, contrast, sharpness, key, hue = record[:6]
    return [mode, saturation, hue, key, contrast, sharpness, 0, *rgb]


def menu(record):
    """Settings are stored as menu value + 4; the toning colour is a plain number (0 is off)."""
    return {"mode": record[0], **{name: value - 4 for name, value in zip(FIELDS[1:], record[1:6])},
            "toning": record[8]}


def spans(offsets):
    """Written byte offsets as [first, end) pairs."""
    out = []
    for offset in sorted(offsets):
        if out and out[-1][1] == offset:
            out[-1][1] += 1
        else:
            out.append([offset, offset + 1])
    return [[hex(a), hex(b)] for a, b in out]


def replay(elf):
    check(sha256(elf).hexdigest() == shuffle.ELF_SHA, "expected Q7 1.01 main-expanded.elf")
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

    def service(uc, pc, size, data):  # counter and the thread's rand state, as in check_cross_shuffle
        uc.reg_write(reg.UC_MIPS_REG_V0, 0 if pc == shuffle.CLOCK else shuffle.STATE)
        uc.reg_write(reg.UC_MIPS_REG_PC, uc.reg_read(reg.UC_MIPS_REG_RA))

    for pc in (shuffle.CLOCK, shuffle.PRIVATE_STORAGE):
        cpu.hook_add(u.UC_HOOK_CODE, service, begin=pc, end=pc)

    def read(va, fmt):
        return list(struct.unpack(fmt, cpu.mem_read(va & 0x1FFFFFFF, struct.calcsize(fmt))))

    def select(preset, fill):
        """Select a preset with the update flag set; return the settings and the shot record afterwards."""
        cpu.mem_write(CFG, bytes([fill]) * 0x400)
        cpu.mem_write(SHOT, bytes([fill]) * 0x2000)
        cpu.reg_write(reg.UC_MIPS_REG_SP, shuffle.SP)
        cpu.reg_write(reg.UC_MIPS_REG_RA, shuffle.STOP)
        for n, value in enumerate((preset, CFG, SHOT, 1)):
            cpu.reg_write(reg.UC_MIPS_REG_A0 + n, value)
        cpu.emu_start(shuffle.CREATE, shuffle.STOP, count=500000)
        check(cpu.reg_read(reg.UC_MIPS_REG_PC) == shuffle.STOP
              and cpu.reg_read(reg.UC_MIPS_REG_SP) == shuffle.SP, "return")
        return bytes(cpu.mem_read(CFG, 0x400)), bytes(cpu.mem_read(SHOT, 0x2000))

    rows = []
    for preset in (1, 2, 3):
        # A write hook stops this Unicorn build on MIPS, so written bytes are found with two fill values.
        written = [set(), set()]
        for fill in (0xFF, 0):
            for seen, block in zip(written, select(preset, fill)):
                seen.update(i for i, value in enumerate(block) if value != fill)
        address, = read(shuffle.RECORD_PTR, "<I")
        record, rgb = read(address, "<16B"), read(address + 16, "<3I")
        check(read(CFG + 0x34, "<6B") == record[:6] and read(CFG + 0x3C, "B") == record[8:9]
              and read(CFG + 0x44, "<3I") == rgb, "settings")
        check(read(SHOT + 0x1860, "<6I4B") == read(shuffle.RECENT, "<6I4B") == snapshot(record, rgb), "shot record")
        rows.append({"preset": preset, "record": hex(address), "bytes": record, "rgb_indices": rgb,
                     "menu": menu(record), "shot_record": snapshot(record, rgb),
                     "settings_written": spans(written[0]), "shot_record_written": spans(written[1])})

    # Control: the toning byte of the settings comes from byte 8 of the record.
    first = int(rows[0]["record"], 16) & 0x1FFFFFFF
    cpu.mem_write(first + 8, bytes([3]))
    check(select(1, 0)[0][0x3C] == 3, "toning control")
    return {"elf_sha256": shuffle.ELF_SHA, "create_image_id": hex(shuffle.CREATE), "presets": rows,
            "toning_control": {"record_byte_8": 3, "settings_0x3c": 3}, "camera_jpeg": JPEG,
            "scope": "Synthetic settings and shot record; counter and rand storage stubbed. The JPEG values "
                     "were read with ExifTool; the photograph is not published. No colour output here."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    data = json.dumps(replay(args.elf.read_bytes()), indent=2)
    if args.compare:
        check(json.loads(data) == json.loads(args.compare.read_text(encoding="utf-8")), "record differs")
    print(data)
