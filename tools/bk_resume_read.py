# Full 2 MiB BK7238 dump that survives the chip dropping out mid-read.
#
# Read 4K at a time, CRC-check every block against the chip, and on any failure just re-link and
# carry on from that same block. Progress survives a restart via <out>.part + <out>.next (plus
# <out>.next.id, the flash id the resume is checked against -- see check_resume_identity()), so a
# drop costs one block, not the run.
#
# <out> is refused if it already exists and there is no .part/.next to resume from (R13: a second
# run used to overwrite it unconditionally, including a backup from a different unit). Point --out
# somewhere gitignored, e.g. under tmp/ -- not at a path this repo tracks.
#
# Two things are specific to this rig:
#   - no CEN pulsing. This board has no CEN pad at all, so a re-link means the human cycles the
#     3.3 V rail. Hence the long link_timeout and the periodic prompts: it waits for you rather
#     than pulsing.
#   - DTR/RTS released, since stock ltchiptool's open (which asserts them) is what broke the link.
#
# usage: python tools/bk_resume_read.py COM6 tmp\<your-unit>-stock-2MiB.bin

import pathlib
import sys
import time

import serial

FLASH = 0x200000


def release_dtr_rts_on_open():
    """Patch pyserial so every port opens with DTR/RTS released. Only a real
    run calls this: importing the module must not change pyserial for the
    whole process."""
    orig_open = serial.Serial.open

    def open_released(self):
        self.dtr = False
        self.rts = False
        orig_open(self)

    serial.Serial.open = open_released


def refuse_if_out_exists(out, part, next_):
    """R13: `OUT` used to be overwritten unconditionally once a read
    finished, and FLASHING.md documents the same path this repo's own
    `dump/stock-full-2MiB.bin` is tracked under -- a second run (a second
    unit, or a careless re-run) would silently replace that backup, or a
    fork's own backup, with no warning. A `.part`/`.next` pair means this
    IS that same run resuming, not a second one; anything else with `out`
    already on disk is refused.
    """
    if out.exists() and not (part.exists() or next_.exists()):
        raise SystemExit(
            f"refusing to start: {out} already exists and there is no "
            f"{part.name}/{next_.name} to resume from. Pick a different "
            f"--out path (this one may be someone else's backup) or move "
            f"the existing file aside first.")


def _state_identity_path(next_):
    return next_.with_suffix(next_.suffix + ".id")


def load_resume_state(part, next_, flash_size):
    """The buffer and offset to resume from."""
    buf = bytearray(part.read_bytes()) if part.exists() else bytearray(flash_size)
    # A short part file from a previous run must not be trusted as a complete buffer.
    if len(buf) != flash_size:
        buf = bytearray(buf) + bytearray(flash_size - len(buf))
    addr = int(next_.read_text()) if next_.exists() else 0
    return buf, addr


def check_resume_identity(id_path, addr, current_flash_id):
    """Reject resuming `.next`/`.part` against the wrong chip.

    R14: the `.part`/`.next` pair used to carry no identifying information
    at all, so a pair left over from a DIFFERENT unit (wrong chip type or
    wrong flash part -- the two things `flash_read_id()` actually tells
    apart) would be silently resumed against this one: the "backup" that
    results is a splice of both units' reads, and the run still reports
    done. The flash id read at the first successful link is now stored
    alongside `.next` and checked on every resume; a mismatch refuses
    rather than splices. (This is the flash chip's JEDEC id, not a true
    per-unit serial number -- bk7231tools has no API to read one -- so it
    catches the wrong-chip-or-part case, not two identical units cut from
    the same batch.)
    """
    if addr and id_path.exists():
        stored = id_path.read_text().strip()
        if stored != current_flash_id:
            raise SystemExit(
                f"refusing to resume: {id_path} was left by a run against "
                f"flash id {stored!r}, but this chip reports "
                f"{current_flash_id!r}. Delete the .part/.next/.part.id "
                f"files to start that unit over, or reconnect the "
                f"original one.")
    id_path.write_text(current_flash_id)


def run(port, out, baud):
    """The actual dump. Pulled out from module level (it used to run on
    `import`) so the helper functions above can be unit-tested by importing
    this file without opening a real serial port."""
    from bk7231tools.serial import BK7231Serial  # after main() patches pyserial

    part = out.with_suffix(".part")
    next_ = out.with_suffix(".next")
    bk = BK7231Serial(port, baudrate=baud, link_timeout=90.0, cmnd_timeout=0.6, link_baudrate=115200)
    # Stock is 20 retries at ~1s each; re-linking is faster than waiting that out.
    bk.read_retries = 0

    refuse_if_out_exists(out, part, next_)

    id_path = _state_identity_path(next_)
    buf, addr = load_resume_state(part, next_, FLASH)
    print(f"resuming at 0x{addr:06X}" if addr else "starting at 0x000000", flush=True)

    linked = False
    links = fails = 0
    t_start = time.time()
    while addr < FLASH:
        try:
            if not linked:
                print("  -- cycle the 3.3V power now (open ~2s, close, wait) --", flush=True)
                bk.connect()
                linked = True
                links += 1
                if links == 1:
                    check_resume_identity(id_path, addr,
                                          bk.flash_id.hex() if bk.flash_id else "")
                print(f"  link #{links} at 0x{addr:06X}", flush=True)
            buf[addr : addr + 0x1000] = bk.flash_read_4k(addr, crc_check=True)
            addr += 0x1000
            if addr % 0x10000 == 0 or addr == FLASH:
                part.write_bytes(buf)
                next_.write_text(str(addr))
                print(f"0x{addr:06X} ({addr * 100 // FLASH}%)  links={links} fails={fails}", flush=True)
        except Exception as e:
            fails += 1
            if linked:
                print(f"  dropped at 0x{addr:06X}: {type(e).__name__}: {str(e)[:60]}", flush=True)
            linked = False
            if fails > 400:
                part.write_bytes(buf)
                next_.write_text(str(addr))
                sys.exit("too many failures, progress saved")

    out.write_bytes(buf)
    part.unlink(missing_ok=True)
    next_.unlink(missing_ok=True)
    id_path.unlink(missing_ok=True)
    print(f"done: {out} ({len(buf)} bytes) in {time.time() - t_start:.0f}s, links={links}, fails={fails}")


def main():
    port = sys.argv[1] if len(sys.argv) > 1 else "COM6"
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "dump/stock-full-2MiB.bin")
    baud = int(sys.argv[3]) if len(sys.argv) > 3 else 230400
    release_dtr_rts_on_open()
    run(port, out, baud)


if __name__ == "__main__":
    main()