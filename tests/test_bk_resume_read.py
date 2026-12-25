"""F5 serial dump tests: R13 (refuse to overwrite an existing --out with no
resume state) and R14 (resume state must be tied to a specific chip)."""
import pathlib
import subprocess
import sys

import pytest
import serial

import bk_resume_read as BR


# ---------------------------------------------------------------------------
# R13: OUT used to be overwritten unconditionally, and the documented OUT is
# this repo's own tracked dump file.
# ---------------------------------------------------------------------------

def test_refuses_when_out_exists_with_no_resume_state(tmp_path):
    out = tmp_path / "unit.bin"
    out.write_bytes(b"previous backup")
    part = out.with_suffix(".part")
    next_ = out.with_suffix(".next")
    with pytest.raises(SystemExit):
        BR.refuse_if_out_exists(out, part, next_)


def test_allows_when_out_missing(tmp_path):
    out = tmp_path / "unit.bin"
    part = out.with_suffix(".part")
    next_ = out.with_suffix(".next")
    BR.refuse_if_out_exists(out, part, next_)  # must not raise


def test_allows_when_out_exists_but_a_resume_is_in_progress(tmp_path):
    out = tmp_path / "unit.bin"
    out.write_bytes(b"stale full-size placeholder")
    part = out.with_suffix(".part")
    next_ = out.with_suffix(".next")
    next_.write_text("4096")
    BR.refuse_if_out_exists(out, part, next_)  # must not raise


# ---------------------------------------------------------------------------
# R14: a .part/.next pair left over from a different unit (wrong chip type
# or flash part) used to be resumed against this one with no check at all.
# ---------------------------------------------------------------------------

def test_fresh_run_records_the_flash_id_with_no_error(tmp_path):
    next_ = tmp_path / "unit.next"
    id_path = BR._state_identity_path(next_)
    BR.check_resume_identity(id_path, addr=0, current_flash_id="c84016")
    # addr=0 means this is a fresh start, not a resume -- nothing to check
    # yet, but the id is still recorded for the next resume to check against.
    assert id_path.read_text() == "c84016"


def test_resume_with_matching_flash_id_does_not_raise(tmp_path):
    next_ = tmp_path / "unit.next"
    id_path = BR._state_identity_path(next_)
    id_path.write_text("c84016")
    BR.check_resume_identity(id_path, addr=0x1000, current_flash_id="c84016")


def test_resume_with_mismatched_flash_id_raises(tmp_path):
    next_ = tmp_path / "unit.next"
    id_path = BR._state_identity_path(next_)
    id_path.write_text("c84016")
    with pytest.raises(SystemExit) as exc:
        BR.check_resume_identity(id_path, addr=0x1000, current_flash_id="ef4018")
    assert "c84016" in str(exc.value)
    assert "ef4018" in str(exc.value)


def test_resume_with_no_recorded_id_is_not_checked(tmp_path):
    # A pair from before this fix shipped has no .id file -- nothing to
    # compare against, so it is let through rather than refused outright.
    next_ = tmp_path / "unit.next"
    id_path = BR._state_identity_path(next_)
    BR.check_resume_identity(id_path, addr=0x1000, current_flash_id="c84016")
    assert id_path.read_text() == "c84016"


# ---------------------------------------------------------------------------
# load_resume_state(): unrelated to either finding directly, but the buffer
# must still round-trip correctly now that it is a standalone function.
# ---------------------------------------------------------------------------

def test_load_resume_state_fresh_start(tmp_path):
    part = tmp_path / "unit.part"
    next_ = tmp_path / "unit.next"
    buf, addr = BR.load_resume_state(part, next_, flash_size=16)
    assert addr == 0
    assert bytes(buf) == b"\x00" * 16


def test_load_resume_state_resumes_from_a_short_part_file(tmp_path):
    part = tmp_path / "unit.part"
    next_ = tmp_path / "unit.next"
    part.write_bytes(b"\xAA" * 8)
    next_.write_text("8")
    buf, addr = BR.load_resume_state(part, next_, flash_size=16)
    assert addr == 8
    assert bytes(buf) == b"\xAA" * 8 + b"\x00" * 8


# ---------------------------------------------------------------------------
# Arguments and the pyserial patch belong to a real run, not to `import`.
# ---------------------------------------------------------------------------

def test_import_ignores_argv_and_leaves_pyserial_alone():
    # A fresh interpreter: this process has already imported the module.
    script = (
        "import sys, serial\n"
        "orig = serial.Serial.open\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "sys.argv[1:] = ['-q', 'not-an-output', '115200']\n"
        "import bk_resume_read as BR\n"
        "assert not hasattr(BR, 'PORT'), 'port read from argv on import'\n"
        "assert not hasattr(BR, 'OUT'), 'output path read from argv on import'\n"
        "assert serial.Serial.open is orig, 'pyserial patched on import'\n"
    )
    tools = str(pathlib.Path(BR.__file__).parent)
    result = subprocess.run([sys.executable, "-c", script, tools],
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("args, expected", [
    ([], ("COM6", pathlib.Path("dump/stock-full-2MiB.bin"), 230400)),
    (["COM9", "tmp/unit.bin", "115200"],
     ("COM9", pathlib.Path("tmp/unit.bin"), 115200)),
])
def test_main_patches_pyserial_before_the_run(monkeypatch, args, expected):
    opened = []

    def fake_open(self):
        opened.append((self.dtr, self.rts))

    def fake_run(*run_args):
        assert run_args == expected
        serial.Serial().open()

    monkeypatch.setattr(serial.Serial, "open", fake_open)
    monkeypatch.setattr(sys, "argv", ["bk_resume_read.py", *args])
    monkeypatch.setattr(BR, "run", fake_run)
    BR.main()
    assert opened == [(False, False)]
