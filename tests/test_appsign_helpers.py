"""F6 helper tests: R11 (password off argv by default), R18 (write-after-
validate), R19/R20 (file_hmac key resolution), R35/R36 (self-tests that can
actually fail), R37/R38 (requirements.txt)."""
import os
import sys

import pytest

import appsign_build as AB
import appsign_login as AL
import build_m3_openbeken_image as BM
import file_hmac as FH

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ---------------------------------------------------------------------------
# R11: --password used to be required=True, putting the Smart Life account
# password on argv (shell history, process list).
# ---------------------------------------------------------------------------

def test_resolve_password_prefers_the_flag():
    args = type('A', (), {'password': 'from-flag'})()
    assert AL.resolve_password(args) == 'from-flag'


def test_resolve_password_falls_back_to_env(monkeypatch):
    monkeypatch.setenv('SMARTLIFE_PASSWORD', 'from-env')
    args = type('A', (), {'password': None})()
    assert AL.resolve_password(args) == 'from-env'


def test_resolve_password_prompts_when_neither_is_set(monkeypatch):
    monkeypatch.delenv('SMARTLIFE_PASSWORD', raising=False)
    monkeypatch.setattr(AL.getpass, 'getpass', lambda prompt='': 'typed-at-prompt')
    args = type('A', (), {'password': None})()
    assert AL.resolve_password(args) == 'typed-at-prompt'


def test_password_flag_is_not_required_by_argparse(monkeypatch):
    # --password used to be required=True, so main() would exit(2) from
    # argparse before ever reaching cmd_build2. Stub cmd_build2 so this
    # checks only that argument parsing itself accepts the omission.
    called = []
    monkeypatch.setattr(AL, 'cmd_build2', lambda args: called.append(args) or 0)
    monkeypatch.setattr(sys, 'argv',
                        ['appsign_login.py', 'build2', '--time', '1700000000',
                         '--request-id', 'rid', '--n', '1', '--e', '1',
                         '--token', 'tok'])
    assert AL.main() == 0
    assert called and called[0].password is None


# ---------------------------------------------------------------------------
# R18: --out used to be written before validation; a failed --validate run
# still left a bad container at --out for the next tool to pick up.
# ---------------------------------------------------------------------------

def test_main_does_not_write_out_when_validation_fails(tmp_path, monkeypatch):
    out = tmp_path / "container.bin"
    monkeypatch.setattr(sys, 'argv',
                        ['build_m3_openbeken_image.py', '--qio', 'unused.bin',
                         '--out', str(out), '--validate'])
    monkeypatch.setattr(BM, 'extract_app', lambda qio_path: b'\x00' * 256)
    monkeypatch.setattr(BM, 'validate', lambda app, blob, max_insns=None: False)
    rc = BM.main()
    assert rc == 1
    assert not out.exists()
    assert not (tmp_path / "container.bin.tmp").exists()


def test_main_writes_out_when_validation_passes(tmp_path, monkeypatch):
    out = tmp_path / "container.bin"
    monkeypatch.setattr(sys, 'argv',
                        ['build_m3_openbeken_image.py', '--qio', 'unused.bin',
                         '--out', str(out), '--validate'])
    monkeypatch.setattr(BM, 'extract_app', lambda qio_path: b'\x00' * 256)
    monkeypatch.setattr(BM, 'validate', lambda app, blob, max_insns=None: True)
    rc = BM.main()
    assert rc == 0
    assert out.exists()
    assert not (tmp_path / "container.bin.tmp").exists()


def test_main_writes_out_without_validate_flag(tmp_path, monkeypatch):
    out = tmp_path / "container.bin"
    monkeypatch.setattr(sys, 'argv',
                        ['build_m3_openbeken_image.py', '--qio', 'unused.bin',
                         '--out', str(out)])
    monkeypatch.setattr(BM, 'extract_app', lambda qio_path: b'\x00' * 256)
    rc = BM.main()
    assert rc == 0
    assert out.exists()


# ---------------------------------------------------------------------------
# R19/R20: --file used to accept the dummy self-test key by default, and
# the real secKey had to go on argv.
# ---------------------------------------------------------------------------

def test_file_without_key_or_env_refuses(tmp_path, monkeypatch):
    monkeypatch.delenv('SMARTLIFE_SECKEY', raising=False)
    img = tmp_path / "image.bin"
    img.write_bytes(b'\x00' * 16)
    monkeypatch.setattr(sys, 'argv', ['file_hmac.py', '--file', str(img)])
    with pytest.raises(SystemExit):
        FH.main()


def test_file_with_explicit_key_works(tmp_path, monkeypatch):
    img = tmp_path / "image.bin"
    img.write_bytes(b'\x00' * 16)
    monkeypatch.setattr(sys, 'argv',
                        ['file_hmac.py', '--file', str(img), '--key', 'realsecret'])
    assert FH.main() == 0


def test_file_with_seckey_env_works(tmp_path, monkeypatch):
    monkeypatch.setenv('SMARTLIFE_SECKEY', 'realsecret')
    img = tmp_path / "image.bin"
    img.write_bytes(b'\x00' * 16)
    monkeypatch.setattr(sys, 'argv', ['file_hmac.py', '--file', str(img)])
    assert FH.main() == 0


def test_file_with_empty_key_flag_works_with_no_key(tmp_path, monkeypatch):
    monkeypatch.delenv('SMARTLIFE_SECKEY', raising=False)
    img = tmp_path / "image.bin"
    img.write_bytes(b'\x00' * 16)
    monkeypatch.setattr(sys, 'argv',
                        ['file_hmac.py', '--file', str(img), '--empty-key'])
    assert FH.main() == 0


# ---------------------------------------------------------------------------
# R35: file_hmac's self-test (no --file) used to return 0 on a mismatch.
# ---------------------------------------------------------------------------

def test_self_test_returns_1_on_mismatch(monkeypatch):
    monkeypatch.setattr(sys, 'argv', ['file_hmac.py', '--key', 'not-the-dummy-key'])
    assert FH.main() == 1


def test_self_test_returns_0_on_the_real_dummy_key(monkeypatch):
    monkeypatch.setattr(sys, 'argv', ['file_hmac.py'])
    assert FH.main() == 0


# ---------------------------------------------------------------------------
# R36: appsign_build's SIGN MAP MISMATCH (e.g. an empty getChKey) used to
# still return 0.
# ---------------------------------------------------------------------------

def test_sign_map_mismatch_returns_1():
    # Run in a subprocess, not in-process: appsign_build.build_harness()
    # boots a real unicorn engine, which pytest's own faulthandler plugin
    # reproducibly (mis)reports as an access violation when that happens
    # inside the test process (confirmed -- the identical call made with
    # plain `python appsign_build.py ...` from a shell has no such issue).
    # A subprocess sidesteps that interaction entirely.
    import subprocess
    r = subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'appsign_build.py'),
                        '--sid', 'testsid', '--time', '1700000000', '--ch-key', ''],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 1, r.stdout + r.stderr
    assert 'SIGN MAP MISMATCH' in r.stdout


def test_appsign_build_self_test_still_passes():
    import subprocess
    r = subprocess.run([sys.executable, os.path.join(ROOT, 'tools', 'appsign_build.py'),
                        '--self-test'], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stdout + r.stderr


# ---------------------------------------------------------------------------
# R37/R38: capstone is used but was missing from requirements.txt, and every
# dependency had a floor only (>=), not a pin.
# ---------------------------------------------------------------------------

def test_requirements_pins_every_dependency_and_lists_capstone():
    text = open(os.path.join(ROOT, 'requirements.txt'), encoding='utf-8').read()
    lines = [l.strip() for l in text.splitlines()
            if l.strip() and not l.strip().startswith('#')]
    names = {l.split('==')[0] for l in lines if '==' in l}
    assert 'capstone' in names
    for l in lines:
        assert '>=' not in l, 'dependency %r still has a floor, not a pin' % l
        assert '==' in l, 'dependency %r is not pinned' % l


def test_capstone_is_importable():
    import capstone  # noqa: F401
