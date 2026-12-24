"""Unit tests for the F3 Smart Life tool fixes, all offline: no cloud account,
no network, --execute-live never set. Each test targets one register finding.
"""
from types import SimpleNamespace

import pytest

import smartlife_reflash as SL


# ---------------------------------------------------------------------------
# R26: resolve_gid() used to pick the first home with nothing printed about
# the other homes it silently skipped.
# ---------------------------------------------------------------------------

def test_resolve_gid_explicit_gid_wins_over_homes(capsys):
    a = SimpleNamespace(gid=99)
    homes = [{'gid': 1, 'name': 'Home A'}, {'gid': 2, 'name': 'Home B'}]
    assert SL.resolve_gid(a, homes) == 99
    assert capsys.readouterr().out == ''


def test_resolve_gid_no_homes_returns_none():
    a = SimpleNamespace(gid=None)
    assert SL.resolve_gid(a, None) is None
    assert SL.resolve_gid(a, []) is None


def test_resolve_gid_single_home_is_silent(capsys):
    a = SimpleNamespace(gid=None)
    gid = SL.resolve_gid(a, [{'gid': 7, 'name': 'Only Home'}])
    assert gid == 7
    assert capsys.readouterr().out == ''


def test_resolve_gid_multiple_homes_names_the_skipped_ones(capsys):
    a = SimpleNamespace(gid=None)
    homes = [{'gid': 1, 'name': 'Home A'},
            {'gid': 2, 'name': 'Home B'},
            {'gid': 3, 'name': 'Home C'}]
    gid = SL.resolve_gid(a, homes)
    assert gid == 1
    out = capsys.readouterr().out
    assert 'Home B' in out and 'gid 2' in out
    assert 'Home C' in out and 'gid 3' in out


# ---------------------------------------------------------------------------
# R31: stage_devicelist_batch() used to build the batch member body
# unconditionally, so a dry run with no --gid crashed on int(None) before
# ever reaching the dry-run display branch.
# ---------------------------------------------------------------------------

def test_stage_devicelist_batch_dry_run_without_gid_does_not_crash(monkeypatch, capsys):
    monkeypatch.setattr(SL, 'boot_harness', lambda ns: object())
    a = SimpleNamespace(execute_live=False)
    ns = SimpleNamespace(time=0)
    out = SL.stage_devicelist_batch(a, ns, None, None)
    assert out is None
    assert 'gid from gid stage' in capsys.readouterr().out


def test_stage_devicelist_batch_live_without_gid_raises_fail(monkeypatch):
    monkeypatch.setattr(SL, 'boot_harness', lambda ns: object())
    a = SimpleNamespace(execute_live=True)
    ns = SimpleNamespace(time=0)
    with pytest.raises(SL.Fail) as exc:
        SL.stage_devicelist_batch(a, ns, None, None)
    assert exc.value.kind == 'PROTOCOL'


# ---------------------------------------------------------------------------
# R12: the stage documented as read-only must not send bind requests
# (bindUser=true) unless the operator opts in with --probe-bind, and even
# then only against the one device named by --devId.
# ---------------------------------------------------------------------------

def _probe_args(**overrides):
    base = dict(devId=None, probe_bind=False, probe_keys=False,
               execute_live=False, ota_type=0, ota_version='1.1.17', out=None)
    base.update(overrides)
    return SimpleNamespace(**base)


def test_stage_probe_default_never_calls_bind_endpoints(monkeypatch):
    calls = []
    monkeypatch.setattr(SL, '_signed_read',
                        lambda a, ns, session, api, ver, body, extra=None:
                        calls.append(api) or None)
    a = _probe_args()
    devices = [{'devId': 'dev1', 'uuid': 'uuid1', 'name': 'Plug'}]
    SL.stage_probe(a, SimpleNamespace(), None, devices, gid=None)
    assert 'thing.m.device.active' not in calls
    assert 'thing.m.device.blu.active' not in calls
    assert 'm.thing.device.blu.active' not in calls
    assert 'thing.m.device.blu.preactive' not in calls
    assert 'm.thing.device.create.keys' not in calls
    assert calls  # the safe probes still ran


def test_stage_probe_bind_without_devid_raises_fail(monkeypatch):
    monkeypatch.setattr(SL, '_signed_read',
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError('_signed_read should not be called')))
    a = _probe_args(probe_bind=True, devId=None)
    devices = [{'devId': 'dev1', 'uuid': 'uuid1', 'name': 'Plug'}]
    with pytest.raises(SL.Fail) as exc:
        SL.stage_probe(a, SimpleNamespace(), None, devices, gid=None)
    assert exc.value.kind == 'PROTOCOL'
    assert '--devId' in exc.value.detail


def test_stage_probe_bind_with_devid_calls_bind_endpoints_for_that_device_only(monkeypatch):
    calls = []
    monkeypatch.setattr(SL, '_signed_read',
                        lambda a, ns, session, api, ver, body, extra=None:
                        calls.append(api) or None)
    a = _probe_args(probe_bind=True, devId='dev1')
    devices = [{'devId': 'dev1', 'uuid': 'uuid1', 'name': 'Plug'},
              {'devId': 'dev2', 'uuid': 'uuid2', 'name': 'Other'}]
    SL.stage_probe(a, SimpleNamespace(), None, devices, gid=None)
    assert calls.count('thing.m.device.active') == 1
    assert calls.count('thing.m.device.blu.active') == 1
    assert calls.count('thing.m.device.blu.preactive') == 1
    assert 'm.thing.device.create.keys' not in calls


def test_stage_probe_keys_only_with_flag(monkeypatch):
    calls = []
    monkeypatch.setattr(SL, '_signed_read',
                        lambda a, ns, session, api, ver, body, extra=None:
                        calls.append(api) or None)
    a = _probe_args(probe_keys=True, devId='dev1')
    devices = [{'devId': 'dev1', 'uuid': 'uuid1', 'name': 'Plug'}]
    SL.stage_probe(a, SimpleNamespace(), None, devices, gid=None)
    assert 'm.thing.device.create.keys' in calls


# ---------------------------------------------------------------------------
# R29: write_json_secret() must set the file to owner-only (0600), not leave
# it at the platform default create mode.
# ---------------------------------------------------------------------------

def test_write_json_secret_round_trips_and_restricts_permissions(tmp_path):
    import os
    import json as _json

    path = tmp_path / "secret.json"
    SL.write_json_secret(str(path), {'localKey': 'abc123'})
    assert _json.loads(path.read_text(encoding='utf-8')) == {'localKey': 'abc123'}
    if os.name == 'posix':
        mode = os.stat(str(path)).st_mode & 0o777
        assert mode == 0o600


# ---------------------------------------------------------------------------
# R27: a per-device cloud-read failure during --stage dump used to only ever
# print a warning; the file held nothing but *_error fields and the stage
# still reported success.
# ---------------------------------------------------------------------------

def test_stage_dump_raises_when_every_device_read_failed(tmp_path):
    a = SimpleNamespace(execute_live=True, out=str(tmp_path / "dump.json"),
                        counter=SL.Counter())
    ns = SimpleNamespace()
    devices = [{'devId': 'dev1', 'uuid': 'uuid1', 'name': 'Plug', 'mac': None,
               'localKey': None, 'secKey': None, 'productId': None}]

    def fake_signed_read(a, ns, session, api, ver, body, extra=None):
        raise SL.Fail('TRANSPORT', 'HTTP 500')

    import smartlife_reflash as mod
    orig = mod._signed_read
    mod._signed_read = fake_signed_read
    try:
        with pytest.raises(SL.Fail) as exc:
            SL.stage_dump(a, ns, None, devices, gid=None, homes=None)
    finally:
        mod._signed_read = orig
    assert exc.value.kind == 'NO-CLOUD-RECORD'
    import json as _json
    written = _json.loads((tmp_path / "dump.json").read_text(encoding='utf-8'))
    assert 'device_get_error' in written['devices']['uuid1']


# ---------------------------------------------------------------------------
# R30: --no-lan forbids all LAN contact, but a live ota stage needs it
# (ARP lookup and the :6668 flash itself) -- this used to be ignored.
# ---------------------------------------------------------------------------

def test_stage_ota_refuses_no_lan_with_execute_live():
    a = SimpleNamespace(no_lan=True, execute_live=True)
    with pytest.raises(SL.Fail) as exc:
        SL.stage_ota(a, SimpleNamespace(), None)
    assert exc.value.kind == 'PROTOCOL'
    assert '--no-lan' in exc.value.detail


# ---------------------------------------------------------------------------
# R22: the ota stage's wait floor must check --ota-wait, not the unrelated
# --wait (discovery reply wait, default 8s, which always failed the floor).
# ---------------------------------------------------------------------------

def test_stage_ota_wait_floor_checks_ota_wait_not_wait(monkeypatch, tmp_path):
    # ota_wait alone fails the >= 60s floor regardless of --wait being huge.
    image = tmp_path / "image.bin"
    image.write_bytes(b'\x00' * 16)
    a = SimpleNamespace(no_lan=False, execute_live=True, container=str(image),
                        wait=9999.0, ota_wait=10.0, host='10.0.0.5',
                        mac='00:11:22:33:44:55', yes=True, show_secrets=False,
                        version='1.0.0', mode='gcm', timeout=8.0)
    keys = {'secKey': 'deadbeef', 'localKey': 'cafebabe'}

    class _FakeOF:
        DEFAULT_IMAGE = str(image)

        @staticmethod
        def preflight(raw):
            return raw

        @staticmethod
        def parse_mac(text):
            return b'\x00\x11\x22\x33\x44\x55'

        @staticmethod
        def patch_identity(blob, mac):
            return blob, 'fake-identity'

    import sys
    monkeypatch.setitem(sys.modules, 'ota_flash', _FakeOF())
    with pytest.raises(SL.Fail) as exc:
        SL.stage_ota(a, SimpleNamespace(), keys)
    assert exc.value.kind == 'PROTOCOL'
    assert '--ota-wait' in exc.value.detail


# ---------------------------------------------------------------------------
# R23: --execute-live and --dry-run used to be two independent store_true
# flags, so --execute-live --yes --dry-run together still wrote flash.
# ---------------------------------------------------------------------------

def test_execute_live_and_dry_run_are_mutually_exclusive(monkeypatch):
    monkeypatch.setattr('sys.argv', ['smartlife_reflash.py',
                                     '--execute-live', '--dry-run'])
    with pytest.raises(SystemExit) as exc:
        SL.main()
    assert exc.value.code == 2


# ---------------------------------------------------------------------------
# R7: a failed/truncated ota transfer must abort the run with a non-zero
# exit, not fall through to the "done" print and exit 0.
# ---------------------------------------------------------------------------

def test_main_aborts_when_ota_stage_fails(monkeypatch, capsys):
    monkeypatch.setattr('sys.argv', ['smartlife_reflash.py'])
    monkeypatch.setattr(SL, 'resolve_sequence', lambda a: ['ota'])
    monkeypatch.setattr(SL, 'stage_ota', lambda a, ns, keys: 7)
    rc = SL.main()
    assert rc == 7
    assert 'did not complete cleanly' in capsys.readouterr().err
