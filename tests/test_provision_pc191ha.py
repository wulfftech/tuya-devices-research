"""F4 provisioning tests: R10 (password leak in error paths), R24 (restart
must prove an actual reboot), R28 (power-cal verification covered in
test_wedge_healthcheck.py's sibling module is NOT here -- see that finding's
note in the fixes report; R28's logic lives inline in main())."""
import urllib.error
from types import SimpleNamespace

import pytest

import provision_pc191ha as PC


# ---------------------------------------------------------------------------
# R10: every ObkHttp error message used to include the raw request path, and
# /cfg_wifi_set carries the Wi-Fi password in its query string.
# ---------------------------------------------------------------------------

def test_safe_path_strips_query_string():
    assert PC._safe_path("/cfg_wifi_set?ssid=Home&pass=SuperSecret123") == "/cfg_wifi_set"
    assert PC._safe_path("/api/info") == "/api/info"


def test_obkhttp_connection_error_does_not_leak_the_password(monkeypatch):
    def fake_urlopen(req, timeout=None):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(PC.urllib.request, "urlopen", fake_urlopen)
    http = PC.ObkHttp("10.0.0.5", 80, 1.0)
    with pytest.raises(PC.ProvisionFailed) as exc:
        http.get("/cfg_wifi_set?ssid=Home&pass=SuperSecret123")
    msg = str(exc.value)
    assert "SuperSecret123" not in msg
    assert "/cfg_wifi_set" in msg


def test_obkhttp_non_200_does_not_leak_the_password(monkeypatch):
    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def getcode(self):
            return 500

        def read(self):
            return b"internal error"

    monkeypatch.setattr(PC.urllib.request, "urlopen", lambda req, timeout=None: _Resp())
    http = PC.ObkHttp("10.0.0.5", 80, 1.0)
    with pytest.raises(PC.ProvisionFailed) as exc:
        http.get("/cfg_wifi_set?ssid=Home&pass=SuperSecret123")
    msg = str(exc.value)
    assert "SuperSecret123" not in msg
    assert "/cfg_wifi_set" in msg


# ---------------------------------------------------------------------------
# R24: restart_and_wait() used to accept the first /api/info reply with a
# `build` field, even if it came from the unit's OLD boot (not yet reset).
# ---------------------------------------------------------------------------

class _FakeHttp:
    def __init__(self, uptimes):
        self._replies = iter(uptimes)
        self.calls = 0

    def get(self, path):
        return ""

    def get_json(self, path):
        self.calls += 1
        try:
            up = next(self._replies)
        except StopIteration:
            up = self._last
        self._last = up
        return {"build": "obk", "uptime_s": up}


def test_restart_and_wait_rejects_a_reply_with_unchanged_uptime(monkeypatch):
    monkeypatch.setattr(PC.time, "sleep", lambda s: None)
    http = _FakeHttp([500, 500, 3])  # old boot answers twice, then the real reboot
    info = PC.restart_and_wait(http, prior_uptime=500)
    assert info["uptime_s"] == 3
    assert http.calls == 3


def test_restart_and_wait_times_out_if_uptime_never_drops(monkeypatch):
    monkeypatch.setattr(PC.time, "sleep", lambda s: None)
    monkeypatch.setattr(PC, "RESTART_WAIT_S", 0.05)
    http = _FakeHttp([500, 500, 500, 500, 500, 500, 500, 500, 500, 500])
    with pytest.raises(PC.ProvisionFailed):
        PC.restart_and_wait(http, prior_uptime=500)


def test_restart_and_wait_without_prior_uptime_accepts_first_reply(monkeypatch):
    # Back-compat: no prior_uptime given means the old behaviour (accept the
    # first reply that has a `build` field).
    monkeypatch.setattr(PC.time, "sleep", lambda s: None)
    http = _FakeHttp([999])
    info = PC.restart_and_wait(http)
    assert info["uptime_s"] == 999
    assert http.calls == 1
