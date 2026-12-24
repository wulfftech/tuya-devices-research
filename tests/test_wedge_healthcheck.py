"""F4 health-check tests: R33 (a missing `cryptography` must not read the
same as a genuinely silent unit) and R34 (a zero ping exit code alone is not
proof of a real echo reply)."""
import sys
from types import SimpleNamespace

import wedge_healthcheck as WH


# ---------------------------------------------------------------------------
# R34: Windows `ping` also exits 0 for "Destination host unreachable" (an
# ICMP error, not an echo reply). Only `TTL=` in the output proves a reply.
# ---------------------------------------------------------------------------

def _fake_run(stdout, returncode=0):
    return lambda *a, **k: SimpleNamespace(returncode=returncode, stdout=stdout, stderr=b"")


def test_ping_true_on_a_real_reply_with_ttl(monkeypatch):
    monkeypatch.setattr(WH.subprocess, "run",
                        _fake_run(b"Reply from 10.0.0.5: bytes=32 time=1ms TTL=64"))
    assert WH.ping("10.0.0.5") is True


def test_ping_false_on_windows_host_unreachable_despite_exit_0(monkeypatch):
    # Windows: "Destination host unreachable." exits 0 with no TTL= anywhere.
    monkeypatch.setattr(WH.subprocess, "run",
                        _fake_run(b"Reply from 10.0.0.5: Destination host unreachable."))
    assert WH.ping("10.0.0.5") is False


def test_ping_false_on_nonzero_exit(monkeypatch):
    monkeypatch.setattr(WH.subprocess, "run", _fake_run(b"", returncode=1))
    assert WH.ping("10.0.0.5") is False


# ---------------------------------------------------------------------------
# R33: a missing `cryptography` package used to make discovery() return
# False, indistinguishable from "probed, got no reply" -- a healthy unit on
# a machine without the package read as UNKNOWN "discovery did not answer".
# ---------------------------------------------------------------------------

def test_discovery_returns_none_when_cryptography_is_not_importable(monkeypatch):
    monkeypatch.setitem(sys.modules, 'cryptography.hazmat.primitives.ciphers.aead', None)
    assert WH.discovery("10.0.0.5", 0.01) is None


def test_classify_reports_discovery_not_run_distinct_from_silence(monkeypatch):
    monkeypatch.setattr(WH, "on_link", lambda host: True)
    monkeypatch.setattr(WH, "ping", lambda host: True)
    monkeypatch.setattr(WH, "arp", lambda host: True)
    monkeypatch.setattr(WH, "openbeken_info", lambda host: None)
    monkeypatch.setattr(WH, "tcp", lambda host, port, timeout=2.5: ("open", None))
    monkeypatch.setattr(WH, "discovery", lambda host, wait: None)

    res = WH.classify("10.0.0.5", 1.0)
    assert res["discovery"] is None
    assert res["verdict"] == "UNKNOWN"
    assert "discovery not run" in res["note"]


def test_classify_still_distinguishes_genuine_silence(monkeypatch):
    monkeypatch.setattr(WH, "on_link", lambda host: True)
    monkeypatch.setattr(WH, "ping", lambda host: True)
    monkeypatch.setattr(WH, "arp", lambda host: True)
    monkeypatch.setattr(WH, "openbeken_info", lambda host: None)
    monkeypatch.setattr(WH, "tcp", lambda host, port, timeout=2.5: ("open", None))
    monkeypatch.setattr(WH, "discovery", lambda host, wait: False)

    res = WH.classify("10.0.0.5", 1.0)
    assert res["discovery"] is False
    assert res["verdict"] == "UNKNOWN"
    assert "discovery not run" not in res["note"]
