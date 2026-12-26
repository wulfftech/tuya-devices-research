"""Unit tests for the F2 flasher-chain fixes in tools/ota_flash.py.

No device, no cloud account, no network.
"""
import lzma
import pathlib
import struct

import pytest

import build_m3_openbeken_image as bm
import ota_flash
import wedge_healthcheck as whc

SERVED = pathlib.Path(__file__).resolve().parent.parent / "served-images"


def _anchored_app(good=True):
    """A minimal app payload that satisfies (or, if `good` is False,
    deliberately fails) build_m3_openbeken_image.assert_app_anchors()."""
    app = bytearray(0x100)
    struct.pack_into("<I", app, 0x00, 0xEA00000E)        # vector[0]
    for off in range(0x20, 0x3C, 4):
        struct.pack_into("<I", app, off, 0x10040)         # page-local handler literal
    struct.pack_into("<I", app, 0x3C, 0xDEADBEEF if good else 0x00000000)
    app[0x40:0x44] = b"\x00\x00\x0f\xe1"                  # mrs r0, apsr
    return bytes(app)


def test_preflight_accepts_a_well_formed_openbeken_image(tmp_path):
    app = _anchored_app(good=True)
    blob = bm.build_container(app)
    got = ota_flash.preflight(blob)
    assert got == app


def test_preflight_rejects_wrong_form_app(tmp_path):
    # R4: a container whose header fields are all internally consistent
    # (word0/bin_type/bin_start_addr/buf_size/crc -- the only things the
    # pre-fix preflight checked) but whose payload is NOT a logical BK7238
    # app at the right base -- the payload shape of the stock sample in
    # served-images/ (R3: the stock app, one page low). validate_container()
    # alone cannot catch this: the CRCs are computed from the payload itself,
    # so a container built around ANY payload is internally self-consistent.
    # Only assert_app_anchors(), called from preflight(), catches it.
    app = _anchored_app(good=False)
    blob = bm.build_container(app)
    with pytest.raises(SystemExit):
        ota_flash.preflight(blob)


def _served(name):
    return (SERVED / name).read_bytes()


@pytest.mark.parametrize("name", ["RCZL-r34d-openbeken.bin",
                                  "RCZL-unit3-noop-fixed.bin"])
def test_preflight_accepts_the_published_images(name):
    ota_flash.preflight(_served(name))


def test_preflight_rejects_the_published_stock_sample():
    blob = _served("stock-app-sample-DO-NOT-FLASH.bin")
    with pytest.raises(SystemExit):
        ota_flash.preflight(blob)
    # Its payload fails on its own too, whatever header it is wrapped in.
    with pytest.raises(SystemExit):
        ota_flash.preflight(bm.build_container(lzma.decompress(blob[64:])))


def test_preflight_rejects_non_openbeken_bin_type(tmp_path):
    app = _anchored_app(good=True)
    blob = bytearray(bm.build_container(app))
    struct.pack_into("<I", blob, 0x04, 0x41425349)  # "ISBA", not RCZL
    with pytest.raises(SystemExit):
        ota_flash.preflight(bytes(blob))


# --------------------------------------------------------------------------
# R21: the discovered productKey must be checked against an expected value,
# with an explicit override for "yes, flash it anyway".
# --------------------------------------------------------------------------

def test_check_discovered_product_key_no_expectation_passes():
    assert ota_flash.check_discovered_product_key("anything", None, False) is None


def test_check_discovered_product_key_match_passes():
    assert ota_flash.check_discovered_product_key("abc123", "abc123", False) is None


def test_check_discovered_product_key_mismatch_raises():
    with pytest.raises(ValueError):
        ota_flash.check_discovered_product_key("other_key", "abc123", False)


def test_check_discovered_product_key_override_allows_mismatch():
    assert ota_flash.check_discovered_product_key("other_key", "abc123", True) is None


# --------------------------------------------------------------------------
# R8 / R9: verify_outcome must not report success (exit 0) unless the unit
# is actually confirmed running OpenBeken.
# --------------------------------------------------------------------------

def test_verify_outcome_healthy_openbeken_is_success():
    res = {"verdict": "HEALTHY", "openbeken": {"build": "1.18.318"}}
    assert ota_flash.verify_outcome(res, "10.0.0.5") == 0


def test_verify_outcome_healthy_stock_is_not_success():
    # R9: the stock surfaces answering (no apply actually happened) used to
    # read as a verified flash just because wedge_healthcheck's HEALTHY
    # predicate matched.
    res = {"verdict": "HEALTHY", "openbeken": None}
    rc = ota_flash.verify_outcome(res, "10.0.0.5")
    assert rc != 0
    assert rc == ota_flash.EXIT_PENDING


def test_verify_outcome_wedged_is_nonzero():
    res = {"verdict": "WEDGED"}
    assert ota_flash.verify_outcome(res, "10.0.0.5") == whc.EXIT["WEDGED"]


@pytest.mark.parametrize("verdict", ["UNKNOWN", "BRICKED"])
def test_verify_outcome_unconfirmed_is_not_success(verdict):
    # R8: these used to exit 0, identically to a verified HEALTHY flash.
    res = {"verdict": verdict}
    rc = ota_flash.verify_outcome(res, "10.0.0.5")
    assert rc != 0
    assert rc == ota_flash.EXIT_PENDING
