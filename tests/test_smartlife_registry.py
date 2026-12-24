"""R25: a registry file that exists but is unreadable must not be treated as
"no registry yet". `load()` used to collapse corrupt JSON, an empty file, and
a wrong schema_version all down to an empty registry -- so a caller that then
called save() silently overwrote the operator's whole device/key history.
"""
import json

import pytest

import smartlife_registry as REG


def test_load_missing_file_returns_empty_registry(tmp_path):
    path = tmp_path / "does-not-exist.json"
    reg = REG.load(str(path))
    assert reg == {"schema_version": REG.SCHEMA_VERSION, "devices": {}}


def test_load_corrupt_json_raises_registry_error_not_empty(tmp_path):
    path = tmp_path / "registry.json"
    path.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(REG.RegistryError):
        REG.load(str(path))


def test_load_empty_existing_file_raises_registry_error_not_empty(tmp_path):
    path = tmp_path / "registry.json"
    path.write_text("", encoding="utf-8")
    with pytest.raises(REG.RegistryError):
        REG.load(str(path))


def test_load_wrong_schema_version_raises_registry_error_not_empty(tmp_path):
    path = tmp_path / "registry.json"
    path.write_text(json.dumps({"schema_version": 999, "devices": {}}),
                    encoding="utf-8")
    with pytest.raises(REG.RegistryError):
        REG.load(str(path))


def test_load_non_dict_devices_raises_registry_error(tmp_path):
    path = tmp_path / "registry.json"
    path.write_text(json.dumps({"schema_version": REG.SCHEMA_VERSION,
                                "devices": "not-a-dict"}),
                    encoding="utf-8")
    with pytest.raises(REG.RegistryError):
        REG.load(str(path))


def test_load_good_file_round_trips(tmp_path):
    path = tmp_path / "registry.json"
    good = {"schema_version": REG.SCHEMA_VERSION,
           "devices": {"uuid-1": {"devId": "dev1"}}}
    path.write_text(json.dumps(good), encoding="utf-8")
    assert REG.load(str(path)) == good


def test_self_test_still_green():
    assert REG._self_test() == 0
