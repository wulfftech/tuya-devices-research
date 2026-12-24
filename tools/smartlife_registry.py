#!/usr/bin/env python3
"""Local device registry for the phone-free Smart Life device-list read.

WHY this exists: in this hardware a device's *keys are not stable*. The cloud
re-mints `localKey` (and the `devId`/`gwId` it is issued against) on every
activation -- and possibly on every power cycle -- and `secKey` is re-issued on
re-activation. The **only**
stable identifier is `uuid`. So a cached key is worthless the moment it rotates,
and "the key changed" is exactly the event an operator wants flagged before a
Route-B attempt (never reuse a cached value -- always re-read).

This module keeps a small JSON file keyed by `uuid` so the reader tools can:
  (1) recognise a device they have seen before, and
  (2) notice when its transient credentials (`devId`/`localKey`/`secKey`) have
      changed since last seen, with an audit trail of when each rotation happened.

Input shape: the list of device dicts the reader yields from
`m.life.my.group.device.list` (parsed `DeviceRespBean` records). Each is a dict
with `uuid` (stable), `devId`/`localKey`/`secKey`
(transient), `name`, and optionally `productId`/`productKey`/`mac`. Only `uuid`
is treated as guaranteed; records without one are collected separately, never
guessed at.

OPERATOR-LOCAL FILE: the registry file written by `save`/`record` contains real
`localKey`/`secKey` snapshots. It is operator-local state and must be gitignored
(the repo owner adds the ignore entry; this module does not). Reports mask key
values by default; pass `show_secrets=True` only for a local, trusted terminal.

stdlib only; no network, no device, no cloud contact.
"""
import argparse
import copy
import datetime
import json
import os
import shutil
import sys
import tempfile

DEFAULT_PATH = "smartlife-devices.json"  # working-dir-relative; callers may override
SCHEMA_VERSION = 1

# The fields whose change is a security-relevant event (KEY-MAP.md §3).
TRANSIENT_FIELDS = ("devId", "localKey", "secKey")
# Of those, the actual secrets -- masked in human-readable reports by default.
# devId is a rotating *identifier*, not a key, so it is shown; only the keys hide.
_SECRET_FIELDS = ("localKey", "secKey")
# Tracked for context but not treated as a key rotation. `name` changes are
# surfaced as informational only (an app rename, not a credential event).
_INFO_FIELDS = ("name", "productId", "productKey", "mac")
# Everything persisted for a device, besides uuid/first_seen/last_seen/history.
_STORED_FIELDS = TRANSIENT_FIELDS + _INFO_FIELDS


def _empty_registry():
    return {"schema_version": SCHEMA_VERSION, "devices": {}}


class RegistryError(Exception):
    """The registry file exists but cannot be trusted as-is: corrupt JSON,
    the wrong schema, or an unexpected shape. `load()` raises this instead
    of silently returning an empty registry for anything but a genuinely
    MISSING file (R25): a caller that treats "corrupt" the same as "doesn't
    exist yet" and then calls save() overwrites the operator's whole
    device/key rotation history with a brand-new empty file -- exactly what
    a truncated file, or a `--registry` path typo pointing at some other
    JSON file, used to do with no warning at all.
    """


def _utcnow():
    # ISO-8601 UTC, second precision, trailing Z (e.g. 2026-10-26T12:34:56Z).
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def load(path=DEFAULT_PATH):
    """Load the registry JSON.

    A MISSING file is the only case that means "no registry yet": returns a
    fresh empty registry. Anything else wrong with a file that DOES exist --
    empty, corrupt JSON, the wrong schema, or an unexpected shape -- raises
    RegistryError rather than silently returning empty (see RegistryError's
    docstring for why that distinction matters). Reads as UTF-8 and strips a
    BOM if one slipped in (utf-8-sig), so a file another tool wrote with a
    BOM still loads.
    """
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            raw = f.read()
    except FileNotFoundError:
        return _empty_registry()
    except OSError as e:
        raise RegistryError("could not read %s: %s" % (path, e)) from e
    if not raw.strip():
        raise RegistryError(
            "%s exists but is empty -- not treating this as \"no registry yet\" "
            "(point --registry at a path that does not exist to start a fresh one)"
            % path)
    try:
        data = json.loads(raw)
    except ValueError as e:
        raise RegistryError("%s is not valid JSON: %s" % (path, e)) from e
    if not isinstance(data, dict):
        raise RegistryError("%s does not hold a JSON object" % path)
    if data.get("schema_version") != SCHEMA_VERSION:
        raise RegistryError("%s has schema_version %r, expected %d"
                            % (path, data.get("schema_version"), SCHEMA_VERSION))
    if not isinstance(data.get("devices"), dict):
        raise RegistryError("%s has no usable 'devices' object" % path)
    return data


def _entry(dev):
    # The minimal identity an operator needs to recognise a device in a report.
    return {"uuid": dev.get("uuid"), "name": dev.get("name"), "devId": dev.get("devId")}


def diff(registry, devices, now=None):
    """Classify the current device list against the registry. PURE (no mutation).

    Returns {"new","changed","unchanged","missing","no_uuid"} lists. A transient
    field counts as changed only when the current read *has* a (non-None) value
    that differs from the stored one -- a field simply absent from this read is
    treated as "not reported", not as a change to None, so a partial read does
    not raise false rotations. A `name` change is informational: it attaches a
    `name_changed` note but never moves a record into `changed` on its own.
    """
    del now  # accepted for API symmetry with update(); classification needs no clock
    stored = registry.get("devices", {})
    report = {"new": [], "changed": [], "unchanged": [], "missing": [], "no_uuid": []}
    seen = set()

    for dev in devices:
        uuid = dev.get("uuid")
        if not uuid:
            # uuid is the only stable id; without it we cannot track the device.
            report["no_uuid"].append({"name": dev.get("name"), "devId": dev.get("devId")})
            continue
        seen.add(uuid)
        entry = _entry(dev)
        if uuid not in stored:
            report["new"].append(entry)
            continue

        prev = stored[uuid]
        changed_fields = {}
        for field in TRANSIENT_FIELDS:
            new_val = dev.get(field)
            old_val = prev.get(field)
            if new_val is not None and new_val != old_val:
                changed_fields[field] = {"old": old_val, "new": new_val}

        name_changed = None
        new_name = dev.get("name")
        if new_name is not None and new_name != prev.get("name"):
            name_changed = {"old": prev.get("name"), "new": new_name}

        if changed_fields:
            entry["changed_fields"] = changed_fields
            if name_changed:
                entry["name_changed"] = name_changed
            report["changed"].append(entry)
        else:
            if name_changed:
                entry["name_changed"] = name_changed
            report["unchanged"].append(entry)

    for uuid, prev in stored.items():
        if uuid not in seen:
            # Seen before, not returned this read -- kept, but flagged.
            report["missing"].append(
                {"uuid": uuid, "name": prev.get("name"), "devId": prev.get("devId")}
            )
    return report


def update(registry, devices, now=None):
    """Return a NEW registry with the current read folded in (does not mutate input).

    New uuids are added with first_seen/last_seen=now. Known uuids get last_seen
    bumped; each changed transient field appends a
    {"field","old","new","at"} record to that device's `history` and updates the
    stored value. Info fields (name/productId/productKey/mac) are updated in
    place without a history entry. `missing` devices are left untouched (kept
    with their old last_seen) -- the registry only ever grows.
    """
    now = now or _utcnow()
    reg = copy.deepcopy(registry)
    # Normalise a hand-mangled/legacy shape rather than write garbage on top of it.
    if reg.get("schema_version") != SCHEMA_VERSION or not isinstance(reg.get("devices"), dict):
        reg = _empty_registry()
    stored = reg["devices"]

    for dev in devices:
        uuid = dev.get("uuid")
        if not uuid:
            continue  # cannot key it; diff() surfaces these under no_uuid
        if uuid not in stored:
            rec = {"uuid": uuid, "first_seen": now, "last_seen": now, "history": []}
            for field in _STORED_FIELDS:
                val = dev.get(field)
                if val is not None:
                    rec[field] = val
            stored[uuid] = rec
            continue

        rec = stored[uuid]
        rec["last_seen"] = now
        rec.setdefault("history", [])
        # Security-relevant rotations: record old->new and advance the stored value.
        for field in TRANSIENT_FIELDS:
            new_val = dev.get(field)
            if new_val is not None and new_val != rec.get(field):
                rec["history"].append(
                    {"field": field, "old": rec.get(field), "new": new_val, "at": now}
                )
                rec[field] = new_val
        # Informational fields: keep current, no history.
        for field in _INFO_FIELDS:
            new_val = dev.get(field)
            if new_val is not None and new_val != rec.get(field):
                rec[field] = new_val
    return reg


def save(path, registry):
    """Atomically write the registry as UTF-8 (no BOM) with a trailing newline.

    Writes a temp file in the same directory then os.replace()s it into place, so
    a crash mid-write never leaves a half-written registry.
    """
    path = os.fspath(path)
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".smartlife-registry-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(registry, f, indent=2, ensure_ascii=False)
            f.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def record(devices, path=DEFAULT_PATH, now=None):
    """Convenience for the reader tool: load -> diff -> update -> save.

    Returns the diff report (computed against the state BEFORE this read) so the
    caller can print what changed; the updated registry is already on disk.
    """
    now = now or _utcnow()
    registry = load(path)
    report = diff(registry, devices, now=now)
    save(path, update(registry, devices, now=now))
    return report


def _mask(value, show):
    if value is None:
        return "<none>"
    return str(value) if show else "<redacted>"


def format_report(report, show_secrets=False):
    """Compact, skimmable summary of a diff report; masks key VALUES by default."""
    counts = {k: len(report.get(k, [])) for k in
              ("new", "changed", "unchanged", "missing", "no_uuid")}
    lines = [
        "Device registry: {new} new, {changed} changed, {unchanged} unchanged, "
        "{missing} missing, {no_uuid} without uuid".format(**counts)
    ]

    for e in report.get("new", []):
        lines.append("  NEW      {}  devId={}  name={}".format(
            e.get("uuid"), e.get("devId"), e.get("name")))

    for e in report.get("changed", []):
        parts = []
        for field, chg in e.get("changed_fields", {}).items():
            if field in _SECRET_FIELDS:
                parts.append("{}: {}->{}".format(
                    field, _mask(chg.get("old"), show_secrets),
                    _mask(chg.get("new"), show_secrets)))
            else:
                parts.append("{}: {}->{}".format(field, chg.get("old"), chg.get("new")))
        lines.append("  CHANGED  {}  name={}  [{}]".format(
            e.get("uuid"), e.get("name"), ", ".join(parts)))
        if e.get("name_changed"):
            nc = e["name_changed"]
            lines.append("           name: {!r}->{!r} (info)".format(nc.get("old"), nc.get("new")))

    for e in report.get("missing", []):
        lines.append("  MISSING  {}  name={}".format(e.get("uuid"), e.get("name")))

    for e in report.get("no_uuid", []):
        lines.append("  NO-UUID  name={}  devId={} (skipped -- no stable id)".format(
            e.get("name"), e.get("devId")))

    return "\n".join(lines)


def _cmd_show(path, show_secrets):
    try:
        reg = load(path)
    except RegistryError as e:
        print("ERROR: %s" % e, file=sys.stderr)
        return 1
    devices = reg.get("devices", {})
    print("Registry {} -- {} device(s), schema {}".format(
        path, len(devices), reg.get("schema_version")))
    for uuid, rec in sorted(devices.items()):
        hist = rec.get("history", [])
        print("  {}  devId={}  name={}".format(uuid, rec.get("devId"), rec.get("name")))
        print("      last_seen={}  first_seen={}".format(
            rec.get("last_seen"), rec.get("first_seen")))
        print("      localKey={}  secKey={}".format(
            _mask(rec.get("localKey"), show_secrets), _mask(rec.get("secKey"), show_secrets)))
        if hist:
            fields = sorted({h.get("field") for h in hist})
            print("      key history: {} rotation(s) [{}]".format(len(hist), ", ".join(fields)))
        else:
            print("      key history: none")


def _self_test():
    """Offline self-test over a temp dir with synthetic devices only."""
    results = []

    def check(name, cond):
        cond = bool(cond)
        results.append(cond)
        print("[{}] {}".format("PASS" if cond else "FAIL", name))

    tmpdir = tempfile.mkdtemp(prefix="smartlife-selftest-")
    try:
        path = os.path.join(tmpdir, "reg.json")
        T0 = "2026-01-01T00:00:00Z"

        # Synthetic records only -- invented uuids/keys, no real data.
        d1 = {"uuid": "uuid-AAAA", "devId": "dev-A-1", "name": "Plug A",
              "localKey": "lkA1", "secKey": "skA1", "productKey": "pkA", "mac": "aa:bb:cc"}
        d2 = {"uuid": "uuid-BBBB", "devId": "dev-B-1", "name": "Plug B",
              "localKey": "lkB1", "secKey": "skB1"}

        # 1. first sight -> all new
        rep = record([d1, d2], path=path, now=T0)
        check("first sight: 2 new",
              len(rep["new"]) == 2 and not rep["changed"] and not rep["unchanged"])
        reg = load(path)
        check("load after save: schema + 2 devices",
              reg["schema_version"] == SCHEMA_VERSION and len(reg["devices"]) == 2)
        check("first_seen/last_seen set on new device",
              reg["devices"]["uuid-AAAA"]["first_seen"] == T0
              and reg["devices"]["uuid-AAAA"]["last_seen"] == T0)

        # 2. re-record identical -> all unchanged, last_seen bumped, no history
        rep = record([d1, d2], path=path, now="2026-01-02T00:00:00Z")
        check("re-record identical: 2 unchanged",
              len(rep["unchanged"]) == 2 and not rep["changed"] and not rep["new"])
        reg = load(path)
        check("last_seen advanced, first_seen stable, history empty",
              reg["devices"]["uuid-AAAA"]["last_seen"] == "2026-01-02T00:00:00Z"
              and reg["devices"]["uuid-AAAA"]["first_seen"] == T0
              and reg["devices"]["uuid-AAAA"]["history"] == [])

        # 3. localKey rotation -> flagged changed, history appended
        d1b = dict(d1, localKey="lkA2")
        rep = record([d1b, d2], path=path, now="2026-01-03T00:00:00Z")
        chg = rep["changed"]
        check("localKey change flagged",
              len(chg) == 1 and chg[0]["uuid"] == "uuid-AAAA"
              and "localKey" in chg[0]["changed_fields"])
        check("localKey old/new carried in report",
              chg[0]["changed_fields"]["localKey"] == {"old": "lkA1", "new": "lkA2"})
        reg = load(path)
        hist = reg["devices"]["uuid-AAAA"]["history"]
        check("history record appended for localKey",
              len(hist) == 1 and hist[0] == {"field": "localKey", "old": "lkA1",
                                             "new": "lkA2", "at": "2026-01-03T00:00:00Z"})
        check("stored localKey advanced", reg["devices"]["uuid-AAAA"]["localKey"] == "lkA2")

        # 4. devId rotation -> flagged changed
        d1c = dict(d1b, devId="dev-A-2")
        rep = record([d1c, d2], path=path, now="2026-01-04T00:00:00Z")
        chg = rep["changed"]
        check("devId change flagged",
              len(chg) == 1 and "devId" in chg[0]["changed_fields"])
        reg = load(path)
        check("history now has 2 rotations",
              len(reg["devices"]["uuid-AAAA"]["history"]) == 2)

        # 5. device drops out -> missing, but retained with its old last_seen
        rep = record([d1c], path=path, now="2026-01-05T00:00:00Z")
        check("dropped device reported missing",
              len(rep["missing"]) == 1 and rep["missing"][0]["uuid"] == "uuid-BBBB")
        reg = load(path)
        check("missing device retained with prior last_seen",
              "uuid-BBBB" in reg["devices"]
              and reg["devices"]["uuid-BBBB"]["last_seen"] == "2026-01-04T00:00:00Z")

        # 6. record with no uuid -> no_uuid, never guessed at
        rep = diff(load(path), [{"name": "ghost", "devId": "dev-X"}])
        check("record without uuid -> no_uuid",
              len(rep["no_uuid"]) == 1 and rep["no_uuid"][0]["devId"] == "dev-X")

        # 7. name-only change -> informational, stays unchanged
        d1d = dict(d1c, name="Plug A (renamed)")
        rep = diff(load(path), [d1d])
        check("name-only change -> unchanged + name_changed note",
              not rep["changed"] and len(rep["unchanged"]) == 1
              and rep["unchanged"][0].get("name_changed")
                  == {"old": "Plug A", "new": "Plug A (renamed)"})

        # 8. MISSING is the only case that means "no registry yet". A file that
        #    EXISTS but is corrupt/empty/wrong-schema must raise, not silently
        #    return empty -- a caller that then calls save() would overwrite
        #    real history with a blank file (R25).
        check("missing file -> empty registry",
              load(os.path.join(tmpdir, "does-not-exist.json")) == _empty_registry())

        with open(path, "w", encoding="utf-8") as f:
            f.write("{not valid json at all ")
        try:
            load(path)
            r8a = False
        except RegistryError:
            r8a = True
        check("corrupt (existing) file -> raises, not empty", r8a)

        open(path, "w").close()
        try:
            load(path)
            r8b = False
        except RegistryError:
            r8b = True
        check("empty (existing) file -> raises, not empty", r8b)

        with open(path, "w", encoding="utf-8") as f:
            json.dump({"schema_version": 999, "devices": {}}, f)
        try:
            load(path)
            r8c = False
        except RegistryError:
            r8c = True
        check("wrong schema -> raises, not empty", r8c)

        # 9. atomic save round-trips equal; no BOM; trailing newline
        built = update(_empty_registry(), [d1, d2], now=T0)
        p2 = os.path.join(tmpdir, "round.json")
        save(p2, built)
        check("atomic save round-trips equal", load(p2) == built)
        with open(p2, "rb") as f:
            raw = f.read()
        check("file has no BOM", not raw.startswith(b"\xef\xbb\xbf"))
        check("file ends with newline", raw.endswith(b"\n"))

        # 10. diff really is pure (no mutation of the registry it was given)
        snapshot = load(p2)
        before = copy.deepcopy(snapshot)
        _ = diff(snapshot, [dict(d1, localKey="would-rotate"), {"devId": "nope"}])
        check("diff does not mutate its registry", snapshot == before)

    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    ok = all(results)
    print("SELF-TEST {}".format("GREEN" if ok else "RED"))
    return 0 if ok else 2


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Local uuid-keyed registry of Smart Life devices and their "
                    "rotating keys (KEY-MAP.md §3). Operator-local; gitignore the "
                    "data file.")
    parser.add_argument("--self-test", action="store_true",
                        help="run the offline self-test (synthetic data, temp dir)")
    parser.add_argument("--show", nargs="?", const=DEFAULT_PATH, metavar="PATH",
                        help="pretty-print the stored registry (default: %s)" % DEFAULT_PATH)
    parser.add_argument("--show-secrets", action="store_true",
                        help="reveal real key values (default: masked)")
    args = parser.parse_args(argv)

    if args.self_test:
        return _self_test()
    if args.show is not None:
        return _cmd_show(args.show, args.show_secrets)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
