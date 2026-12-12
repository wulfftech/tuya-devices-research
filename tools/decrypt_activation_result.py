#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Decrypt EVERY Tuya inner-cipher `result` blob in a PSK dump dir, trying each
candidate inner key, and print the ones whose GCM tag verifies.

The activation call (63019) is keyed by the factory-provisioned `gw_bi.auth_key`
(first 16 ASCII bytes) because `gw_ai.key` does not exist yet at that point;
post-activation calls use `gw_ai.key`. Blob layout: base64 of
iv(12) || ct || tag(16). Offline only; no device contact.

Fill KEYS with the candidate inner keys you hold for your own device. The
values below are placeholders.
"""
import base64
import glob
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidTag

KEYS = {
    "auth_key[:16]": b"EXAMPLEauthkey16",
    "secKey": "0123456789abcdef".encode(),
}


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "."
    needle = sys.argv[2] if len(sys.argv) > 2 else None
    for f in sorted(glob.glob(d + r"\*")):
        data = open(f, "rb").read()
        txt = data.decode("latin1", "replace")
        pos = 0
        n = 0
        while True:
            i = txt.find('"result":"', pos)
            if i < 0:
                break
            pos = i + 10
            j = txt.find('"', pos)
            b64 = txt[pos:j]
            pos = j
            n += 1
            try:
                raw = base64.b64decode(b64)
            except Exception:  # noqa: BLE001
                continue
            iv, ct, tag = raw[:12], raw[12:-16], raw[-16:]
            for label, key in KEYS.items():
                try:
                    dec = Cipher(algorithms.AES(key), modes.GCM(iv, tag)).decryptor()
                    pt = dec.update(ct) + dec.finalize()
                except InvalidTag:
                    continue
                s = pt.decode("utf-8", "replace")
                if needle and needle not in s:
                    print("== %s #%d [%s] (no %r in body, skipping)" % (
                        f.split("\\")[-1], n, label, needle))
                    break
                print("== %s #%d [%s]" % (f.split("\\")[-1], n, label))
                print(s[:900])
                print()
                break
        if n:
            print("-- %s: %d result blobs scanned\n" % (f.split("\\")[-1], n))


if __name__ == "__main__":
    main()
