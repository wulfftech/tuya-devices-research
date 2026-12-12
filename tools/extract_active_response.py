#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Extract a device's activation (63019) responses from a PSK-decrypt stdout
capture and decrypt their inner-cipher `result` blobs with auth_key[:16].

The capture tool prints each TLS record's bytes as a `hex : <hex>` line; this
re-assembles the cloud->dev byte stream that follows each `tuya.device.active`
request, pulls every base64 `result` blob, and AES-128-GCM-decrypts it under the
factory-provisioned gw_bi.auth_key[:16] (the activation inner key - gw_ai.key
does not exist yet at that point). Offline only; no device contact.

AUTH_KEY below is a placeholder. Set it to your device's auth_key[:16].
"""
import base64
import re
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

AUTH_KEY = b"EXAMPLEauthkey16"  # gw_bi.auth_key[:16], factory-burned, stable
REC_RE = re.compile(r"\[(cloud->dev|dev->cloud) rec (\d+)\] APPLICATION DATA \d+ B\s+hex : ([0-9a-f]+)")
RESULT_RE = re.compile(rb'"result":"([A-Za-z0-9+/=]+)"')


def read_text(path):
    raw = open(path, "rb").read()
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16")
    for enc in ("utf-8", "latin1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("latin1", "replace")


def main():
    txt = read_text(sys.argv[1])
    blocks = re.split(r"={20,}", txt)
    for b in blocks:
        if "tuya.device.active" not in b:
            continue
        recs = REC_RE.findall(b)
        stream = b""
        seen = False
        for direction, _n, hx in recs:
            raw = bytes.fromhex(hx)
            if direction == "dev->cloud" and b"tuya.device.active" in raw:
                seen = True
                stream = b""
                continue
            if seen and direction == "cloud->dev":
                stream += raw
        if not stream:
            continue
        for m in RESULT_RE.finditer(stream):
            raw2 = base64.b64decode(m.group(1))
            iv, ct, tag = raw2[:12], raw2[12:-16], raw2[-16:]
            try:
                dec = Cipher(algorithms.AES(AUTH_KEY), modes.GCM(iv, tag)).decryptor()
                pt = dec.update(ct) + dec.finalize()
            except InvalidTag:
                print("!! a result blob did not verify under auth_key (len %d)" % len(raw2))
                continue
            print("=== 63019 RESPONSE DECRYPTED ===")
            print(pt.decode("utf-8", "replace"))
            print()


if __name__ == "__main__":
    main()
