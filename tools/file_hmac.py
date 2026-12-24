#!/usr/bin/env python3
"""Compute the TuyaOS per-image file-HMAC.

    inner    = SHA256(served_file_bytes)          # the FULL served image
    hexstr   = uppercase-hex string of inner      # 64 ASCII chars, 'A'..'F'
    fileHmac = HMAC-SHA256(key=secKey, msg=hexstr)

**Where the digest is checked matters.** The `0x1A` OTA-start command does NOT
evaluate `fileHmac`: a deliberately wrong digest is accepted identically to a computed
one, and both elicit the same chunk-1 request. The comparison is a 32-byte `memcmp`
inside the chunk-ingest routine, and it sits BEHIND an EOF test. So the gate is a
**completion** gate: it is only reachable by a full transfer, never by `--max-chunks 1`.

**Evidence for this construction, stated as it actually is:**

  * POSITIVE, and it is decisive -- it reproduces a device-computed value byte-for-byte.
    Given the device's real secKey, the formula returns exactly the `fileHmac` the
    device itself logged for the same served image. A 256-bit match has no alternative
    explanation. Every competing variant was tested: the raw 32-byte digest, the
    `digest || 32 zero bytes` form, lowercase hex, and truncation to whole 1024-byte
    blocks all fail. **The formula is correct.**
  * The one NEGATIVE on record does not apply to this construction. An earlier live A/B
    rejected a candidate that was the 32-byte file digest followed by 32 zero bytes, not
    a hex string -- the `digest || zeros` form, a different (and wrong) construction that
    nobody had claimed. Its conclusion does not bear on this one.
  * A later claim that the final partial chunk is never hashed, or that the outer is a
    keyed A6 hash, is wrong against the known pair: truncating the image does NOT
    reproduce the target, and plain HMAC-SHA256 does.

**So: the formula is confirmed, and the remaining gap is not the formula.** What has never
happened is supplying this tool's own output at EOF and watching the completion `memcmp`
pass. That needs a full transfer, which is a flash write needing its own sign-off.

`secKey` is `gw_ai["key"]` (post-activation API key, 16 bytes). It is cloud-served, not
fused, and it **rotates per activation** -- read it fresh from the device's KV or the
activation response; do NOT reuse a cached value. Getting this wrong is the single most
likely cause of a rejected digest.

usage:
  python tools/file_hmac.py [--key SECKEY] [--file PATH]
    (with no --file, runs the self-test: the dummy key over a published image)
"""

import argparse
import hashlib
import hmac
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def compute_file_hmac(sec_key: bytes, served_file: bytes) -> bytes:
    """Return the 32-byte fileHmac for a served image.

    `sec_key` may be empty. On an un-activated unit `gw_ai["key"]` does not exist, so the
    key length is 0 and the HMAC reduces to RFC 2104 with a zero-length key (the long-key
    branch is skipped and the XOR loop runs zero times, leaving ipad/opad at 0x36/0x5c).
    That is byte-identical to HMAC over an all-zero 64-byte block.
    """
    inner = hashlib.sha256(served_file).digest()
    hexstr = inner.hex().upper().encode("ascii")  # 64 uppercase hex chars
    return hmac.new(sec_key, hexstr, hashlib.sha256).digest()


DUMMY_KEY = "0123456789abcdef"


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--key", default=None,
                   help="HMAC key: the device's secKey for a real image. Required "
                        "with --file, as a flag, SMARTLIFE_SECKEY, or "
                        "--empty-key -- there is no safe default for a real "
                        "image (R19: it used to silently fall back to the "
                        "self-test's dummy key and print that as if it were "
                        "real). SMARTLIFE_SECKEY avoids putting the real "
                        "secKey on argv (R20). With no --file, omitting it "
                        "runs the self-test against the dummy key.")
    p.add_argument("--empty-key", action="store_true",
                   help="use a zero-length key (the un-activated-unit case); overrides --key")
    p.add_argument("--file", default=None)
    a = p.parse_args()

    key = a.key or os.environ.get("SMARTLIFE_SECKEY")
    if a.file and not key and not a.empty_key:
        p.error("--file requires --key, SMARTLIFE_SECKEY, or --empty-key for an "
                "un-activated unit -- there is no safe default key for a real image")

    if a.file:
        sec = b"" if a.empty_key else key.encode("ascii")
        data = Path(a.file).read_bytes()
        print(compute_file_hmac(sec, data).hex())
        return 0

    # self-test: the dummy key over a published served image, so the
    # construction is proven without restating any device secKey.
    sec = b"" if a.empty_key else (key or DUMMY_KEY).encode("ascii")
    pairs = [
        ("RCZL-r34d-openbeken.bin", "a68b1626e1215c2d16aa0f90513f474b937606d4941b204f9693e29d17e7477b"),
    ]
    all_hit = True
    for name, target in pairs:
        data = (ROOT / "served-images" / name).read_bytes()
        got = compute_file_hmac(sec, data).hex()
        hit = got == target
        all_hit = all_hit and hit
        status = "HIT" if hit else "STALE-FILE (target captured from a different build)"
        print("%-28s %s\n    computed %s\n    target   %s" % (name, status, got, target))
    # R35: a mismatch used to return 0 -- the self-test could not fail.
    return 0 if all_hit else 1


if __name__ == "__main__":
    sys.exit(main())