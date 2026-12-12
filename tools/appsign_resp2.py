"""Offline oracle battery for a thing.m.device.get response.

Response: {"t": T, "sign": S(32 hex), "result": B64(blob)}.
blob framing (the response decryptor native): iv(12) || ct || tag(16), key =
first 16 bytes of decryptResponseData's arg0. Two independent oracles:

  1. sign: md5-formula battery over known values (sid/t/result/appid/secret).
  2. GCM: key-candidate battery, iv=blob[:12].

No network, no harness needed (candidates that require native-derived
values are passed in).

The constants below are placeholders. Replace them with the t/sign/result
from your own captured response and the session values that go with it.
"""
import base64
import hashlib
import json
import sys
from itertools import permutations

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

T = '1700000000'
SIGN = '00000000000000000000000000000000'
RESULT_B64 = 'ZXhhbXBsZQ=='                         # base64 of your captured blob
SID = 'azEXAMPLE000000000CexampleSESSIONid00000000000000000000'
APP_ID = 'ekmnwp9f5pnh3trdtpgy'
APP_SECRET = 'r3me7ghmxjevrvnpemwmhw3fxtacphyg'
CHKEY = '00000000'
RQID = '00000000-0000-0000-0000-000000000000'
BODY_KEY_HEX = '0000000000000000'     # getEncryptoKey(rid, null), the failed one
DEV_ID = 'exampledevid1234567890'

blob = base64.b64decode(RESULT_B64)


def md5s(s):
    if isinstance(s, str):
        s = s.encode('utf-8')
    return hashlib.md5(s).hexdigest()


# ---------- oracle 1: response sign formulas ----------
atoms = {
    'sid': SID, 't': T, 'result': RESULT_B64, 'appid': APP_ID,
    'secret': APP_SECRET, 'chkey': CHKEY, 'rid': RQID, 'bodykey': BODY_KEY_HEX,
    'devid': DEV_ID, 'sign': '', 'blob': blob, 'sid16': SID[:16],
    'bodykey_bytes': bytes.fromhex(BODY_KEY_HEX),
}
formulas = []
for a, b in permutations(sorted(k for k in atoms
                                if not isinstance(atoms[k], bytes)), 2):
    formulas.append(('md5(%s+%s)' % (a, b), lambda a=a, b=b:
                     md5s(str(atoms[a]) + str(atoms[b]))))
    formulas.append(('md5(%s||%s)' % (a, b), lambda a=a, b=b:
                     md5s(str(atoms[a]) + '||' + str(atoms[b]))))
for a in sorted(k for k in atoms if not isinstance(atoms[k], bytes)):
    formulas.append(('md5(%s)' % a, lambda a=a: md5s(str(atoms[a]))))
for a, b, c in [('sid', 't', 'result'), ('result', 't', 'sid'),
                ('sid', 't', 'bodykey'), ('secret', 'sid', 't'),
                ('t', 'sid', 'secret'), ('appid', 'sid', 't')]:
    formulas.append(('md5(%s+%s+%s)' % (a, b, c), lambda a=a, b=b, c=c:
                     md5s(str(atoms[a]) + str(atoms[b]) + str(atoms[c]))))

sign_hits = []
for name, fn in formulas:
    try:
        if fn() == SIGN:
            sign_hits.append(name)
    except Exception:
        pass
print('sign oracle: %d hits %s' % (len(sign_hits), sign_hits))

# ---------- oracle 2: GCM decrypt battery ----------
keys = set()


def add_key(k):
    if isinstance(k, str):
        kb = k.encode('latin1')
    else:
        kb = k
    if len(kb) in (16, 24, 32):
        keys.add(kb)


for name, v in atoms.items():
    if isinstance(v, bytes):
        add_key(v)
        add_key(v[:16])
        continue
    add_key(v[:16])
    add_key(v[-16:] if len(v) >= 16 else v)
    add_key(md5s(v)[:16])
    add_key(bytes.fromhex(md5s(v))[:16])
    add_key(hashlib.sha256(v.encode()).digest()[:16])
    add_key(md5s(v)[:16].encode())
# cross terms
for a, b in [('sid', 't'), ('t', 'sid'), ('secret', 'sid'),
             ('sid', 'secret'), ('secret', 't'), ('t', 'secret'),
             ('sid', 'chkey'), ('chkey', 'sid'), ('rid', 'sid'),
             ('sid', 'rid'), ('secret', 'appid'), ('appid', 'secret'),
             ('sid', 'result'), ('secret', 't'), ('t', 'result')]:
    combo = str(atoms[a]) + str(atoms[b])
    add_key(md5s(combo)[:16])
    add_key(bytes.fromhex(md5s(combo))[:16])
    add_key(combo[:16])
# response sign as key material (32 hex / raw bytes)
add_key(SIGN[:16])
add_key(SIGN[-16:])
add_key(bytes.fromhex(SIGN)[:16])
add_key(md5s(SIGN)[:16])

ok = []
for k in sorted(keys):
    label, (iv, ct) = 'binary', (blob[:12], blob[12:])
    try:
        pt = AESGCM(k).decrypt(iv, ct, None)
    except Exception:
        continue
    ok.append((k, pt))

print('gcm oracle: %d hits' % len(ok))
for k, pt in ok:
    print('key=%r' % k)
    print('plaintext: %s' % pt.decode('utf-8', 'replace')[:600])
    try:
        j = json.loads(pt)
        print('JSON keys:', list(j.keys()))
        print(json.dumps(j, indent=2, ensure_ascii=False))
    except Exception:
        pass

sys.exit(0 if (sign_hits or ok) else 2)
