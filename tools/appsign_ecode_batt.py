"""Sign-oracle battery: find the session ecode by testing candidate strings.

For each candidate ecode e: K = native getEncryptoKey(rid, e); the response
sign must equal md5hex("result=" + R + "||t=" + T + "||" + new String(K)).
A hit also decrypts the held response (append-nonce GCM + gunzip).
Offline; one harness boot; no network.

The response constants and the candidate list below are placeholders. Fill in
the t/sign/result and request id from your own capture, and seed CANDIDATES
with the session strings you hold (sid, appId, device id, tokens).
"""
import base64
import gzip
import hashlib
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import appsign_emu as emu

APK = emu.APK_DEFAULT
CERT = emu.CERT_DEFAULT
SEC = emu.SEC_DEFAULT
ALG = emu.ALG_DEFAULT
APP_SECRET = 'r3me7ghmxjevrvnpemwmhw3fxtacphyg'
APP_ID = 'ekmnwp9f5pnh3trdtpgy'

RQID = '00000000-0000-0000-0000-000000000000'
T = '1700000000'
SIGN = '00000000000000000000000000000000'
RESULT_B64 = 'ZXhhbXBsZQ=='                         # base64 of your captured blob

CANDIDATES = [
    # seed with the session-adjacent strings you hold; examples below
    'azEXAMPLE000000000CexampleSESSIONid00000000000000000000',   # sid
    'ekmnwp9f5pnh3trdtpgy',                                        # clientId/appId
    '00000000-0000-0000-0000-000000000000',                       # tid
    'exampletoken1',                                              # gw_wsm token
    'a1a1a1a1a1a1a1a1',                                           # device uuid
    'AU', 'EU', 'EU-PROD',
    '00000000',                                                  # chKey
    'r3me7ghmxjevrvnpemwmhw3fxtacphyg',                          # app secret (shape test)
    'exampledevid1234567890',                                    # devId
]


def main():
    assets = emu.load_assets(APK, ['t_s.bmp', 't_s_daily.bmp', 'fixed_key.bmp',
                                   'tecrkcehc_ext'])
    cert = open(CERT, 'rb').read()
    h = emu.Harness(SEC, ALG, assets, cert_der=cert)
    h.call(h.sec.base + h.sec.defined['JNI_OnLoad'], (h.jni.vm, 0))
    rc0, _ = h.command(0, APP_SECRET, APP_ID, md=0)
    if rc0 != 0:
        return 'cmd0 failed'

    blob = base64.b64decode(RESULT_B64)
    seen = set()
    for cand in CANDIDATES:
        if cand in seen:
            continue
        seen.add(cand)
        key = h.get_encrypto_key(RQID, cand)
        if not key:
            print('%-40r -> NULL key' % cand[:40])
            continue
        kstr = key.decode('latin1')
        pre = 'result=' + RESULT_B64 + '||t=' + T + '||' + kstr
        sig = hashlib.md5(pre.encode()).hexdigest()
        mark = 'HIT' if sig == SIGN else '   '
        print('%s %-40r key=%s sig=%s' % (mark, cand[:40], kstr, sig))
        if sig == SIGN:
            pt = AESGCM(key).decrypt(blob[:12], blob[12:], None)
            try:
                out = gzip.decompress(pt)
            except Exception:
                out = pt
            print('\nECODE FOUND: %r' % cand)
            print('PLAINTEXT:\n%s' % out.decode('utf-8', 'replace'))
            return 0
    print('\nno candidate matched')
    return 2


if __name__ == '__main__':
    sys.exit(main())
