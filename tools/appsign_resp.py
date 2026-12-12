"""Drive the registered native decryptResponseData(String, String) offline.

The approved thing.m.device.get response is {"t": ..., "sign": "<32 hex>",
"result": "<base64>"}. The request's own body key fails the GCM tag
(InvalidTag), so the response is encrypted under a separate decryptor. No
Java-side callers of decryptResponseData exist in the decompiled sources, so
the argument order is established by running the native over candidate pairs
rather than by re-reading the disassembly.

Usage (offline, no network):
  python appsign_resp.py --result B64 --t TS --sign HEX \
      [--sid SID] [--rid REQUEST_ID] [--md 0]
Exit 0 = a pair returned JSON; 2 = matrix ran, nothing decoded.
"""
import argparse
import base64
import json
import sys

import appsign_emu as emu

APK = emu.APK_DEFAULT
CERT = emu.CERT_DEFAULT
SEC = emu.SEC_DEFAULT
ALG = emu.ALG_DEFAULT
APP_SECRET = 'r3me7ghmxjevrvnpemwmhw3fxtacphyg'   # BuildConfig.THING_SMART_SECRET
APP_ID = 'ekmnwp9f5pnh3trdtpgy'                  # BuildConfig.THING_SMART_APPKEY


def boot(md):
    assets = emu.load_assets(APK, ['t_s.bmp', 't_s_daily.bmp', 'fixed_key.bmp',
                                   'tecrkcehc_ext'])
    cert = open(CERT, 'rb').read()
    h = emu.Harness(SEC, ALG, assets, cert_der=cert)
    h.call(h.sec.base + h.sec.defined['JNI_OnLoad'], (h.jni.vm, 0))
    rc0, _ = h.command(0, APP_SECRET, APP_ID, md=md)
    if rc0 != 0:
        raise SystemExit('cmd0 failed rc=%s' % rc0)
    return h


def call_decrypt(h, a, b):
    """Return (rc, string-or-None) for decryptResponseData(a, b)."""
    jni = h.jni
    fn = jni.natives['decryptResponseData'][1]
    ja = h.native_string_arg(a) if a is not None else 0
    jb = h.native_string_arg(b) if b is not None else 0
    before = set(jni.handles)
    rc = h.call(fn, (jni.env, 0, ja, jb), timeout=80_000_000)
    if rc:
        ob = jni.handles.get(rc)
        if isinstance(ob, dict) and ob.get('kind') == 'string':
            return rc, ob.get('value')
    for hnd in sorted(set(jni.handles) - before):
        ob = jni.handles[hnd]
        if isinstance(ob, dict) and ob.get('kind') == 'string':
            return rc, ob.get('value')
    return rc, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--result', required=True)
    ap.add_argument('--t', required=True)
    ap.add_argument('--sign', required=True)
    ap.add_argument('--sid', default=None)
    ap.add_argument('--rid', default=None)
    ap.add_argument('--md', type=int, default=0)
    ap.add_argument('--show-trace', action='store_true')
    args = ap.parse_args()

    h = boot(args.md)
    ch = h.get_ch_key(APP_ID)
    print('booted; chKey=%r' % ch)

    # sanity: the native rejects NULL/NULL quickly (guards bogus assumptions)
    rc, out = call_decrypt(h, None, None)
    print('probe(NULL, NULL) -> rc=%s out=%r' % (rc, out))

    pairs = [
        ('result,t',      args.result, args.t),
        ('t,result',      args.t, args.result),
        ('result,sign',   args.result, args.sign),
        ('sign,result',   args.sign, args.result),
        ('result,sid',    args.result, args.sid),
        ('sid,result',    args.sid, args.result),
        ('result,rid',    args.result, args.rid),
        ('rid,result',    args.rid, args.result),
        ('result,chKey',  args.result, ch),
        ('chKey,result',  ch, args.result),
        ('result,NULL',   args.result, None),
        ('NULL,result',   None, args.result),
        ('result,empty',  args.result, ''),
        ('result,t+sign', args.result, args.t + args.sign),
        ('result,sign+t', args.result, args.sign + args.t),
    ]

    decoded = None
    for label, a, b in pairs:
        try:
            rc, out = call_decrypt(h, a, b)
        except Exception as exc:
            print('%-16s -> EXC %r' % (label, exc))
            continue
        note = ''
        if out:
            try:
                j = json.loads(out)
            except Exception:
                j = None
            if j is not None:
                note = '  <<< JSON keys=%s' % list(j.keys())
                decoded = (label, j)
        print('%-16s -> rc=%s out=%s%s'
              % (label, rc, repr(out)[:220] if out else 'NULL', note))
        if decoded:
            break

    if args.show_trace:
        print('--- jni trace tail ---')
        for line in h.jni.trace[-40:]:
            print(' ', line)

    if decoded:
        print('\nDECODED via %s:' % decoded[0])
        print(json.dumps(decoded[1], indent=2, ensure_ascii=False))
        return 0
    print('\nno pair decoded -- matrix exhausted')
    return 2


if __name__ == '__main__':
    sys.exit(main())
