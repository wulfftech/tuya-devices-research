"""Assemble an atop /api.json request offline.

Builds an atop request shape per the dex: URL params from
initUrlParams + ApiParams.refreshDeviceId; body encrypted with the native
getEncryptoKey(requestId, ecode) AES key via
AesGcmUtil.encryptBytes2BytesAppendNonce (AES-GCM, 12 random nonce bytes
prepended, 16-byte tag, no AAD), base64; sign map = URL params + time + sid +
postData, allow-listed, sorted, `k=v` joined `||` (no trailing), postData
replaced by swapSignString(md5-as-32-lowercase-hex).  The `sign` is produced by
executing the vendor's own native signer inside tools/appsign_emu.py.

Extension: the body is no longer hardcoded to `{"gid": N}`.  Body
selection (first match wins): --body RAW_JOSN | --body-dev-id DEV
(`{"devId": "..."}` -- e.g. thing.m.device.get) | --gid N (`{"gid": N}`) | none
(body-less request, no postData in sign or form).

Values only ever go to stdout; nothing is written to a file.

Usage:
    python tools/appsign_build.py --gid 123456 --sid SID --time 1761000000 \
        [--ecode ECODE | --ecode -] [--device-id DEV] [--show-secrets]
    python tools/appsign_build.py --api thing.m.device.get --api-version 4.1 \
        --body-dev-id DEVID --sid SID --time 1761000000 [--ecode ECODE| -]
    python tools/appsign_build.py --self-test
"""

import argparse
import base64
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import appsign_emu as emu  # noqa: E402

ALLOW_LIST = ['a', 'v', 'lat', 'lon', 'lang', 'deviceId', 'appVersion', 'ttid',
              'isH5', 'h5Token', 'os', 'clientId', 'postData', 'time',
              'requestId', 'et', 'n4h5', 'sid', 'chKey', 'sp']

APK_DEFAULT = emu.APK_DEFAULT
CERT_DEFAULT = emu.CERT_DEFAULT
SEC_DEFAULT = emu.SEC_DEFAULT
ALG_DEFAULT = emu.ALG_DEFAULT

APP_ID_DEFAULT = 'ekmnwp9f5pnh3trdtpgy'      # BuildConfig.THING_SMART_APPKEY
APP_SECRET_DEFAULT = 'r3me7ghmxjevrvnpemwmhw3fxtacphyg'  # BuildConfig.THING_SMART_SECRET
APP_VERSION_DEFAULT = '7.12.0'               # BuildConfig.VERSION_NAME
TTID_DEFAULT = 'smartlife'                   # BuildConfig.THING_SMART_TTID


def md5_as_hex(s):
    """MD5Util.md5AsBase64 (dex) actually returns 32 lowercase hex chars."""
    return hashlib.md5(s.encode('utf-8')).hexdigest()


def swap_sign_string(s):
    """ThingApiSignManager.swapSignString: [8:16]+[0:8]+[24:32]+[16:24]."""
    return s[8:16] + s[0:8] + s[24:32] + s[16:24]


def build_harness(args):
    assets = emu.load_assets(args.apk,
                             ['t_s.bmp', 't_s_daily.bmp', 'fixed_key.bmp',
                              'tecrkcehc_ext'])
    cert = open(args.cert, 'rb').read() if os.path.exists(args.cert) else b''
    h = emu.Harness(args.sec, args.alg, assets, cert_der=cert)
    h.call(h.sec.base + h.sec.defined['JNI_OnLoad'], (h.jni.vm, 0))
    rc0, _ = h.command(0, args.app_secret, args.app_id, md=args.md)
    if rc0 != 0 or h.cache_state() == 'empty':
        raise RuntimeError('cmd0 failed (rc=%s)' % rc0)
    return h


def build_url_params(args, request_id):
    """initUrlParams (ThingApiParams) + ApiParams.refreshDeviceId."""
    p = {}
    p['clientId'] = args.app_id
    p['os'] = 'Android'
    p['appVersion'] = args.app_version
    p['lang'] = args.lang
    p['sdkVersion'] = args.sdk_version
    if args.device_core_version:
        p['deviceCoreVersion'] = args.device_core_version
    p['ttid'] = args.ttid
    p['osSystem'] = args.os_system
    p['requestId'] = request_id
    p['platform'] = args.platform
    p['timeZoneId'] = args.time_zone_id
    p['et'] = args.et
    if args.et == '3':
        p['cp'] = 'gzip'
    p['channel'] = args.channel
    if args.app_rn_version:
        p['appRnVersion'] = args.app_rn_version
    biz = {'customDomainSupport': '1'}
    if args.sdk_int:
        biz['sdkInt'] = str(args.sdk_int)
    if args.brand:
        biz['brand'] = args.brand
    p['bizData'] = json.dumps(biz, separators=(',', ':'))
    if args.device_id:
        p['deviceId'] = args.device_id
    return p


def wire_api_name(api):
    """checkAPIName (ThingApiParams): thing.* -> smartlife.*."""
    if api.startswith('thing'):
        return api.replace('thing', 'smartlife', 1)
    return api


def build_body_json(args):
    """Body selection: --body > --body-dev-id > --gid > None (body-less)."""
    if args.body:
        return args.body, 'raw --body'
    if args.body_dev_id:
        return json.dumps({'devId': args.body_dev_id},
                          separators=(',', ':')), '--body-dev-id'
    if args.gid is not None:
        return json.dumps({'gid': args.gid},
                          separators=(',', ':')), '--gid'
    return None, 'body-less'


def self_test(args):
    """Offline self-consistency of the assembler itself (no network use)."""
    ok = True
    h = build_harness(args)
    rid = 'selftest-0001'

    # 1. known sign vector for the vendor library
    rc, out = h.sign('a=android||v=7.12.0||', md=args.md)
    vec = '88296a57f573002df84d343c22996dec87548da549ce913c1d97e4587c41324d'
    print('sign-vector       : %s' % ('OK' if out == vec else 'FAIL %r' % out))
    ok &= (out == vec)

    # 2. body encrypt/decrypt round-trip for each body shape
    for label, body in [('raw', '{"a":1}'), ('devId', '{"devId":"sintest"}'),
                        ('gid', '{"gid":77}')]:
        key = h.get_encrypto_key(rid, None)
        blob = h.aes_gcm_encrypt_append_nonce(key, body.encode('utf-8'))
        back = h.aes_gcm_decrypt_appended_nonce(key, blob)
        rt = back == body.encode('utf-8')
        print('round-trip %-6s  : %s (%d bytes b64-input)'
              % (label, 'OK' if rt else 'FAIL', len(blob)))
        ok &= rt

    # 3. sign determinism on identical canonical input within one process
    rc1, s1 = h.sign('a=x||v=1||', md=args.md)
    rc2, s2 = h.sign('a=x||v=1||', md=args.md)
    print('sign-determinism  : %s' % ('OK' if s1 == s2 and s1 else 'FAIL'))
    ok &= (s1 == s2 and bool(s1))

    # 4. api-name rewrite matches checkAPIName
    print('api-rewrite       : %s' %
          ('OK' if wire_api_name('thing.m.device.get') == 'smartlife.m.device.get'
           and wire_api_name('m.life.x') == 'm.life.x' else 'FAIL'))
    ok &= (wire_api_name('thing.m.device.get') == 'smartlife.m.device.get'
           and wire_api_name('m.life.x') == 'm.life.x')

    print('SELF-TEST %s' % ('GREEN' if ok else 'RED'))
    return 0 if ok else 1


def masked(s):
    return '<len=%d>' % len(s) if s else s


def main():
    ap = argparse.ArgumentParser(description='offline atop request assembler')
    ap.add_argument('--api', default='m.life.my.group.device.list')
    ap.add_argument('--api-version', default='2.2')
    ap.add_argument('--gid', type=int, default=None)
    ap.add_argument('--body', default=None,
                    help='raw JSON body verbatim (highest priority)')
    ap.add_argument('--body-dev-id', default=None,
                    help='body {"devId": X} (e.g. thing.m.device.get 4.1)')
    ap.add_argument('--sid', default=None)
    ap.add_argument('--ecode', default=None, help='"-" for null ecode')
    ap.add_argument('--device-id', default='')
    ap.add_argument('--lang', default='en')
    ap.add_argument('--app-version', default=APP_VERSION_DEFAULT)
    ap.add_argument('--app-id', default=APP_ID_DEFAULT)
    ap.add_argument('--app-secret', default=APP_SECRET_DEFAULT)
    ap.add_argument('--md', type=int, default=0)
    ap.add_argument('--ttid', default=TTID_DEFAULT)
    ap.add_argument('--sdk-version', default='5.10.0')
    ap.add_argument('--device-core-version', default='')
    ap.add_argument('--os-system', default='15')
    ap.add_argument('--platform', default='Pixel 6')
    ap.add_argument('--time-zone-id', default='Australia/Sydney')
    ap.add_argument('--et', default='3')
    ap.add_argument('--channel', default='sdk')
    ap.add_argument('--app-rn-version', default='')
    ap.add_argument('--sdk-int', default='34')
    ap.add_argument('--brand', default='google')
    ap.add_argument('--ch-key', default=None)
    ap.add_argument('--time', type=int, default=None)
    ap.add_argument('--request-id', default='11111111-2222-3333-4444-555555555555')
    ap.add_argument('--apk', default=APK_DEFAULT)
    ap.add_argument('--cert', default=CERT_DEFAULT)
    ap.add_argument('--sec', default=SEC_DEFAULT)
    ap.add_argument('--alg', default=ALG_DEFAULT)
    ap.add_argument('--show-secrets', action='store_true',
                    help='print ids/values verbatim (default: masked)')
    ap.add_argument('--urlencode', action='store_true',
                    help='also print the form body x-www-form-urlencoded')
    ap.add_argument('--self-test', action='store_true',
                    help='offline consistency checks only (synthetic values)')
    args = ap.parse_args()

    if args.self_test:
        sys.exit(self_test(args))

    if not args.sid or args.time is None:
        ap.error('--sid and --time are required unless --self-test')

    request_id = args.request_id
    ecode = None if args.ecode in ('-', None) else args.ecode

    h = build_harness(args)

    # 1. body: select, then (if a body exists) native key + encrypt + b64
    body_json, body_src = build_body_json(args)
    rt = True
    if body_json is not None:
        key = h.get_encrypto_key(request_id, ecode)
        if not key:
            print('native getEncryptoKey returned nothing', file=sys.stderr)
            return 1
        blob = h.aes_gcm_encrypt_append_nonce(key, body_json.encode('utf-8'))
        b64 = base64.b64encode(blob).decode('ascii')
        back = h.aes_gcm_decrypt_appended_nonce(key, blob)
        rt = back == body_json.encode('utf-8')
    else:
        key = b64 = None

    # 2. native chKey: getChKey(context, appid bytes)
    ch_key = args.ch_key if args.ch_key is not None else h.get_ch_key(args.app_id)
    if not ch_key:
        print('native getChKey returned empty; per initUrlParams the app '
              'would then omit chKey from the param set', file=sys.stderr)

    # 3. assemble sign map: URL params + a/v overwrite + sid + time + postData
    params = build_url_params(args, request_id)
    if ch_key:
        params['chKey'] = ch_key
    params['a'] = wire_api_name(args.api)
    params['v'] = args.api_version
    params['sid'] = args.sid
    params['time'] = str(args.time)
    if b64 is not None:
        params['postData'] = b64

    signed = []
    for k in sorted(params.keys()):
        if k not in ALLOW_LIST or not params.get(k):
            continue
        v = params[k]
        if k == 'postData':
            v = swap_sign_string(md5_as_hex(v))
        signed.append(k + '=' + v)
    sign_input = '||'.join(signed)

    rc = rc2 = 0
    for _ in range(2):
        rcx, outx = h.sign(sign_input, md=args.md)
        if not (isinstance(outx, str) and len(outx) == 64):
            print('native sign failed rc=%s out=%r' % (rcx, outx), file=sys.stderr)
            return 1
        if rc == 0:
            rc, sign = rcx, outx

    # 4. consistency: re-sign the canonical string reconstructed from the
    #    final form body and require the same digest
    reres = []
    for k in sorted(params.keys()):
        if k not in ALLOW_LIST or not params.get(k):
            continue
        v = params[k]
        reres.append(k + '=' + (swap_sign_string(md5_as_hex(v))
                                if k == 'postData' else v))
    _, out2 = h.sign('||'.join(reres), md=args.md)
    res_ok = (out2 == sign)

    form = dict(params)
    form['sign'] = sign

    show = args.show_secrets

    def vshow(k, v):
        if v is None or v == '':
            return '(omitted/empty)'
        if k == 'sign' and not show:
            return masked(v)
        if not show and len(v) > 3 and k in ('sid', 'ecode'):
            return masked(v)
        return v

    print('== request envelope ==')
    print('host/url   : https://a1-us.lifeaiot.com/api.json '
          '(empty query string per getRequestUrl())')
    wire = wire_api_name(args.api)
    print('api        : %s%s  v=%s  et=%s'
          % (args.api,
             (' (wire name: %s, checkAPIName)' % wire) if wire != args.api else '',
             args.api_version, args.et))
    print('request_id : %s' % request_id)
    print('ecode      : %s' % ('null' if ecode is None else masked(ecode)))
    print('chKey      : %s' % (ch_key if show else masked(ch_key)))
    print('body source: %s' % body_src)
    if body_json is not None:
        if show:
            print('body JSON  : %s' % body_json)
            print('body key   : %d bytes, hex %s (ascii %r)'
                  % (len(key), key.hex(), key))
            print('body b64   : %s' % b64)
        else:
            print('body JSON  : <len=%d>' % len(body_json))
            print('body key   : %d bytes (native getEncryptoKey)' % len(key))
            print('body b64   : <len=%d>' % len(b64))
        print('self-check : postData decrypt %s'
              % ('round-trips' if rt else 'MISMATCH'))
    print('resign     : %s' % ('OK (params->canonical->sign reproduces)' if res_ok
                             else 'MISMATCH %r vs %r' % (out2, sign)))
    if not (rt and res_ok):
        return 1
    print('\n== sign input (%d chars) ==' % len(sign_input))
    if show:
        print(sign_input)
    else:
        first = sign_input.split('||')[0]
        parts = sign_input.split('||')
        print('first=%r ... %d parts (values masked; use --show-secrets for full)'
              % (first, len(parts)))
    print('signed keys: %s' % ' '.join(k.split('=')[0] for k in sign_input.split('||')))

    expect = {'a', 'appVersion', 'chKey', 'clientId', 'et', 'lang', 'os',
              'requestId', 'sid', 'time', 'ttid', 'v'}
    if args.device_id:
        expect.add('deviceId')
    if b64 is not None:
        expect.add('postData')
    got = set(k.split('=')[0] for k in signed)
    sign_map_ok = got == expect
    if not sign_map_ok:
        print('SIGN MAP MISMATCH extra=%s missing=%s'
              % (sorted(got - expect), sorted(expect - got)))
    else:
        print('sign input shape: %d keys, sorted allow-list, k=v joined ||, '
              'no trailing ||=OK' % len(got))

    print('\n== POST form body (application/x-www-form-urlencoded values) ==')
    for k in sorted(form.keys()):
        v = form[k]
        if k == 'postData':
            v = '<encrypted b64 body len=%d>' % len(v)
        print('  %-20s %s' % (k, vshow(k, v)))

    if args.urlencode:
        from urllib.parse import quote
        qs = '&'.join('%s=%s' % (k, quote(form[k], safe=''))
                      for k in sorted(form.keys()))
        print('\nform-body (urlencoded):\n' + qs)
    # R36: a SIGN MAP MISMATCH (e.g. an empty getChKey producing a bad form)
    # used to still return 0.
    return 0 if sign_map_ok else 1


if __name__ == '__main__':
    sys.exit(main())
