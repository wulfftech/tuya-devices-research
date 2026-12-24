"""Two-step phone-free login for the Smart Life account.

Dex-grounded flow (LoginWithUsernameModel + UserBusiness):
  step1  thing.m.user.username.token.get  v2.0   (sessionRequire=false)
         postData {"countryCode","username","isUid":false}
         -> TokenBean {publicKey(N decimal), exponent(E decimal), token}
  step2  thing.m.user.uid.password.login  v1.0   (sessionRequire=false)
         postData {"countryCode","uid","passwd": lowerhex(RSA-PKCS1v15(md5hex(pw))),
                   "token","ifencrypt":1,"options":"{\\"group\\": 1}"}
         -> User {.., sid, uid, ecode, ..}

Both responses are et=3 Business envelopes keyed with ecode=NULL
(Business.decryptResponse: !isSessionRequire() -> null), decryptable offline
with the request's own requestId.

Subcommands:
  build1  --time E --request-id UUID            -> urlencoded body (step1)
  build2  --time E --request-id UUID --n N --e E --token T [--password PW]
          (password: --password, else SMARTLIFE_PASSWORD, else a hidden prompt)
  envelope --file resp.json --rid RID [--ecode -|VAL]
          -> sign check + AES-GCM + gunzip, prints JSON
Host for all sends: https://a1-us.lifeaiot.com/api.json (AZ region).
"""
import argparse
import base64
import getpass
import gzip
import hashlib
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

import appsign_build as B
import appsign_emu as emu

COUNTRY = 'US'          # AZ-region-coherent (phoneCode 1 in AMERICA_LIST -> AZ -> a1-us)
USERNAME = 'you@example.com'
WIRE_HOST = 'https://a1-us.lifeaiot.com/api.json'


def _boot(args):
    return B.build_harness(args)


def _sign_map(args, h, request_id, ecode_for_key, body_json):
    """Common: url params + postData + sid only when present; return (sign, form)."""
    params = B.build_url_params(args, request_id)
    ch = args.ch_key if args.ch_key is not None else h.get_ch_key(args.app_id)
    if ch:
        params['chKey'] = ch
    params['a'] = B.wire_api_name(args.api)
    params['v'] = args.api_version
    params['time'] = str(args.time)
    key = None
    if body_json is not None:
        key = h.get_encrypto_key(request_id, ecode_for_key)
        blob = h.aes_gcm_encrypt_append_nonce(key, body_json.encode('utf-8'))
        params['postData'] = base64.b64encode(blob).decode('ascii')
    signed = []
    for k in sorted(params):
        if k not in B.ALLOW_LIST or not params.get(k):
            continue
        v = params[k]
        if k == 'postData':
            v = B.swap_sign_string(B.md5_as_hex(v))
        signed.append(k + '=' + v)
    rc, out = h.sign('||'.join(signed), md=args.md)
    if not (isinstance(out, str) and len(out) == 64):
        raise SystemExit('native sign failed rc=%s out=%r' % (rc, out))
    form = dict(params)
    form['sign'] = out
    return out, form


def _urlencoded(form):
    from urllib.parse import quote
    return '&'.join('%s=%s' % (k, quote(form[k], safe=''))
                    for k in sorted(form))


def cmd_build1(args):
    args.api = 'thing.m.user.username.token.get'
    args.api_version = '2.0'
    body = json.dumps({'countryCode': COUNTRY, 'username': USERNAME,
                       'isUid': False}, separators=(',', ':'))
    h = _boot(args)
    _, form = _sign_map(args, h, args.request_id, None, body)
    print(_urlencoded(form))
    return 0


def cmd_build1e(args):
    """Email family step 1: thing.m.user.email.token.create v1.0."""
    args.api = 'thing.m.user.email.token.create'
    args.api_version = '1.0'
    body = json.dumps({'countryCode': COUNTRY, 'email': USERNAME},
                      separators=(',', ':'))
    h = _boot(args)
    _, form = _sign_map(args, h, args.request_id, None, body)
    print(_urlencoded(form))
    return 0


def resolve_password(args):
    """The Smart Life account password: --password if given, else
    SMARTLIFE_PASSWORD, else a hidden prompt (R11)."""
    if args.password:
        return args.password
    env = os.environ.get('SMARTLIFE_PASSWORD')
    if env:
        return env
    return getpass.getpass('Smart Life account password (input hidden): ')


def _rsa_passwd(args):
    n = int(args.n)
    e = int(args.e)
    pub = rsa.RSAPublicNumbers(e, n).public_key()
    md5pw = hashlib.md5(resolve_password(args).encode('utf-8')).hexdigest()
    ct = pub.encrypt(md5pw.encode('ascii'), padding.PKCS1v15())
    return ct.hex()


def cmd_build2(args):
    args.api = 'thing.m.user.uid.password.login'
    args.api_version = '1.0'
    passwd_hex = _rsa_passwd(args)
    body = json.dumps({'countryCode': COUNTRY, 'uid': USERNAME,
                       'passwd': passwd_hex, 'token': args.token,
                       'ifencrypt': 1,
                       'options': '{"group": 1}'}, separators=(',', ':'))
    h = _boot(args)
    _, form = _sign_map(args, h, args.request_id, None, body)
    print(_urlencoded(form))
    return 0


def cmd_build2e(args):
    """Email family step 2: thing.m.user.email.password.login v3.0."""
    args.api = 'thing.m.user.email.password.login'
    args.api_version = '3.0'
    passwd_hex = _rsa_passwd(args)
    body = json.dumps({'countryCode': COUNTRY, 'email': USERNAME,
                       'passwd': passwd_hex,
                       'options': '{"group": 1}', 'token': args.token,
                       'ifencrypt': 1}, separators=(',', ':'))
    h = _boot(args)
    _, form = _sign_map(args, h, args.request_id, None, body)
    print(_urlencoded(form))
    return 0


def cmd_envelope(args):
    raw = open(args.file, 'rb').read()
    env = json.loads(raw)
    if set(env) >= {'t', 'sign', 'result'}:
        rid = args.rid
        ecode = None if args.ecode in ('-', None) else args.ecode
        args_md = getattr(args, 'md', 0)
        # harness-free: derive key needs native -> boot harness
        ns = argparse.Namespace(apk=args.apk, cert=args.cert, sec=args.sec,
                                alg=args.alg, app_secret=args.app_secret,
                                app_id=args.app_id, md=args_md)
        h = B.build_harness(ns)
        key = h.get_encrypto_key(rid, ecode)
        kstr = key.decode('latin1')
        pre = 'result=%s||t=%s||%s' % (env['result'], env['t'], kstr)
        sig = hashlib.md5(pre.encode()).hexdigest()
        ok = sig.lower() == str(env['sign']).lower()
        print('sign check: %s (want %s)' % ('MATCH' if ok else 'MISMATCH', sig))
        if not ok:
            return 2
        blob = base64.b64decode(env['result'])
        pt = emu.Harness.aes_gcm_decrypt_appended_nonce(key, blob)
        out = pt
        try:
            out = gzip.decompress(pt)
            print('gunzip: OK (%d -> %d bytes)' % (len(pt), len(out)))
        except Exception:
            print('gunzip: not gzipped (raw %d bytes)' % len(pt))
        text = out.decode('utf-8', 'replace')
        print(text)
        return 0
    # plain JSON response (login sometimes returns unencrypted)
    print(raw.decode('utf-8', 'replace'))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--apk', default=B.APK_DEFAULT)
    ap.add_argument('--cert', default=B.CERT_DEFAULT)
    ap.add_argument('--sec', default=B.SEC_DEFAULT)
    ap.add_argument('--alg', default=B.ALG_DEFAULT)
    ap.add_argument('--app-secret', default=B.APP_SECRET_DEFAULT)
    ap.add_argument('--app-id', default=B.APP_ID_DEFAULT)
    ap.add_argument('--md', type=int, default=0)
    ap.add_argument('--ch-key', default=None)
    sub = ap.add_subparsers(dest='cmd', required=True)

    for name in ('build1', 'build1e', 'build2', 'build2e'):
        p = sub.add_parser(name)
        p.add_argument('--time', type=int, required=True)
        p.add_argument('--request-id', required=True)
        p.add_argument('--device-id', default='')
        p.add_argument('--device-core-version', default='')
        p.add_argument('--app-rn-version', default='')
        p.add_argument('--ttid', default='smartlife')
        p.add_argument('--lang', default='en')
        p.add_argument('--app-version', default=B.APP_VERSION_DEFAULT)
        p.add_argument('--sdk-version', default='5.10.0')
        p.add_argument('--os-system', default='15')
        p.add_argument('--platform', default='Pixel 6')
        p.add_argument('--time-zone-id', default='Australia/Sydney')
        p.add_argument('--et', default='3')
        p.add_argument('--channel', default='sdk')
        p.add_argument('--sdk-int', default='34')
        p.add_argument('--brand', default='google')
        if name in ('build2', 'build2e'):
            p.add_argument('--n', required=True)
            p.add_argument('--e', required=True)
            p.add_argument('--token', required=True)
            # R11: this is the Smart Life account password. A required argv
            # flag put it in shell history and the process list. SMARTLIFE_PASSWORD
            # or a hidden prompt now take precedence over passing it on argv at all.
            p.add_argument('--password', default=None,
                          help='Smart Life account password. Prefer SMARTLIFE_PASSWORD '
                               'or the hidden prompt over this flag (shell history, '
                               'process list).')
        p.set_defaults(func={'build1': cmd_build1, 'build1e': cmd_build1e,
                             'build2': cmd_build2, 'build2e': cmd_build2e}[name])

    pe = sub.add_parser('envelope')
    pe.add_argument('--file', required=True)
    pe.add_argument('--rid', required=True)
    pe.add_argument('--ecode', default='-')
    pe.set_defaults(func=cmd_envelope)

    args = ap.parse_args()
    return args.func(args)


if __name__ == '__main__':
    sys.exit(main())
