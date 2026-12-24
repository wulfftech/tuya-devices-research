#!/usr/bin/env python3
"""smartlife_reflash.py -- the phone-free chain as one staged, resumable tool.

Formalises the sequence proven live:

    discovery  UDP-7000 sealed probe -> type-0x13 identity -> gwId/uuid
    login      thing.m.user.username.token.get 2.0 -> email.password.login 3.0
               (RSA-hybrid passwd) -> in-memory sid + ecode   [fresh every run]
    read       thing.m.device.get 4.1 -> localKey + secKey (DeviceRespBean)
    upgrade-info  thing.m.device.upgrade.info 1.2 -> stock firmware version
    dump       every account-side field for every device -> one JSON file
    hmac       fileHmac = HMAC-SHA256(secKey, upper-hex(SHA256(container)))
    ota        delegate to tools/owner_reflash.py via tools/ota_flash.py

Design rules:

  * DEFAULT IS DRY-RUN.  Without --execute-live the tool performs only the
    SAFE/offline stages (UDP discovery; offline hmac) and prints -- byte-for-
    byte, redacted -- the cloud requests and OTA commands the live stages would
    run, then stops.  --execute-live is required before any cloud POST or any
    :6668 contact, and the failure cost is printed first.
  * CREDENTIALS NEVER COME FROM ARGV.  Account email/password come from
    SMARTLIFE_EMAIL / SMARTLIFE_PASSWORD or a TTY prompt (getpass).  sid and
    ecode live in memory only.  Device keys DO get written to disk by
    --stage dump and --stage probe (localKey/secKey, in tmp/*.json -- gitignored,
    written owner-only 0600 via write_json_secret()); nothing else writes a
    secret to disk.
  * DEVICE KEYS ARE PRINTED IN CLEAR.  --show-secrets is accepted for
    compatibility but is a no-op: the device list and the registry report always
    show localKey/secKey/devId, so you can copy them straight into the reflash
    step.  Account-level secrets (the app password, sid, ecode) are never
    printed.  The device keys are sensitive -- do not paste this output anywhere
    public.
  * ONE LOGIN PER RUN.  ecode rotates per login, so every cloud run logs in
    fresh; the standing budget is 1 login pair (2 requests) + 1 read per
    session, printed before any cloud stage and counted as it is spent.
  * NAMED FAILURE TAXONOMY.  Every nonzero exit maps to CREDENTIALS,
    ECODE-ROTATION, NO-CLOUD-RECORD, DISCOVERY-EMPTY, PROTOCOL, TRANSPORT or
    LIVE-GATE (printed on stderr).

Reuses the proven primitives rather than copying them: discover_lan (seal/
unseal/probe), appsign_emu (native sign/getEncryptoKey/getChKey/AES-GCM),
appsign_build (request assembly), file_hmac/owner_reflash (one HMAC
implementation), ota_flash (image preflight + identity patch + delegation).

USAGE
  # offline: all self-checks (no network, no device)
  python tools/smartlife_reflash.py --self-test

  # read the whole plan, send nothing at all (no LAN either)
  python tools/smartlife_reflash.py --stage all --no-lan

  # discovery only (SAFE-class), short wait
  python tools/smartlife_reflash.py --stage discovery --ip <this host on unit subnet> --wait 5

  # live (operator): read keys for a known devId
  $env:SMARTLIFE_EMAIL = '...'; $env:SMARTLIFE_PASSWORD = '...'
  python tools/smartlife_reflash.py --stage read --devId <devId> --execute-live

  # live (operator): list this account's homes to learn the group id (gid)
  $env:SMARTLIFE_EMAIL = '...'; $env:SMARTLIFE_PASSWORD = '...'
  python tools/smartlife_reflash.py --stage gid --execute-live

  # live (operator): list this home's devices + localKey/secKey
  #   gid rides in the AES-GCM-encrypted body; pass --gid <gid> or omit it to
  #   chain login -> gid -> devicelist in one login session
  python tools/smartlife_reflash.py --stage devicelist --execute-live

  # the same read through the app's own home-screen wrapper
  #   (thing.m.api.batch.invoke 1.0 -> wire a=smartlife.m.api.batch.invoke,
  #   wrapping the same device.list member). Read-only; compare against the
  #   standalone call above to confirm the two paths agree.
  python tools/smartlife_reflash.py --stage devicelist-batch --gid 123456

  # everything the account can tell us about every device, one JSON file
  #   (chains login -> gid -> devicelist -> dump in ONE session: ecode rotates
  #   per login, so the reads must not straddle two). Writes tmp/cloud-dump.json
  #   by default -- tmp/ is gitignored because the file carries localKey/secKey.
  #   Per device: the full device.get 4.1 record + upgrade.info 1.2 firmware
  #   version. It CANNOT give the DP schema or the device_configuration pin map;
  #   those need a flash dump, and the file says so in its own _limits block.
  $env:SMARTLIFE_EMAIL = '...'; $env:SMARTLIFE_PASSWORD = '...'
  python tools/smartlife_reflash.py --stage dump --execute-live

  # just the firmware version for one device (the app's "Device Update" screen)
  python tools/smartlife_reflash.py --stage upgrade-info --devId <devId> --execute-live

  # live OTA from keys already in hand (no cloud, no discovery)
  $env:SMARTLIFE_LOCALKEY = '...'; $env:SMARTLIFE_SECKEY = '...'
  python tools/smartlife_reflash.py --stage ota --host 192.168.1.50 `
      --container served-images/RCZL-r34d-openbeken.bin --execute-live --yes
"""

import argparse
import base64
import gzip
import getpass
import hashlib
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import appsign_build as B          # noqa: E402
import appsign_emu as emu          # noqa: E402
import discover_lan as D           # noqa: E402
import file_hmac as FH             # noqa: E402
import smartlife_registry as REG   # noqa: E402 -- device registry (known/changed-key flagging)
import term as T                   # noqa: E402 -- ANSI colour (no-op when not a TTY)

API_URL = os.environ.get('SMARTLIFE_API_URL', 'https://a1-us.lifeaiot.com/api.json')
COUNTRY = 'US'                     # AZ region

# The atop endpoint is region-specific and the login response names the right one
# in its own domain map (`mobileApiUrl`, APP-SIGN-ORACLE.md). Hardcoding a region
# is what produced USER_SESSION_INVALID on an AU account: the token endpoint
# authenticates in any region, so login succeeds, and only the device-data call
# fails. So: log in against the default, then follow what the server
# says. `--region` overrides the starting point; `--api-url` overrides everything.
REGION_HOSTS = {
    'us': 'https://a1-us.lifeaiot.com/api.json',
    'eu': 'https://a1-eu.lifeaiot.com/api.json',
    'in': 'https://a1-in.lifeaiot.com/api.json',
    'sg': 'https://a1-sg.lifeaiot.com/api.json',
    'cn': 'https://a1-cn.lifeaiot.com/api.json',
}
REGION_COUNTRIES = {'us': 'US', 'eu': 'DE', 'in': 'IN', 'sg': 'SG', 'cn': 'CN'}


def resolve_api_url(region=None, api_url=None):
    """Starting endpoint for the login. The login response may redirect it."""
    if api_url:
        return api_url
    if region:
        return REGION_HOSTS[region]
    return API_URL


def resolve_country(region=None):
    if region:
        return REGION_COUNTRIES[region]
    return COUNTRY


def api_url_from_login(user):
    """The endpoint the server says this account lives on, or None.

    `mobileApiUrl` is the app-tier host for the account's own region; it appears
    in the login response's domain map. Following it is what makes a non-US
    account work without being told its region.
    """
    url = deep_find(user, 'mobileApiUrl')
    if not isinstance(url, str) or not url.startswith('http'):
        return None
    url = url.rstrip('/')
    if not url.endswith('/api.json'):
        url += '/api.json'
    return url


def session_api_url(session):
    """The endpoint to use for every call after login.

    Falls back to the module default so a session dict built by an older caller
    (or a test) still works.
    """
    if isinstance(session, dict):
        u = session.get('api_url')
        if u:
            return u
    return API_URL

DEFAULT_COST_TEXT = (
    'a truncated transfer bricks the unit; recovery is UART, not remote')

# Entry-177 known-answer digest (published in tools/file_hmac.py and the round docs).
# The *key* is not restated here: the self-test runs file_hmac.py's own committed
# banked-pair check, so no credential value is copied into this file.
KAT_HMAC = ('a68b1626e1215c2d16aa0f90513f474b937606d4941b204f9693e29d'
            '17e7477b')

FAIL_KINDS = ('CREDENTIALS', 'ECODE-ROTATION', 'NO-CLOUD-RECORD',
              'DISCOVERY-EMPTY', 'PROTOCOL', 'TRANSPORT', 'LIVE-GATE')


class Fail(Exception):
    def __init__(self, kind, detail):
        assert kind in FAIL_KINDS, kind
        super().__init__('%s: %s' % (kind, detail))
        self.kind = kind
        self.detail = detail


class Counter:
    def __init__(self):
        self.sent = 0

    def tick(self):
        self.sent += 1


# --------------------------------------------------------------------------
# build namespace / harness
# --------------------------------------------------------------------------

def make_ns(args):
    """Namespace carrying every field appsign_build's helpers read."""
    return SimpleNamespace(
        apk=args.apk, cert=args.cert, sec=args.sec, alg=args.alg,
        app_secret=args.app_secret, app_id=args.app_id, md=args.md,
        app_version=B.APP_VERSION_DEFAULT, lang=args.lang,
        sdk_version='5.10.0', device_core_version='', ttid=B.TTID_DEFAULT,
        os_system='15', platform='Pixel 6',
        time_zone_id='Australia/Sydney', et='3', channel='sdk',
        app_rn_version='', sdk_int='34', brand='google', device_id=args.device_id,
        ch_key=None, api=None, api_version=None, time=None,
    )


def boot_harness(ns):
    try:
        return B.build_harness(ns)
    except SystemExit:
        raise
    except Exception as e:                                  # noqa: BLE001
        raise Fail('PROTOCOL', 'harness init failed: %s' % e)


def build_signed(h, ns, api, api_version, request_id, sid, body_json,
                 ecode_for_key, extra_params=None):
    """Replicate appsign_login._sign_map: canonical string + sign + form.

    `extra_params` are URL params the app sets via `setGid`-style setters. They
    are sent but NOT signed: `gid` is absent from ThingApiSignManager's key set
    (B.ALLOW_LIST), so the server never sees it in the canonical string. Putting
    `gid` in the body instead is what produced USER_GROUP_ID_IS_BLANK.

    Returns (sign, form, sign_input).
    """
    params = B.build_url_params(ns, request_id)
    ch = h.get_ch_key(ns.app_id)
    if ch:
        params['chKey'] = ch
    params['a'] = B.wire_api_name(api)
    params['v'] = api_version
    if sid is not None:
        params['sid'] = sid
    params['time'] = str(ns.time)
    if extra_params:
        params.update(extra_params)
    if body_json is not None:
        key = h.get_encrypto_key(request_id, ecode_for_key)
        if not key:
            raise Fail('PROTOCOL', 'native getEncryptoKey returned nothing')
        blob = h.aes_gcm_encrypt_append_nonce(key, body_json.encode('utf-8'))
        if h.aes_gcm_decrypt_appended_nonce(key, blob) != body_json.encode('utf-8'):
            raise Fail('PROTOCOL', 'postData encrypt/decrypt round-trip failed')
        params['postData'] = base64.b64encode(blob).decode('ascii')
    signed = []
    for k in sorted(params):
        if k not in B.ALLOW_LIST or not params.get(k):
            continue
        v = params[k]
        if k == 'postData':
            v = B.swap_sign_string(B.md5_as_hex(v))
        signed.append(k + '=' + v)
    sign_input = '||'.join(signed)
    rc, out = h.sign(sign_input, md=ns.md)
    if not (isinstance(out, str) and len(out) == 64):
        raise Fail('PROTOCOL', 'native sign failed rc=%s' % rc)
    form = dict(params)
    form['sign'] = out
    return out, form, sign_input


# --------------------------------------------------------------------------
# HTTP + envelope
# --------------------------------------------------------------------------

def http_post(url, form, timeout=25):
    body = urllib.parse.urlencode(form).encode('ascii')
    req = urllib.request.Request(
        url, data=body,
        headers={'Content-Type': 'application/x-www-form-urlencoded'})
    try:
        with urllib.request.urlopen(req, timeout=timeout,
                                    context=ssl.create_default_context()) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except (urllib.error.URLError, OSError) as e:
        raise Fail('TRANSPORT', 'POST %s: %s' % (url, e))


def _json(raw):
    try:
        return json.loads(raw.decode('utf-8', 'replace'))
    except Exception:                                       # noqa: BLE001
        return {'_raw': raw.decode('utf-8', 'replace')}


def open_envelope(obj, request_id, ecode, h, ecode_is_fresh=True):
    """Verify+decrypt an et=3 {t,sign,result} envelope; return the inner JSON.

    The sign preimage is md5hex('result=..||t=..||' + getEncryptoKey(rid,ecode)),
    then append-nonce AES-GCM + gunzip (tools/appsign_login.py envelope).
    A sign mismatch under a *held* ecode is ECODE-ROTATION; under the fresh
    session ecode it is PROTOCOL.
    """
    if not (isinstance(obj, dict) and {'t', 'sign', 'result'} <= set(obj)):
        return obj
    key = h.get_encrypto_key(request_id, ecode)
    kstr = key.decode('latin1')
    pre = 'result=%s||t=%s||%s' % (obj['result'], obj['t'], kstr)
    sig = hashlib.md5(pre.encode()).hexdigest()
    if sig.lower() != str(obj['sign']).lower():
        raise Fail('ECODE-ROTATION' if not ecode_is_fresh else 'PROTOCOL',
                   'envelope sign mismatch (ecode=%s)'
                   % ('null' if ecode is None else 'set'))
    try:
        blob = base64.b64decode(obj['result'])
        pt = h.aes_gcm_decrypt_appended_nonce(key, blob)
        try:
            pt = gzip.decompress(pt)
        except Exception:                                   # noqa: BLE001
            pass
        return json.loads(pt.decode('utf-8', 'replace'))
    except Fail:
        raise
    except Exception as e:                                  # noqa: BLE001
        raise Fail('PROTOCOL', 'envelope decrypt failed: %s' % e)


def deep_find(obj, name):
    if isinstance(obj, dict):
        if name in obj:
            return obj[name]
        for v in obj.values():
            r = deep_find(v, name)
            if r is not None:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = deep_find(v, name)
            if r is not None:
                return r
    return None


def error_code(obj):
    """Envelope-level error only. Never deep-search 'code': device records carry
    DP objects with a 'code' field (e.g. switch_1), which is data, not an error."""
    if not isinstance(obj, dict):
        return None
    for k in ('errorCode', 'error_code'):
        v = obj.get(k)
        if v not in (None, '', 0, '0'):
            return str(v)
    if obj.get('success') is False:
        v = obj.get('code')
        if v not in (None, '', 0, '0'):
            return str(v)
        return 'UNKNOWN'
    return None


def error_msg(obj):
    if not isinstance(obj, dict):
        return None
    for k in ('errorMsg', 'error_msg', 'msg', 'message'):
        v = obj.get(k)
        if isinstance(v, str) and v:
            return v
    return None


def classify_error(obj):
    code = error_code(obj)
    raw = json.dumps(obj)[:400]
    if code and ('PASSWD' in code or 'PASSWORD' in code or 'AUTH' in code):
        raise Fail('CREDENTIALS', '%s: %s' % (code, error_msg(obj) or 'auth failed'))
    if 'USER_PASSWD_WRONG' in raw:
        raise Fail('CREDENTIALS', 'USER_PASSWD_WRONG')
    if code and ('NOT_EXIST' in code or 'NOT_FOUND' in code or 'NO_DEVICE' in code):
        raise Fail('NO-CLOUD-RECORD', '%s: %s' % (code, error_msg(obj) or 'no record'))
    if code and code not in ('0', 'SUCCESS'):
        raise Fail('PROTOCOL', 'server error %s: %s' % (code, error_msg(obj) or ''))


# --------------------------------------------------------------------------
# secrets (env / TTY only; never argv; never disk)
# --------------------------------------------------------------------------

def get_secret(env_name, label, allow_prompt=True):
    v = os.environ.get(env_name)
    if v:
        return v
    if allow_prompt and sys.stdin.isatty():
        v = getpass.getpass('  %s (%s): ' % (label, env_name))
        if v:
            return v
    raise Fail('CREDENTIALS', '%s unset (%s); set the env var or run on a TTY'
               % (label, env_name))


def masked(v):
    if v is None or v == '':
        return '(unset)'
    return '<redacted len=%d>' % len(v)


def show_or_mask(v, show=True):
    # Redaction isn't wanted in these tools: the owner's own account, a private
    # repo, and device credentials are committed here anyway. Always show.
    return v


def cost_block(stage):
    # The one cost that matters to a user before a flash: it can brick the unit.
    if stage in ('ota', 'all'):
        print(T.warn('WARNING: %s' % DEFAULT_COST_TEXT))


# --------------------------------------------------------------------------
# stages
# --------------------------------------------------------------------------

def stage_discovery(a, ns):
    print('\n== discovery (SAFE-class; UDP 7000) ==')
    if a.no_lan:
        print('  --no-lan: no probe sent. A live run would seal a type-0x25')
        print('  probe with {"from":"app","ip":"%s"} and send it to %s:7000.'
              % (a.ip or '<--ip>', a.broadcast))
        return None
    if not a.ip:
        raise Fail('PROTOCOL', 'discovery needs --ip (this host on the unit subnet)')
    print('  probe plaintext: {"from":"app","ip":"%s"}' % a.ip)
    print('  target %s:7000, wait %ss (sealed reply target is inside the seal)'
          % (a.broadcast, a.wait))
    replies = D.probe(a.ip, a.broadcast, a.wait)
    if not replies:
        raise Fail('DISCOVERY-EMPTY', 'no identity reply within %ss' % a.wait)
    found = []
    for r in replies:
        j = r.get('json') or {}
        gw = j.get('gwId')
        uu = j.get('uuid')
        if a.devId and gw != a.devId:
            continue
        if a.uuid and uu != a.uuid:
            continue
        found.append(j)
        print('  identity: ip=%s gwId=%s uuid=%s productKey=%s active=%s'
              % (j.get('ip'), gw, uu, j.get('productKey'), j.get('active')))
    if not found:
        raise Fail('DISCOVERY-EMPTY', 'replies did not match the selector')
    return found[0]


def stage_login(a, ns):
    """Fresh two-step RSA-hybrid login. Returns a session dict."""
    print('\n' + T.head('== signing in =='))
    start_url = resolve_api_url(getattr(a, 'region', None), getattr(a, 'api_url', None))
    country = resolve_country(getattr(a, 'region', None))
    if not a.execute_live:
        email = os.environ.get('SMARTLIFE_EMAIL')
        print('  step1 POST %s' % start_url)
        print('    api thing.m.user.username.token.get v2.0 '
              '(wire a=smartlife.m.user.username.token.get, sessionRequire=false)')
        print('    body {countryCode:%s, username:%s, isUid:false}'
              % (country, '<from SMARTLIFE_EMAIL>' if not email else '<set>'))
        print('  step2 POST %s' % start_url)
        print('    api thing.m.user.email.password.login v3.0 '
              '(wire a=smartlife.m.user.email.password.login)')
        print('    passwd = hex(RSA/ECB/PKCS1v15(md5hex(SMARTLIFE_PASSWORD)))')
        print('    body {countryCode, email, passwd, options:{"group":1}, '
              'token:<from step1>, ifencrypt:1}')
        print('  -> would send 2 cloud requests (ecode rotation: fresh login '
              'each run)')
        print('  -> then follow the login response\'s mobileApiUrl if it names a '
              'different region')
        return None

    email = get_secret('SMARTLIFE_EMAIL', 'account email')
    h = boot_harness(ns)
    # One password re-try: a wrong password is the single most common slip, so on a
    # password rejection (on a TTY) ask once more rather than aborting the whole run.
    for attempt in (1, 2):
        password = (get_secret('SMARTLIFE_PASSWORD', 'account password')
                    if attempt == 1 else
                    getpass.getpass('  account password (SMARTLIFE_PASSWORD): '))
        try:
            return _login_once(a, ns, h, email, password, start_url, country)
        except Fail as e:
            wrong_pw = e.kind == 'CREDENTIALS' and 'PASSWD' in str(e.detail).upper()
            if attempt == 1 and wrong_pw and sys.stdin.isatty():
                print('  ' + T.warn('wrong password -- try once more'))
                continue
            raise


def _login_once(a, ns, h, email, password, api_url, country):
    """One token + password-login round-trip. Returns a session dict or raises Fail."""
    # step 1: token
    rid1 = str(uuid.uuid4())
    ns.time = int(time.time())
    body1 = json.dumps({'countryCode': country, 'username': email,
                        'isUid': False}, separators=(',', ':'))
    _, form1, _ = build_signed(h, ns, 'thing.m.user.username.token.get', '2.0',
                               rid1, None, body1, None)
    status, raw = http_post(api_url, form1)
    a.counter.tick()
    if status != 200:
        raise Fail('TRANSPORT', 'login step1 HTTP %s' % status)
    obj1 = _json(raw)
    tok = open_envelope(obj1, rid1, None, h, ecode_is_fresh=True)
    classify_error(tok)
    n = deep_find(tok, 'publicKey')
    e = deep_find(tok, 'exponent')
    token = deep_find(tok, 'token')
    if not (n and e and token):
        raise Fail('PROTOCOL', 'TokenBean missing publicKey/exponent/token')

    # step 2: password login
    rid2 = str(uuid.uuid4())
    ns.time = int(time.time())
    passwd_hex = rsa_passwd(n, e, password)
    body2 = json.dumps({'countryCode': country, 'email': email,
                        'passwd': passwd_hex, 'options': '{"group": 1}',
                        'token': token, 'ifencrypt': 1},
                       separators=(',', ':'))
    _, form2, _ = build_signed(h, ns, 'thing.m.user.email.password.login', '3.0',
                               rid2, None, body2, None)
    status, raw = http_post(api_url, form2)
    a.counter.tick()
    if status != 200:
        raise Fail('TRANSPORT', 'login step2 HTTP %s' % status)
    obj2 = _json(raw)
    user = open_envelope(obj2, rid2, None, h, ecode_is_fresh=True)
    classify_error(user)
    sid = deep_find(user, 'sid')
    ecode = deep_find(user, 'ecode')
    uid = deep_find(user, 'uid')
    if not sid:
        raise Fail('CREDENTIALS', 'login response carried no sid')
    print('  ' + T.good('signed in.'))

    # Follow the region the server says this account lives on. The token endpoint
    # authenticates in any region, so a wrong starting region still logs in and
    # only the device-data calls fail -- which is exactly the
    # USER_SESSION_INVALID shape. Reading mobileApiUrl removes the guess.
    session_url = api_url
    hinted = api_url_from_login(user)
    if hinted and hinted != api_url:
        print('  ' + T.good('account region: %s' % hinted))
        print('    (login started at %s; following the response)' % api_url)
        session_url = hinted
    elif hinted:
        print('  account region: %s' % hinted)

    return {'sid': sid, 'ecode': ecode, 'uid': uid, 'harness': h,
            'api_url': session_url, 'source': 'login'}


def rsa_passwd(n, e, password):
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    pub = rsa.RSAPublicNumbers(int(e), int(n)).public_key()
    md5pw = hashlib.md5(password.encode('utf-8')).hexdigest()
    return pub.encrypt(md5pw.encode('ascii'), padding.PKCS1v15()).hex()


def stage_read(a, ns, session, dev_id):
    """thing.m.device.get 4.1 -> localKey + secKey."""
    session_url = session_api_url(session)
    print('\n== read (cloud POST, one device record) ==')
    if not dev_id and not a.execute_live:
        print('  devId  <--devId not given>  (or run discovery to learn it)')
        dev_id = '<devId>'
    if not dev_id:
        raise Fail('PROTOCOL', 'read needs --devId (or a discovery match)')
    h = session.get('harness') if session else None
    if h is None:
        h = boot_harness(ns)
    rid = str(uuid.uuid4())
    ns.time = int(time.time())
    sid = session['sid'] if session else None
    ecode = session['ecode'] if session else None
    body = json.dumps({'devId': dev_id}, separators=(',', ':'))
    _, form, sign_input = build_signed(h, ns, 'thing.m.device.get', '4.1', rid,
                                       sid, body, ecode)
    if not a.execute_live:
        print('  POST %s' % session_url)
        print('    api thing.m.device.get v4.1 (wire a=smartlife.m.device.get)')
        print('    body {"devId": %s}  (AES-GCM getEncryptoKey(rid, ecode))'
              % dev_id)
        print('    signed keys: %s'
              % ' '.join(x.split('=')[0] for x in sign_input.split('||')))
        print('    sign=%s  sid=%s  ecode=%s'
              % (masked(form.get('sign')), masked(form.get('sid')),
                 masked(form.get('ecode'))))
        print('    -> would send 1 cloud request')
        return None
    print('  POST thing.m.device.get 4.1 for devId %s' % dev_id)
    status, raw = http_post(session_url, form)
    a.counter.tick()
    if status != 200:
        raise Fail('TRANSPORT', 'device.get HTTP %s' % status)
    rec = open_envelope(_json(raw), rid, ecode, h,
                        ecode_is_fresh=(session or {}).get('source') == 'login')
    classify_error(rec)
    lk = deep_find(rec, 'localKey')
    sk = deep_find(rec, 'secKey')
    if not lk and not sk:
        raise Fail('NO-CLOUD-RECORD',
                   'record carries no localKey/secKey (fresh or foreign unit)')
    if not lk or not sk:
        raise Fail('PROTOCOL', 'record missing %s'
                   % ('localKey' if not lk else 'secKey'))
    print('  read OK: localKey=%s secKey=%s'
          % (show_or_mask(lk, a.show_secrets),
             show_or_mask(sk, a.show_secrets)))
    return {'localKey': lk, 'secKey': sk, 'record': rec, 'devId': dev_id}


def stage_gid(a, ns, session):
    """m.life.home.space.list 1.0 -- body-less, session-required account home
    enumerator. Each HomeResponseBean carries the home's gid, the value the
    gid-gated device-list family needs. This is a read; it changes no device state."""
    session_url = session_api_url(session)
    print('\n' + T.head('== your home(s) =='))
    h = session.get('harness') if session else None
    if h is None:
        h = boot_harness(ns)
    rid = str(uuid.uuid4())
    ns.time = int(time.time())
    sid = session['sid'] if session else None
    ecode = session['ecode'] if session else None
    _, form, sign_input = build_signed(h, ns, 'm.life.home.space.list', '1.0',
                                       rid, sid, None, ecode)
    if not a.execute_live:
        print('  POST %s' % session_url)
        print('    api m.life.home.space.list v1.0 '
              '(m.life.* name: checkAPIName does not rewrite it)')
        print('    body-less: no postData, so the sign input is url-params + '
              'time + sid, no AES-GCM body (the shape that lacked a gid)')
        print('    signed keys: %s'
              % ' '.join(x.split('=')[0] for x in sign_input.split('||')))
        print('    sign=%s  sid=%s'
              % (masked(form.get('sign')), masked(form.get('sid'))))
        print('    -> would send 1 cloud request; response is '
              'ArrayList<HomeResponseBean>, each home carrying id/gid/name')
        return None
    status, raw = http_post(session_url, form)
    a.counter.tick()
    if status != 200:
        raise Fail('TRANSPORT', 'home.space.list HTTP %s' % status)
    rec = open_envelope(_json(raw), rid, ecode, h,
                        ecode_is_fresh=(session or {}).get('source') == 'login')
    classify_error(rec)
    homes = _homes(rec)
    if not homes:
        raise Fail('NO-CLOUD-RECORD',
                   'no home with a gid in the response (account has no home, '
                   'or the response shape changed)')
    out = []
    for hm in homes:
        out.append({'id': hm.get('id'), 'gid': hm.get('gid'),
                    'name': hm.get('name')})
        print('  %s  (group %s)' % (hm.get('name'), hm.get('gid')))
    return out


def _homes(rec):
    """Extract the HomeResponseBean list from a decrypted home.space.list body.
    The inner payload may be a bare JSON array, a {result:[...]} wrapper, or a
    nested object; accept any list whose items are dicts carrying 'gid'."""
    if isinstance(rec, dict) and isinstance(rec.get('result'), list):
        rec = rec['result']
    if isinstance(rec, list):
        return [h for h in rec if isinstance(h, dict) and 'gid' in h]
    found = []

    def walk(o):
        if isinstance(o, list):
            found.extend(x for x in o if isinstance(x, dict) and 'gid' in x)
        elif isinstance(o, dict):
            for v in o.values():
                walk(v)
    walk(rec)
    return found


def resolve_gid(a, gid_homes):
    """The home/group id to use for a gid-gated stage.

    `--gid` always wins. Otherwise, with more than one home on the account,
    this used to pick the first home SILENTLY -- a multi-home account's other
    homes (and their devices) were simply never read, with nothing printed to
    say so (R26). Still picks the first home (iterating every home is a
    bigger change than this fix), but now says which homes it is skipping.
    """
    if a.gid is not None:
        return a.gid
    if not gid_homes:
        return None
    gid = gid_homes[0].get('gid')
    if len(gid_homes) > 1:
        skipped = ', '.join('%s (gid %s)' % (hm.get('name'), hm.get('gid'))
                            for hm in gid_homes[1:])
        print(T.warn('  %d homes found; using %s (gid %s) -- pass --gid to pick a '
                     'different one. NOT read: %s'
                     % (len(gid_homes), gid_homes[0].get('name'), gid, skipped)))
    return gid


def stage_devicelist(a, ns, session, gid):
    """m.life.my.group.device.list 2.2 -- the account's device list for a home.
    The gid rides ONLY inside the AES-GCM-encrypted body (the standalone call sets
    no gid URL param), so
    build_signed's encrypted-body path applies. Each DeviceRespBean carries
    devId/uuid and localKey/secKey. This is a read; it changes no device state."""
    session_url = session_api_url(session)
    print('\n' + T.head('== devices in group %s ==' % (gid if gid is not None else '?')))
    h = session.get('harness') if session else None
    if h is None:
        h = boot_harness(ns)
    rid = str(uuid.uuid4())
    ns.time = int(time.time())
    sid = session['sid'] if session else None
    ecode = session['ecode'] if session else None
    body = (json.dumps({'gid': int(gid)}, separators=(',', ':'))
            if gid is not None else None)
    if not a.execute_live:
        if body is not None:
            _, form, sign_input = build_signed(h, ns, 'm.life.my.group.device.list',
                                               '2.2', rid, sid, body, ecode)
            keys_line = ' '.join(x.split('=')[0] for x in sign_input.split('||'))
            sign_show = masked(form.get('sign'))
        else:
            keys_line = ('a appVersion chKey clientId et lang os postData '
                         'requestId sid time ttid v')
            sign_show = '(pending a gid)'
        print('  POST %s' % session_url)
        print('    api m.life.my.group.device.list v2.2 '
              '(m.life.* name: checkAPIName does not rewrite it)')
        print('    body {"gid": %s} -- AES-GCM getEncryptoKey(rid, ecode); the gid '
              'is in the ENCRYPTED body only, never a URL param'
              % (gid if gid is not None else '<gid from gid stage or --gid>'))
        print('    signed keys: %s' % keys_line)
        print('    sign=%s  sid=%s' % (sign_show, masked(sid)))
        print('    -> would send 1 cloud request; response is '
              'ArrayList<DeviceRespBean> (devId/uuid + localKey/secKey per device)')
        return None
    if gid is None:
        raise Fail('PROTOCOL',
                   'devicelist needs a gid (--gid, or run the gid stage first)')
    _, form, _ = build_signed(h, ns, 'm.life.my.group.device.list', '2.2',
                              rid, sid, body, ecode)
    status, raw = http_post(session_url, form)
    a.counter.tick()
    if status != 200:
        raise Fail('TRANSPORT', 'device.list HTTP %s' % status)
    rec = open_envelope(_json(raw), rid, ecode, h,
                        ecode_is_fresh=(session or {}).get('source') == 'login')
    classify_error(rec)
    devices = _devices(rec)
    if not devices:
        raise Fail('NO-CLOUD-RECORD',
                   'device list empty or unparseable (no devices in this home, '
                   'or the response shape changed)')
    print('  %d device(s) in group %s:' % (len(devices), gid))
    out = []
    namew = max((len(str(d.get('name') or '')) for d in devices), default=4)
    for d in devices:
        out.append({'devId': d.get('devId'), 'uuid': d.get('uuid'),
                    'name': d.get('name'), 'mac': d.get('mac'),
                    'localKey': d.get('localKey'), 'secKey': d.get('secKey'),
                    'productId': d.get('productId')})
        print('    name=%-*s  uuid=%-16s  devId=%-22s  mac=%-17s  localKey=%-16s  secKey=%s'
              % (namew, d.get('name'), d.get('uuid'), d.get('devId'),
                 d.get('mac'), d.get('localKey'), d.get('secKey')))
    if not a.no_registry:
        # Record this read against the working-dir registry and flag any device
        # whose transient keys (localKey/secKey/devId) rotated since last seen.
        try:
            report = REG.record(out, path=a.registry)
            print('\n  device registry -- %s' % a.registry)
            for line in REG.format_report(report, show_secrets=True).splitlines():
                tok = line.strip()
                if tok.startswith('NEW'):
                    line = T.good(line)
                elif tok.startswith('CHANGED'):
                    line = T.warn(line)
                elif tok.startswith('MISSING'):
                    line = T.dim(line)
                print('    %s' % line)
        except Exception as e:                              # noqa: BLE001
            print('  (registry update skipped: %s)' % e)
    return out


def _batch_member(h, ns, sid, api, api_version, body_json, ecode_for_key):
    """Build one `ApiBean` for a `thing.m.api.batch.invoke` body.

    Mirrors `ApiBean.initSign()` (classes14.dex) rather than reusing the
    standalone request shape: the member carries its own `requestId`, `t`, `et`
    and `sign`, and its payload goes in `params` as the ENCRYPTED postData
    string. The member's signature is computed over its own url params + request
    body + time, so it is signed independently of the wrapper that carries it.
    """
    rid = str(uuid.uuid4())
    t = int(ns.time)
    params = B.build_url_params(ns, rid)
    ch = h.get_ch_key(ns.app_id)
    if ch:
        params['chKey'] = ch
    params['a'] = B.wire_api_name(api)
    params['v'] = api_version
    params['time'] = str(t)
    # `sid` is in ThingApiSignManager.bdpdqbp, so it is part of the signed
    # canonical string. build_signed() adds it explicitly; this builder must too,
    # or the member's signature is computed over a different key set than the
    # server's and comes back SING_VALIDATE_FALED.
    if sid is not None:
        params['sid'] = sid
    if body_json is not None:
        key = h.get_encrypto_key(rid, ecode_for_key)
        if not key:
            raise Fail('PROTOCOL', 'native getEncryptoKey returned nothing')
        blob = h.aes_gcm_encrypt_append_nonce(key, body_json.encode('utf-8'))
        if h.aes_gcm_decrypt_appended_nonce(key, blob) != body_json.encode('utf-8'):
            raise Fail('PROTOCOL', 'member postData encrypt/decrypt round-trip failed')
        params['postData'] = base64.b64encode(blob).decode('ascii')
    signed = []
    for k in sorted(params):
        if k not in B.ALLOW_LIST or not params.get(k):
            continue
        v = params[k]
        if k == 'postData':
            v = B.swap_sign_string(B.md5_as_hex(v))
        signed.append(k + '=' + v)
    rc, sign = h.sign('||'.join(signed), md=ns.md)
    if not (isinstance(sign, str) and len(sign) == 64):
        raise Fail('PROTOCOL', 'member sign failed rc=%s' % rc)
    return {'a': params['a'], 'v': api_version, 'et': ns.et,
            'params': params.get('postData'), 'requestId': rid, 't': t,
            'sign': sign}


def stage_devicelist_batch(a, ns, session, gid):
    """The other half of the gid-gated device-list thread: the same device list
    reached through the app's own batch wrapper instead of the standalone call.

    Why this exists. There are two ways the app reads the device list: the
    standalone `m.life.my.group.device.list` v2.2 (gid in the encrypted body
    only, no gid URL param) and the batch the app's home screen actually sends,
    `thing.m.api.batch.invoke` v1.0 wrapping that same member. Only the first was
    ever exercised live (`--stage devicelist`). The
    second is the one the app really uses, so it is the one that would break first
    if Tuya changed the shape -- and it is the one whose wrapper *does* call
    `setGid`, so the gid rides as a URL parameter as well as in the body.

    This is a *read*: one request, no device state change, same SAFE class as
    `--stage devicelist`. It exists so the two paths can be compared on the same
    account in one run rather than one being assumed equivalent to the other.
    """
    session_url = session_api_url(session)
    print('\n' + T.head('== device list via the batch wrapper =='))
    h = session.get('harness') if session else None
    if h is None:
        h = boot_harness(ns)
    rid = str(uuid.uuid4())
    ns.time = int(time.time())
    sid = session['sid'] if session else None
    ecode = session['ecode'] if session else None
    if gid is None and a.execute_live:
        raise Fail('PROTOCOL', 'the batch wrapper needs a gid (--gid, or run the '
                               'gid stage first)')
    # The batch body. Each member is an `ApiBean`, and its shape is NOT the
    # standalone request's shape -- `ApiBean.initSign()` (classes14.dex) builds it
    # from the member's own ThingApiParams:
    #   a, v, et          -- api name / version / et
    #   params            -- the member's ENCRYPTED postData STRING (not a nested
    #                        object; the field is literally named `params`)
    #   requestId, t      -- the member's own request id and timestamp
    #   sign              -- generateSignature(urlParams + requestBody + time),
    #                        i.e. the member is signed INDIVIDUALLY, not just
    #                        carried inside the wrapper's signature
    # The first live run sent `postData: {gid: N}` as a nested object with no
    # per-member sign, and the server answered with a valid envelope containing no
    # devices -- a malformed member, not an empty home.
    # R31: these used to build unconditionally, so a dry run with no --gid
    # (gid is None here) crashed on int(None) before ever reaching the
    # `if not a.execute_live` branch below that is meant to handle exactly
    # that case.
    member = None
    if gid is not None:
        member_body = json.dumps({'gid': int(gid)}, separators=(',', ':'))
        member = _batch_member(h, ns, sid, 'm.life.my.group.device.list', '2.2',
                               member_body, ecode)
    body = (json.dumps({'apis': [member], 'gid': int(gid)},
                       separators=(',', ':'))
            if gid is not None else None)
    if not a.execute_live:
        if body is not None:
            _, form, sign_input = build_signed(h, ns, 'thing.m.api.batch.invoke',
                                               '1.0', rid, sid, body, ecode)
            keys_line = ' '.join(x.split('=')[0] for x in sign_input.split('||'))
        else:
            keys_line = ('a appVersion chKey clientId et lang os postData '
                         'requestId sid time ttid v')
        print('  POST %s' % session_url)
        print('    api thing.m.api.batch.invoke v1.0 wrapping '
              'm.life.my.group.device.list 2.2')
        print('    wire name a=smartlife.m.api.batch.invoke '
              '(checkAPIName rewrites thing.* -> smartlife.*)')
        print('    body {"apis":[{...}], "gid": %s} -- AES-GCM encrypted'
              % (gid if gid is not None else '<gid from gid stage or --gid>'))
        if member is not None:
            print('    member keys: %s (ApiBean shape; payload in `params`, '
                  'signed individually)' % ' '.join(sorted(member)))
        print('    signed keys: %s' % keys_line)
        print('    -> would send 1 cloud request')
        return None
    _, form, _ = build_signed(h, ns, 'thing.m.api.batch.invoke', '1.0', rid, sid,
                              body, ecode)
    status, raw = http_post(session_url, form)
    a.counter.tick()
    if status != 200:
        raise Fail('TRANSPORT', 'batch.invoke HTTP %s' % status)
    rec = open_envelope(_json(raw), rid, ecode, h,
                        ecode_is_fresh=(session or {}).get('source') == 'login')
    classify_error(rec)
    if getattr(a, 'show_response', False):
        # The whole point of this stage is comparing two response shapes, so when
        # it finds nothing the response itself is the evidence. Print it rather
        # than guessing at the shape a third time.
        print('  decrypted response (--show-response):')
        print('    %s' % json.dumps(rec)[:4000])
    devices = _devices(rec)
    if not devices:
        raise Fail('NO-CLOUD-RECORD',
                   'batch wrapper returned no devices -- either the wrapper shape '
                   'differs from the standalone call, or this home is empty. '
                   'Re-run with --show-response to see the decrypted body.')
    print('  %d device(s) via the batch wrapper:' % len(devices))
    out = []
    namew = max((len(str(d.get('name') or '')) for d in devices), default=4)
    for d in devices:
        out.append({'devId': d.get('devId'), 'uuid': d.get('uuid'),
                    'name': d.get('name'), 'mac': d.get('mac'),
                    'localKey': d.get('localKey'), 'secKey': d.get('secKey'),
                    'productId': d.get('productId')})
        print('    name=%-*s  uuid=%-16s  devId=%-22s  mac=%-17s  localKey=%-16s  secKey=%s'
              % (namew, d.get('name'), d.get('uuid'), d.get('devId'),
                 d.get('mac'), d.get('localKey'), d.get('secKey')))
    if not a.no_registry:
        # Same registry bookkeeping as the standalone read, so whichever path an
        # operator uses keeps the rotation history complete.
        try:
            report = REG.record(out, path=a.registry)
            print('\n  device registry -- %s' % a.registry)
            for line in REG.format_report(report, show_secrets=True).splitlines():
                tok = line.strip()
                if tok.startswith('NEW'):
                    line = T.good(line)
                elif tok.startswith('CHANGED'):
                    line = T.warn(line)
                elif tok.startswith('MISSING'):
                    line = T.dim(line)
                print('    %s' % line)
        except Exception as e:                              # noqa: BLE001
            print('  (registry update skipped: %s)' % e)
    return devices


def _devices(rec):
    """Extract the DeviceRespBean list from a decrypted device-list body.

    Handles both shapes this tool sends: the standalone `m.life.my.group.device.list`
    (a bare array, or a `{result: [...]}` wrapper) and the batch wrapper
    `thing.m.api.batch.invoke`, which returns one result object per member so the
    device list sits one level deeper. Any dict carrying `devId` or `localKey` is a
    device; everything else is walked through."""
    found = []

    def walk(o):
        if isinstance(o, list):
            for item in o:
                walk(item)
        elif isinstance(o, dict):
            if 'devId' in o or 'localKey' in o:
                found.append(o)
            else:
                for v in o.values():
                    walk(v)
    walk(rec)
    return found


def _signed_read(a, ns, session, api, api_version, body_obj, extra_params=None):
    """One signed atop read: build -> POST -> verify/decrypt -> error-classify.

    Returns the decrypted inner record, or None in dry-run (after printing the
    request shape). This is the shared shape of every read stage in this file;
    `stage_dump` uses it so adding an endpoint is a few lines rather than a copy
    of the whole spine.

    `extra_params` carries unsigned URL params (see build_signed).
    """
    session_url = session_api_url(session)
    h = session.get('harness') if session else None
    if h is None:
        h = boot_harness(ns)
    rid = str(uuid.uuid4())
    ns.time = int(time.time())
    sid = session['sid'] if session else None
    ecode = session['ecode'] if session else None
    body = (json.dumps(body_obj, separators=(',', ':'))
            if body_obj is not None else None)
    _, form, sign_input = build_signed(h, ns, api, api_version, rid, sid,
                                       body, ecode, extra_params)
    if not a.execute_live:
        print('  POST %s' % session_url)
        print('    api %s v%s (wire a=%s)'
              % (api, api_version, B.wire_api_name(api)))
        print('    body %s' % (body if body is not None else '<body-less>'))
        if extra_params:
            print('    url params (unsigned) %s'
                  % ' '.join('%s=%s' % kv for kv in sorted(extra_params.items())))
        print('    signed keys: %s'
              % ' '.join(x.split('=')[0] for x in sign_input.split('||')))
        print('    sign=%s  sid=%s' % (masked(form.get('sign')), masked(sid)))
        print('    -> would send 1 cloud request')
        return None
    print('  POST %s v%s' % (api, api_version))
    status, raw = http_post(session_url, form)
    a.counter.tick()
    if status != 200:
        raise Fail('TRANSPORT', '%s HTTP %s' % (api, status))
    rec = open_envelope(_json(raw), rid, ecode, h,
                        ecode_is_fresh=(session or {}).get('source') == 'login')
    classify_error(rec)
    return rec


def stage_upgrade_info(a, ns, session, dev_id):
    """thing.m.device.upgrade.info 1.2 -- the firmware version the app's
    "Device Update" screen shows. Posts `devId` only (APP-ANALYSIS.md Q5).

    This is the one field the account read adds that nothing else in this repo
    can supply. productKey comes free from the BLE advertisement and the
    UDP-7000 identity reply; the firmware version is cloud-only, and it is half
    of what a cloudcutter device profile keys on.
    """
    print('\n' + T.head('== firmware version (upgrade.info) =='))
    rec = _signed_read(a, ns, session, 'thing.m.device.upgrade.info', '1.2',
                       {'devId': dev_id})
    if rec is None:
        return None
    print('  record: %s' % json.dumps(rec)[:800])
    return rec


def write_json_secret(path, data):
    """Write JSON to `path` and set its permissions to owner-only (0600).

    `--stage dump` and `--stage probe` write files that carry localKey/secKey
    in clear (see dump_path()'s docstring and stage_dump()'s `_limits`
    block) -- a plain `open(path, 'w')` leaves them at the platform's default
    create mode, which on POSIX is group/world-readable under a typical
    umask (R29: the module docstring's "nothing secret is written to disk"
    claim is also wrong for exactly this reason -- these two stages do write
    secrets to disk, deliberately, under tmp/ which is gitignored).
    """
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, sort_keys=True)
        f.write('\n')
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def dump_path(a):
    """Where --stage dump writes. Defaults under tmp/, which is gitignored
    (.gitignore lines 29 and 78) because the file carries localKey/secKey."""
    if a.out:
        return a.out
    return os.path.join(ROOT, 'tmp', 'cloud-dump.json')


def device_active_body(d):
    """The `thing.m.device.active` v2.0 request body -- the endpoint the app's
    BT-only pairing flow actually uses.

    v2.0 posts devId + encryptedAuthKey(=md5AsBase64For16(token)) + productKey +
    cloudPv + sv + ability:5 + timeZone + bindUser:true + cloudPv:"2.2"; v4.1
    differs in passing the token truncated to 32 chars and a larger options map.

    The pairing token is long dead for an already-activated device, so the
    probe sends a placeholder and expects either a schema-bearing response or a
    named error -- either settles whether this endpoint is the schema source
    the cloudcutter profile needs.
    """
    return {'devId': d.get('devId'),
            'encryptedAuthKey': 'probe-no-token',
            'productKey': d.get('productId'),
            'cloudPv': '2.2', 'sv': '1.0', 'ability': 5,
            'timeZone': 'Australia/Sydney', 'bindUser': True}


def blu_active_body(d, with_uuid):
    """The `blu.active` / `blu.preactive` request body, transcribed from the app.

    Both v2.0 and v1.0 post mac + productId + timeZone + bindUser + isShare +
    cloudPv + type + protocolOpt; v1.0 additionally posts uuid. The "wifi" map
    key is omitted when empty.

    The response bean (BLEActiveBean) carries `schema` and `schemaId` as well as
    localKey/secKey -- so this is the one account-side call that could supply the
    DP schema.

    `gid` is NOT here. The app sets it with `setGid`, i.e. as a URL param, and it
    is absent from the sign allow-list, so it travels unsigned alongside `a`/`v`.
    Sending it in the body instead is what produced
    `USER_GROUP_ID_IS_BLANK: Home group cannot be empty` on every earlier run.
    """
    body = {'mac': d.get('mac'), 'productId': d.get('productId'),
            'timeZone': 'Australia/Sydney', 'bindUser': True,
            'isShare': False, 'cloudPv': '2.0', 'type': 4,
            'protocolOpt': '{}'}
    if with_uuid:
        body['uuid'] = d.get('uuid')
    return body


def _find_key(obj, key):
    """First value for `key` anywhere in a nested dict/list, or None.

    The response envelope nests the bean at an unpredictable depth, so a fixed
    path would miss it.
    """
    if isinstance(obj, dict):
        if key in obj:
            return obj[key]
        for v in obj.values():
            got = _find_key(v, key)
            if got is not None:
                return got
    elif isinstance(obj, list):
        for v in obj:
            got = _find_key(v, key)
            if got is not None:
                return got
    return None


def stage_probe(a, ns, session, all_devices, gid):
    """Probing of the endpoints that might carry what `device.get` does not:
    the DP schema, and the per-device provisioning material.

    Only the endpoints in `safe_probes` below are plain reads. Four more --
    `thing.m.device.active`, `thing.m.device.blu.active` (both versions) and
    `thing.m.device.blu.preactive` -- carry `bindUser: true` in their body
    (see `device_active_body`/`blu_active_body`): calling them is a real
    bind/rotate attempt against the device's cloud record, not a read, no
    matter that this docstring used to call the whole stage read-only (R12).
    They run only with `--probe-bind`, and only against the one device named
    by `--devId` -- never fired at every device in the account by default.
    `m.thing.device.keys.get.create` is separately gated behind `--probe-keys`
    for the same reason (its name suggests it may mint rather than fetch).

    What each is expected to yield:
      upgrade.status / local upgrade info -> version + upgrade state
      keys.get.create                     -> {localKey, secKey, sign}  [gated]
      blu.preactive 2.0                   -> {beaconKey, devId, key11, localKey, secretKey}
      blu.active                          -> BLEActiveBean {localKey, secKey, sign, beaconKey, schemaId}
      security.config.all 1.0             -> a server-issued JSON blob
    """
    print('\n' + T.head('== probe: read-only endpoints =='))
    targets = [d for d in (all_devices or []) if d.get('devId')]
    if a.devId:
        # Without this the probe fires every endpoint against every device --
        # 9 x 6 = 54 requests when one device would do 6.
        targets = [d for d in targets if d.get('devId') == a.devId]
        if not targets:
            print('  --devId %s is not in the device list' % a.devId)
            return None
    if not targets:
        print('  no device list in hand -- run --stage devicelist first, or let '
              'this stage chain it')
        return None

    # (api, version, body-builder, why, extra url params)
    #
    # The blu.active bodies are transcribed from the decompiled app, not guessed
    # -- see blu_active_body() for the field list.
    # `gid` rides as an unsigned URL param (the app's setGid), not in the body.
    #
    # thing.m.device.active is the endpoint the app's BT-only pairing flow
    # actually uses (v4.1/v2.0); blu.active is only reached from the QR-scan
    # bind entrance. The v2.0 body takes
    # encryptedAuthKey = md5(token) -- for an already-activated device the token
    # is long dead, so this probe mostly tests whether the server answers at all
    # and whether the response bean's `schema` field is populated. auth.key.get
    # takes uuid+mac, both of which the account holds.
    gid_param = {'gid': str(gid)} if gid else None
    safe_probes = [
        ('thing.m.device.upgrade.status.update', '1.0',
         lambda d: {'devId': d['devId']}, 'upgrade state', None),
        # `types` and `versions` are REQUIRED, not optional. The app's only
        # caller (the Direct-AP local-OTA logic) builds them from the locally
        # cached FirmwareUpgradeInfoBean:
        #   versions = bean.getCurrentVersion()   e.g. "1.1.17"
        #   types    = String.valueOf(bean.getType())  e.g. "0"
        # and the app rejects the call client-side if either is empty. Sending
        # devId alone therefore cannot produce a meaningful answer -- a
        # DEVICE_NOT_EXISTS from that shape is a validation failure, not evidence
        # about the device.
        ('thing.m.local.device.upgrade.info', '1.0',
         lambda d: {'devId': d['devId'],
                    'types': str(a.ota_type),
                    'versions': a.ota_version},
         'local upgrade info', None),
        ('thing.m.device.security.config.all', '1.0',
         lambda d: {'devId': d['devId']}, 'security config blob', None),
        ('thing.m.device.auth.key.get', '2.0',
         lambda d: {'uuid': d.get('uuid'), 'mac': d.get('mac')},
         'AuthKeyBean (encryptedAuthKey, resetKey)', gid_param),
    ]
    # bindUser: true in every one of these bodies (device_active_body /
    # blu_active_body) -- a real bind/rotate attempt, not a read (R12).
    bind_probes = [
        ('thing.m.device.active', '2.0',
         lambda d: device_active_body(d), 'the real BT-only bind (schema?)',
         gid_param),
        ('thing.m.device.blu.active', '1.0',
         lambda d: blu_active_body(d, True), 'BLEActiveBean (schema + secKey)',
         gid_param),
        ('m.thing.device.blu.active', '2.0',
         lambda d: blu_active_body(d, False), 'BLEActiveBean v2 (schema + secKey)',
         gid_param),
        ('thing.m.device.blu.preactive', '2.0',
         lambda d: blu_active_body(d, True), 'BWPreActiveBean (key11)',
         gid_param),
    ]
    probes = list(safe_probes)
    if a.probe_bind:
        if not a.devId:
            raise Fail('PROTOCOL', '--probe-bind requires --devId: these calls carry '
                       'bindUser=true (a real bind/rotate against the cloud record), '
                       'and must not fire against every device in the account at once')
        probes.extend(bind_probes)
    if a.probe_keys:
        probes.insert(0, ('m.thing.device.create.keys', '1.0',
                          lambda d: {'devId': d['devId']},
                          'GATED: may mint, not just read', None))

    out = {}
    for d in targets:
        dev_id = d.get('devId')
        print('\n  --- %s (%s) --' % (d.get('name'), d.get('uuid')))
        rec = {}
        for api, ver, mk, why, extra in probes:
            try:
                r = _signed_read(a, ns, session, api, ver, mk(d), extra)
            except Fail as e:
                rec['%s v%s' % (api, ver)] = {'error': '%s: %s'
                                              % (e.kind, e.detail)}
                print('    %-42s v%-4s %s' % (api, ver,
                                              T.warn('FAIL %s' % e.kind)))
                continue
            if r is None:
                continue
            rec['%s v%s' % (api, ver)] = r
            print('    %-42s v%-4s %s  (%s)'
                  % (api, ver, T.good('OK'), why))
            # `schema` is the whole point of this probe, so surface it rather
            # than leaving it buried in the JSON. A populated schema would mean
            # the cloudcutter-profile blocker is gone.
            for key in ('schema', 'schemaId'):
                val = _find_key(r, key)
                if val not in (None, '', {}, []):
                    shown = val if isinstance(val, (int, float)) else str(val)
                    print('        %s = %s' % (T.good(key), shown[:400]))
        out[d.get('uuid') or dev_id] = rec

    if a.execute_live:
        path = a.out or os.path.join(ROOT, 'tmp', 'cloud-probe.json')
        parent = os.path.dirname(os.path.abspath(path))
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        write_json_secret(path, {'when': time.strftime('%Y-%m-%dT%H:%M:%S'),
                                 'gid': gid, 'probes': out})
        print('\n  ' + T.good('wrote %s' % path))
    return out


def stage_dump(a, ns, session, devices, gid, homes=None):
    """Everything the account can tell us about these devices, in one JSON file.

    Per device: the full `thing.m.device.get` 4.1 record (productId, mac,
    ownerId, DP snapshot, key pair) plus `thing.m.device.upgrade.info` 1.2 (the
    firmware version). Plus the home record and the raw device-list entries.

    WHAT THIS CANNOT GIVE YOU, and why the file records it: the DP schema and
    the `device_configuration` pin map. Neither is in any account read -- both
    come from a flash dump. A cloudcutter profile needs them, so this dump can
    *identify* a matching profile but cannot build one. That limit is written
    into the output file so a later reader does not have to rediscover it.
    """
    print('\n' + T.head('== dump: every account-side field =='))
    out = {
        'when': time.strftime('%Y-%m-%dT%H:%M:%S'),
        'gid': gid,
        'homes': homes,
        'device_list': devices,
        'devices': {},
        '_limits': [
            'productKey IS in this dump, as upgrade_info.result[].firmwareKey '
            '(type 0, "Main Module"). The repo already records pk/firmk as the '
            'same field (archive/activation-unit-historical/ACTIVATION-SEQUENCE.md:50). '
            'It is NOT a literal productKey field, and it is NOT in the '
            'device_get record -- read it from upgrade_info, or from the BLE '
            'advertisement / UDP-7000 identity reply (tools/tuya_recon.py).',
            'The DP schema and device_configuration (pin map) are not exposed by '
            'any account read; they require a flash dump.',
            'localKey rotates per activation; '
            'uuid is the only stable identifier.',
            'A cloudcutter profile needs schema + device_configuration + exploit '
            'addresses, so this dump identifies a matching profile but cannot '
            'build one.',
            'secKey is ABSENT (not redacted) on a unit whose stock firmware '
            'predates the secKey-issuing activation. The LAN handshake uses '
            'localKey only, so such a unit is still reachable and probeable; '
            'what it cannot pass is the OTA file-HMAC gate, which needs secKey.',
        ],
    }
    for d in devices or []:
        dev_id = d.get('devId')
        uuid_ = d.get('uuid')
        if not dev_id:
            continue
        print('\n  -- %s (%s) --' % (d.get('name'), uuid_))
        entry = {'device_list_entry': d}
        try:
            entry['device_get'] = _signed_read(
                a, ns, session, 'thing.m.device.get', '4.1', {'devId': dev_id})
        except Fail as e:
            entry['device_get_error'] = '%s: %s' % (e.kind, e.detail)
            print('    ' + T.warn('device.get failed: %s' % e.detail))
        try:
            entry['upgrade_info'] = _signed_read(
                a, ns, session, 'thing.m.device.upgrade.info', '1.2',
                {'devId': dev_id})
        except Fail as e:
            entry['upgrade_info_error'] = '%s: %s' % (e.kind, e.detail)
            print('    ' + T.warn('upgrade.info failed: %s' % e.detail))
        out['devices'][uuid_ or dev_id] = entry

    if not devices:
        # Dry run, or a live run whose device list came back empty. Show the
        # per-device plan so the operator can see what a live run would send.
        print('\n  no device list in hand -- per-device plan:')
        for api, ver, body in (
                ('thing.m.device.get', '4.1', '{"devId": <devId>}'),
                ('thing.m.device.upgrade.info', '1.2', '{"devId": <devId>}')):
            print('    %-32s v%-4s body %s' % (api, ver, body))
        print('  (2 requests per device; run --stage devicelist first, or let '
              'this stage chain it)')

    if not a.execute_live:
        print('\n  dry run -- no file written; would write %s' % dump_path(a))
        return out

    path = dump_path(a)
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    write_json_secret(path, out)
    print('\n  ' + T.good('wrote %s' % path))
    print('  %d device(s), %d cloud request(s) total'
          % (len(out['devices']), a.counter.sent))

    # R27: a per-device read failure only ever printed a warning; the file
    # held nothing but `*_error` entries for a device and the stage still
    # reported success (exit 0). Fail the run so that is visible -- the file
    # is still written first, since the partial/error detail in it is the
    # useful part of a failed run.
    failed = [uid for uid, entry in out['devices'].items()
             if 'device_get_error' in entry or 'upgrade_info_error' in entry]
    if failed:
        raise Fail('NO-CLOUD-RECORD',
                   '%d of %d device read(s) failed -- see the _error fields in %s'
                   % (len(failed), len(out['devices']), path))
    return out


def read_container(path):
    if not path:
        raise Fail('PROTOCOL', 'container path required (--container)')
    if not os.path.isfile(path):
        raise Fail('PROTOCOL', 'container not found: %s' % path)
    return open(path, 'rb').read()


def stage_hmac(a, ns, keys):
    print('\n== hmac (offline; one implementation reused) ==')
    sec = keys['secKey'] if keys else os.environ.get('SMARTLIFE_SECKEY')
    if not a.container:
        if not a.execute_live:
            print('  container  <--container not given>')
            print('  would compute HMAC-SHA256(secKey, upper-hex(SHA256(container)))')
            print('  -> pass --container <served image> to actually compute it')
            return None
        raise Fail('PROTOCOL', 'container path required (--container)')
    data = read_container(a.container)
    if not sec:
        if not a.execute_live:
            print('  container %s (%d bytes)' % (a.container, len(data)))
            print('  fileHmac  <pending: secKey comes from the read stage or '
                  'SMARTLIFE_SECKEY>')
            return None
        raise Fail('CREDENTIALS', 'secKey unset (SMARTLIFE_SECKEY or read stage)')
    fh = FH.compute_file_hmac(sec.encode('ascii'), data)
    print('  container %s (%d bytes)' % (a.container, len(data)))
    print('  fileHmac  %s' % show_or_mask(fh.hex(), a.show_secrets))
    print('  (HMAC-SHA256(secKey, uppercase-hex(SHA256(container))))')
    return fh.hex()


def stage_ota(a, ns, keys):
    print('\n== ota (delegated to owner_reflash / ota_flash) ==')
    if a.no_lan and a.execute_live:
        raise Fail('PROTOCOL', '--no-lan forbids all LAN contact, but a live ota stage '
                   'needs it (ARP lookup and the :6668 flash itself) -- drop --no-lan '
                   'to actually flash, or drop --execute-live to keep this a dry run')
    cost_block('ota')
    import ota_flash as OF
    import owner_reflash as SH

    image = a.container or OF.DEFAULT_IMAGE
    if not os.path.isfile(image):
        raise Fail('PROTOCOL', 'image not found: %s' % image)
    raw = open(image, 'rb').read()
    try:
        OF.preflight(raw)
    except SystemExit:
        raise Fail('PROTOCOL', 'image failed ota_flash preflight (see ERROR above)')

    sec = (keys or {}).get('secKey') or os.environ.get('SMARTLIFE_SECKEY')
    lk = (keys or {}).get('localKey') or os.environ.get('SMARTLIFE_LOCALKEY')
    host = a.host

    mac = None
    if a.mac and a.mac.lower() != 'auto':
        try:
            mac = OF.parse_mac(a.mac)
        except ValueError as e:
            raise Fail('PROTOCOL', str(e))
    elif host and a.execute_live:
        try:
            mac = OF.arp_mac(host)
        except RuntimeError as e:
            raise Fail('TRANSPORT', str(e))
    identity = 'MAC unresolved (dry run or --mac not given)'
    blob = raw
    if mac is not None:
        blob, identity = OF.patch_identity(raw, mac)

    fh = None
    if sec:
        fh = SH.compute_file_hmac(blob, sec)
        fh_src = 'computed from secKey'
    else:
        fh_src = 'pending (needs secKey or --filehmac)'

    chunks = (len(blob) + 0x3FF) // 0x400
    print('  target      %s:%d' % (host or '<--host>', SH.DEFAULT_PORT))
    print('  image       %s' % image)
    print('  container   %d bytes, sha256 %s'
          % (len(blob), hashlib.sha256(blob).hexdigest()))
    print('  identity    %s' % identity)
    print('  fileHmac    %s (%s)'
          % (show_or_mask(fh, a.show_secrets), fh_src))
    print('  transfer    ~%d chunk round-trips (full container)' % chunks)
    print('  delegate    owner_reflash.cmd_run(image=<patched temp>, '
          'auto_hmac=<secKey in memory>)')
    if a.show_secrets:
        print('  localkey    %s' % show_or_mask(lk, True))

    if not a.execute_live:
        print('  dry run -- nothing sent to :%d' % SH.DEFAULT_PORT)
        return None
    if not host:
        raise Fail('PROTOCOL', 'live ota needs --host')
    if not a.yes:
        raise Fail('LIVE-GATE', 'live ota requires --yes in addition to '
                   '--execute-live (this writes flash)')
    if not lk:
        raise Fail('CREDENTIALS', 'localKey unset (SMARTLIFE_LOCALKEY or read stage)')
    if not sec:
        raise Fail('CREDENTIALS', 'secKey unset (SMARTLIFE_SECKEY or read stage)')
    if a.ota_wait < 60:
        raise Fail('PROTOCOL', '--ota-wait below 60 s cannot finish a transfer')

    import tempfile
    tmp = tempfile.NamedTemporaryFile(prefix='smartlife-', suffix='.bin',
                                      delete=False)
    tmp.write(blob)
    tmp.close()
    try:
        run_ns = argparse.Namespace(
            host=host, port=SH.DEFAULT_PORT, localkey=lk, localkey_file=None,
            image=tmp.name,
            version=a.version, channel='0', patch_magic=False, mode=a.mode,
            start_seq=1, serve=None, dry_run=False, timeout=a.timeout,
            wait=a.ota_wait, max_chunks=None, confirm_max_chunks_risk=False,
            yes=True,  # a.yes was already required above to reach this point
            filehmac=None, auto_hmac=sec)
        return SH.cmd_run(run_ns)
    finally:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass


# --------------------------------------------------------------------------
# self-test (offline)
# --------------------------------------------------------------------------

def self_test(a):
    print('== smartlife_reflash self-test (offline) ==')
    ok = True

    # 1. discovery seal -> unseal round-trip
    try:
        fr = D.seal(0x25, b'{"from":"app","ip":"10.1.2.3"}')
        typ, text = D.unseal(fr)
        r1 = (typ == 0x25 and json.loads(text) == {'from': 'app', 'ip': '10.1.2.3'})
    except Exception as e:                                  # noqa: BLE001
        r1 = False
        print('  discovery round-trip raised: %r' % e)
    print('  discovery seal->unseal : %s' % ('OK' if r1 else 'FAIL'))
    ok &= r1

    # 2. envelope sign -> verify round-trip with synthetic (rid, ecode)
    ns = make_ns(a)
    h = boot_harness(ns)
    rid, ecode = 'selftest-rid', None
    key = h.get_encrypto_key(rid, ecode)
    inner = json.dumps({'result': {'ok': True}, 'success': True},
                       separators=(',', ':')).encode()
    blob = h.aes_gcm_encrypt_append_nonce(key, gzip.compress(inner))
    b64 = base64.b64encode(blob).decode('ascii')
    t = '1700000000'
    sig = hashlib.md5(('result=%s||t=%s||%s' % (b64, t, key.decode('latin1')))
                      .encode()).hexdigest()
    env = {'t': t, 'sign': sig, 'result': b64}
    try:
        got = open_envelope(env, rid, ecode, h, ecode_is_fresh=True)
        r2 = got.get('result', {}).get('ok') is True
    except Exception as e:                                  # noqa: BLE001
        r2 = False
        print('  envelope round-trip raised: %r' % e)
    print('  envelope sign->verify  : %s' % ('OK' if r2 else 'FAIL'))
    ok &= r2

    # 3. ecode rotation detection (held envelope vs a different ecode)
    try:
        open_envelope(env, rid, 'different-ecode', h, ecode_is_fresh=False)
        r3 = False
    except Fail as e:
        r3 = (e.kind == 'ECODE-ROTATION')
    print('  ecode-rotation detect  : %s' % ('OK' if r3 else 'FAIL'))
    ok &= r3

    # 4. fileHmac known-answer vector through the one implementation.
    #    Drive file_hmac.py's own banked-pair check so the Unit-2 key is not
    #    restated in this file; assert the published digest appears as a HIT.
    try:
        import contextlib
        import io
        buf = io.StringIO()
        _argv = sys.argv
        sys.argv = ['file_hmac.py']
        try:
            with contextlib.redirect_stdout(buf):
                FH.main()
        finally:
            sys.argv = _argv
        out = buf.getvalue()
        first = [ln for ln in out.splitlines() if 'RCZL-r34d-openbeken.bin' in ln]
        r4 = bool(first) and 'HIT' in first[0] and KAT_HMAC in out
        if not r4:
            print(out)
    except Exception as e:                                  # noqa: BLE001
        r4 = False
        print('  fileHmac KAT raised: %r' % e)
    print('  fileHmac KAT: %s' % ('OK' if r4 else 'FAIL'))
    ok &= r4

    # 5. native sign vector (harness sanity)
    try:
        rc, out = h.sign('a=android||v=7.12.0||', md=ns.md)
        r5 = (out == '88296a57f573002df84d343c22996dec87548da549ce913c1d97e4587c41324d')
    except Exception as e:                                  # noqa: BLE001
        r5 = False
        print('  sign vector raised: %r' % e)
    print('  native sign vector     : %s' % ('OK' if r5 else 'FAIL'))
    ok &= r5

    # 6. credential-absence check (no env, no prompt -> CREDENTIALS)
    saved = {k: os.environ.pop(k, None)
             for k in ('SMARTLIFE_EMAIL', 'SMARTLIFE_PASSWORD')}
    try:
        get_secret('SMARTLIFE_EMAIL', 'account email', allow_prompt=False)
        r6 = False
    except Fail as e:
        r6 = (e.kind == 'CREDENTIALS')
    finally:
        for k, v in saved.items():
            if v is not None:
                os.environ[k] = v
    print('  credential-absence     : %s' % ('OK' if r6 else 'FAIL'))
    ok &= r6

    # 7. live-gate predicate
    try:
        require_live(False)
        r7 = False
    except Fail as e:
        r7 = (e.kind == 'LIVE-GATE')
    print('  live-gate refusal      : %s' % ('OK' if r7 else 'FAIL'))
    ok &= r7

    # 8. a successful record with nested DP 'code' fields is not an error
    dp = {'success': True,
          'result': {'devId': 'x', 'dps': [{'code': 'switch_1', 'value': True}]}}
    try:
        classify_error(dp)
        r8 = True
    except Fail as e:
        r8 = False
        print('  DP-code false positive: %s' % e)
    print('  no DP-code false positive: %s' % ('OK' if r8 else 'FAIL'))
    ok &= r8

    # 9. the body-less gid request (m.life.home.space.list) assembles + signs
    #    offline: no postData, 64-char sign, m.life.* name not rewritten.
    try:
        ns9 = make_ns(a)
        ns9.time = 1700000000
        _, form9, _ = build_signed(h, ns9, 'm.life.home.space.list', '1.0',
                                   'selftest-rid', 'selftest-sid', None, None)
        r9 = (form9.get('a') == 'm.life.home.space.list'
              and 'postData' not in form9
              and len(form9.get('sign', '')) == 64
              and form9.get('sid') == 'selftest-sid')
    except Exception as e:                                  # noqa: BLE001
        r9 = False
        print('  home.space.list build raised: %r' % e)
    print('  gid request build        : %s' % ('OK' if r9 else 'FAIL'))
    ok &= r9

    # 10. the gid-bearing device-list request (m.life.my.group.device.list 2.2)
    #     assembles with an AES-GCM-encrypted body carrying the gid, signs, and
    #     the body round-trips (build_signed raises on a round-trip mismatch).
    #     The gid is in the body only; it must NOT appear as a URL param.
    try:
        ns10 = make_ns(a)
        ns10.time = 1700000000
        body10 = json.dumps({'gid': 123456789}, separators=(',', ':'))
        _, form10, si10 = build_signed(h, ns10, 'm.life.my.group.device.list',
                                       '2.2', 'selftest-rid', 'selftest-sid',
                                       body10, None)
        r10 = (form10.get('a') == 'm.life.my.group.device.list'
               and 'postData' in form10
               and 'gid' not in form10
               and len(form10.get('sign', '')) == 64
               and 'postData' in si10)
    except Exception as e:                                  # noqa: BLE001
        r10 = False
        print('  device.list build raised: %r' % e)
    print('  device.list build        : %s' % ('OK' if r10 else 'FAIL'))
    ok &= r10

    # 11. the batch wrapper variant: thing.m.api.batch.invoke 1.0 carrying a
    #     device.list member. The wrapper is the one whose call site sets a gid
    #     URL param, so unlike the standalone call a gid URL param is EXPECTED.
    #     The member itself must match ApiBean.initSign() (classes14.dex): its
    #     payload goes in `params` as the encrypted postData STRING, and it
    #     carries its own requestId/t/sign. The first live run sent a nested
    #     `postData` object with no per-member sign and got an empty result
    #     so pin the shape here.
    try:
        ns11 = make_ns(a)
        ns11.time = 1700000000
        member11 = _batch_member(h, ns11, 'selftest-sid',
                                 'm.life.my.group.device.list', '2.2',
                                 json.dumps({'gid': 123456789},
                                            separators=(',', ':')), None)
        body11 = json.dumps({'apis': [member11], 'gid': 123456789},
                            separators=(',', ':'))
        _, form11, si11 = build_signed(h, ns11, 'thing.m.api.batch.invoke',
                                       '1.0', 'selftest-rid', 'selftest-sid',
                                       body11, None)
        # checkAPIName rewrites thing.* -> smartlife.*, so the wire name is
        # smartlife.m.api.batch.invoke even though the app constant is thing.*.
        r11 = (form11.get('a') == 'smartlife.m.api.batch.invoke'
               and form11.get('v') == '1.0'
               and 'postData' in form11
               and len(form11.get('sign', '')) == 64
               and 'postData' in si11
               # the member shape ApiBean.initSign() actually builds
               and set(member11) == {'a', 'v', 'et', 'params', 'requestId',
                                     't', 'sign'}
               and 'postData' not in member11
               and isinstance(member11.get('params'), str)
               and len(member11.get('sign') or '') == 64
               and member11.get('a') == 'm.life.my.group.device.list')
    except Exception as e:                                  # noqa: BLE001
        r11 = False
        print('  batch.invoke build raised: %r' % e)
    print('  batch.invoke build       : %s' % ('OK' if r11 else 'FAIL'))
    ok &= r11

    # 12. the batch wrapper's RESPONSE shape: one result object per member, so the
    #     device list sits one level deeper than in the standalone call. _devices()
    #     must still find it -- a direct read that returns [] must fall through to
    #     the recursive walk rather than reporting an empty home.
    try:
        standalone = [{'devId': 'd1', 'localKey': 'k1'},
                      {'devId': 'd2', 'localKey': 'k2'}]
        batched = {'result': [{'a': 'm.life.my.group.device.list',
                               'result': standalone}]}
        r12 = (_devices(standalone) == standalone
               and _devices({'result': standalone}) == standalone
               and _devices(batched) == standalone)
    except Exception as e:                                  # noqa: BLE001
        r12 = False
        print('  batch response parse raised: %r' % e)
    print('  batch response parse     : %s' % ('OK' if r12 else 'FAIL'))
    ok &= r12

    # 13. the dump stage's request shapes. upgrade.info posts devId only, and
    #     device.get posts devId only -- both must build a signed form with a
    #     postData (encrypted body) and no gid URL param. Also assert the dump
    #     path defaults under tmp/, which is gitignored, because the file carries
    #     localKey/secKey.
    try:
        ns.time = 1700000000
        forms = {}
        for api, ver in (('thing.m.device.get', '4.1'),
                         ('thing.m.device.upgrade.info', '1.2')):
            _, form, _ = build_signed(h, ns, api, ver, 'selftest-rid', 'sid',
                                      '{"devId":"d1"}', None)
            forms[api] = form
        r13 = all('postData' in f and 'gid' not in f for f in forms.values())
        a.out = None
        r13 = r13 and dump_path(a).replace('\\', '/').endswith('tmp/cloud-dump.json')
        a.out = 'x.json'
        r13 = r13 and dump_path(a) == 'x.json'
        a.out = None
    except Exception as e:                                  # noqa: BLE001
        r13 = False
        print('  dump request build raised: %r' % e)
    print('  dump request build       : %s' % ('OK' if r13 else 'FAIL'))
    ok &= r13

    # 14. region resolution and the login-response redirect
    try:
        r14 = True
        # default start is the us region
        r14 &= resolve_api_url() == API_URL
        # --region picks that region's host
        r14 &= resolve_api_url('eu') == REGION_HOSTS['eu']
        r14 &= resolve_api_url('sg') == REGION_HOSTS['sg']
        # --api-url wins over --region
        r14 &= resolve_api_url('eu', 'https://x/api.json') == 'https://x/api.json'
        # country follows the region
        r14 &= resolve_country('sg') == 'SG'
        r14 &= resolve_country() == COUNTRY
        # mobileApiUrl is read out of a login response and normalised to /api.json
        r14 &= api_url_from_login(
            {'result': {'domain': {'mobileApiUrl': 'https://a1-sg.lifeaiot.com'}}}
        ) == 'https://a1-sg.lifeaiot.com/api.json'
        r14 &= api_url_from_login(
            {'mobileApiUrl': 'https://a1-eu.lifeaiot.com/'}
        ) == 'https://a1-eu.lifeaiot.com/api.json'
        r14 &= api_url_from_login(
            {'mobileApiUrl': 'https://a1-us.lifeaiot.com/api.json'}
        ) == 'https://a1-us.lifeaiot.com/api.json'
        # absent or malformed -> None, so the caller keeps its starting endpoint
        r14 &= api_url_from_login({'result': {}}) is None
        r14 &= api_url_from_login({'mobileApiUrl': 'not-a-url'}) is None
        r14 &= api_url_from_login(None) is None
        # a session without api_url falls back to the module default
        r14 &= session_api_url({}) == API_URL
        r14 &= session_api_url(None) == API_URL
        r14 &= session_api_url({'api_url': 'https://a1-sg.lifeaiot.com/api.json'}) \
            == 'https://a1-sg.lifeaiot.com/api.json'
    except Exception as e:                                  # noqa: BLE001
        r14 = False
        print('  region resolution raised: %r' % e)
    print('  region resolution        : %s' % ('OK' if r14 else 'FAIL'))
    ok &= r14

    # 15. `gid` on the blu.* calls is an UNSIGNED URL param, not a body field.
    #     The app sets it with setGid, and it is absent from
    #     ThingApiSignManager's key set (B.ALLOW_LIST), so it must appear in the
    #     form but NOT in the canonical sign string. Sending it in the body is
    #     what produced USER_GROUP_ID_IS_BLANK on every earlier probe run.
    try:
        ns15 = make_ns(a)
        ns15.time = 1700000000
        dev15 = {'mac': '001122334455', 'productId': 'p1',
                 'uuid': 'a1a1a1a1a1a1a1a1'}
        body15 = blu_active_body(dev15, True)
        _, form15, si15 = build_signed(h, ns15, 'thing.m.device.blu.active',
                                       '1.0', 'selftest-rid', 'selftest-sid',
                                       json.dumps(body15, separators=(',', ':')),
                                       None, {'gid': '123456'})
        r15 = (form15.get('gid') == '123456'      # sent on the wire
               and 'gid=' not in si15                # but not signed
               and 'gid' not in body15               # and not in the body
               and 'uuid' in body15                  # v1.0 carries uuid
               and 'uuid' not in blu_active_body(dev15, False))  # v2.0 does not
    except Exception as e:                                  # noqa: BLE001
        r15 = False
        print('  blu.active gid param raised: %r' % e)
    print('  blu.active gid param     : %s' % ('OK' if r15 else 'FAIL'))
    ok &= r15

    # 16. the `thing.m.device.active` v2.0 body (the endpoint the BT-only
    #     pairing flow actually uses). The probe sends
    #     a placeholder encryptedAuthKey -- the real one is md5AsBase64For16 of a
    #     pairing token that is long dead for an activated device -- so this
    #     check pins the *shape*: devId/productKey from the device row, the
    #     v2.0-specific cloudPv, and gid as an unsigned URL param like blu.*.
    try:
        ns16 = make_ns(a)
        ns16.time = 1700000000
        dev16 = {'devId': 'exampledevid1234567890', 'mac': '001122334455',
                 'productId': 'exampleproductkey', 'uuid': 'b2b2b2b2b2b2b2b2'}
        body16 = device_active_body(dev16)
        r16 = (body16.get('devId') == dev16['devId']
               and body16.get('productKey') == dev16['productId']
               and body16.get('cloudPv') == '2.2'     # the v2.0 marker
               and body16.get('sv') == '1.0'
               and body16.get('ability') == 5
               and body16.get('bindUser') is True
               and 'timeZone' in body16
               and 'uuid' not in body16               # v2.0 does not carry uuid
               and 'encryptedAuthKey' in body16)      # placeholder, not a real token
        _, form16, si16 = build_signed(h, ns16, 'thing.m.device.active',
                                       '2.0', 'selftest-rid', 'selftest-sid',
                                       json.dumps(body16, separators=(',', ':')),
                                       None, {'gid': '123456'})
        r16 &= form16.get('gid') == '123456' and 'gid=' not in si16
    except Exception as e:                                  # noqa: BLE001
        r16 = False
        print('  device.active body raised: %r' % e)
    print('  device.active body       : %s' % ('OK' if r16 else 'FAIL'))
    ok &= r16

    print('\nSELF-TEST %s' % ('GREEN' if ok else 'RED'))
    return 0 if ok else 2


def require_live(flag):
    if not flag:
        raise Fail('LIVE-GATE', 'a live stage needs --execute-live')


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def resolve_sequence(a):
    ALL = ['discovery', 'login', 'read', 'hmac', 'ota']
    if a.stage == 'all':
        seq = list(ALL)
        if a.from_stage:
            seq = seq[seq.index(a.from_stage):]
        return seq
    if a.stage == 'gid':
        return ['login', 'gid']            # standalone read; not part of ALL
    if a.stage == 'devicelist':
        # gid supplied -> login+read; else chain the gid stage in one session
        return (['login', 'devicelist'] if a.gid is not None
                else ['login', 'gid', 'devicelist'])
    if a.stage == 'devicelist-batch':
        return (['login', 'devicelist-batch'] if a.gid is not None
                else ['login', 'gid', 'devicelist-batch'])
    if a.stage == 'dump':
        # One login session for every read: ecode rotates per login, so a
        # send-and-decrypt must not straddle two sessions.
        return (['login', 'devicelist', 'dump'] if a.gid is not None
                else ['login', 'gid', 'devicelist', 'dump'])
    if a.stage == 'upgrade-info':
        return ['login', 'upgrade-info']
    if a.stage == 'probe':
        return (['login', 'devicelist', 'probe'] if a.gid is not None
                else ['login', 'gid', 'devicelist', 'probe'])
    seq = [a.stage]
    if a.stage == 'read':
        seq = ['login', 'read']
    if a.from_stage:
        start = ALL.index(a.from_stage)
        end = ALL.index(a.stage)
        if start > end:
            raise Fail('PROTOCOL', '--from-stage is after --stage')
        seq = ALL[start:end + 1]
    return seq


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
        allow_abbrev=False)
    ap.add_argument('--stage', default='all',
                    choices=['discovery', 'login', 'read', 'gid', 'devicelist',
                             'devicelist-batch', 'upgrade-info', 'dump', 'probe',
                             'hmac', 'ota', 'all'])
    ap.add_argument('--from-stage', default=None, choices=['discovery', 'login',
                                                           'read', 'hmac', 'ota'])
    ap.add_argument('--devId', default=None)
    ap.add_argument('--region', default=None, choices=sorted(REGION_HOSTS),
                    help='starting region for the login. The login response names '
                         'the account\'s real region in mobileApiUrl and the tool '
                         'follows it, so this only matters if the default (us) '
                         'cannot even complete the token exchange.')
    ap.add_argument('--api-url', default=None,
                    help='override the atop endpoint entirely (default: '
                         'SMARTLIFE_API_URL, else the us region)')
    ap.add_argument('--gid', type=int, default=None,
                    help='home/group id for the device list; omit to chain the '
                         'gid stage in the same login session')
    ap.add_argument('--uuid', default=None)
    ap.add_argument('--mac', default=None, help="'auto' or aa:bb:cc:dd:ee:ff")
    ap.add_argument('--host', default=None, help='target IP for ota')
    ap.add_argument('--container', default=None,
                    help='served image for hmac/ota (default ota image)')
    live_group = ap.add_mutually_exclusive_group()
    live_group.add_argument('--execute-live', action='store_true',
                            help='permit cloud POSTs and :6668 contact (default: dry run)')
    live_group.add_argument('--dry-run', action='store_true',
                            help='explicit, enforced no-op (the default even without this '
                                 'flag). Mutually exclusive with --execute-live: it used to '
                                 'be read nowhere, so --execute-live --yes --dry-run together '
                                 'still wrote flash')
    ap.add_argument('--yes', action='store_true',
                    help='required for a live ota (flash write)')
    ap.add_argument('--no-lan', action='store_true',
                    help='perform no LAN contact at all, even SAFE discovery')
    ap.add_argument('--show-secrets', action='store_true')
    ap.add_argument('--show-response', action='store_true',
                    help='print the decrypted response body of a read stage. '
                         'Diagnostic only: use it when a stage reports that it '
                         'found nothing, so the shape is evidence rather than a '
                         'guess.')
    ap.add_argument('--out', default=None,
                    help='where --stage dump writes (default tmp/cloud-dump.json, '
                         'which is gitignored because it carries localKey/secKey)')
    ap.add_argument('--probe-keys', action='store_true',
                    help='ALSO call m.thing.device.create.keys during --stage probe. '
                         'OFF by default: the endpoint name suggests it may MINT a '
                         'key pair rather than fetch one, and a mint rewrites the '
                         'target\'s cloud record. '
                         'Only use it on a unit you are willing to re-activate.')
    ap.add_argument('--probe-bind', action='store_true',
                    help='ALSO call thing.m.device.active / blu.active / blu.preactive '
                         'during --stage probe. OFF by default: these carry '
                         'bindUser=true, a real bind/rotate against the cloud record, '
                         'not a read -- despite the stage being documented as read-only. '
                         'Requires --devId (never fires against every device at once).')
    ap.add_argument('--ota-type', type=int, default=0,
                    help='firmware channel for the local-upgrade probe (default 0 = '
                         'Main Module). thing.m.local.device.upgrade.info REQUIRES '
                         'types+versions; the app builds them from its cached '
                         'FirmwareUpgradeInfoBean.')
    ap.add_argument('--ota-version', default='1.1.17',
                    help='current firmware version for the local-upgrade probe '
                         '(default 1.1.17, the Series 3 stock version). Must match '
                         'what the device actually reports or the cloud answers '
                         'about a different baseline.')
    ap.add_argument('--registry', default=REG.DEFAULT_PATH,
                    help='device-registry JSON (default %s in the working dir): '
                         'records known devices and flags changed keys' % REG.DEFAULT_PATH)
    ap.add_argument('--no-registry', action='store_true',
                    help='do not read or write the device registry')
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--ip', default=None, help='this host IP on the unit subnet')
    ap.add_argument('--broadcast', default='255.255.255.255')
    ap.add_argument('--wait', type=float, default=8.0,
                    help='discovery reply wait, in seconds (default 8)')
    ap.add_argument('--ota-wait', type=float, default=300.0,
                    help='whole-transfer time budget for the ota stage, in seconds '
                         '(default 300; separate from --wait, which is for discovery '
                         'only -- sharing one value used to mean the ota stage inherited '
                         "--wait's 8s default and always refused its own 60s floor)")
    ap.add_argument('--timeout', type=float, default=8.0)
    ap.add_argument('--version', default='1.0.0')
    ap.add_argument('--mode', choices=['gcm', 'cbc'], default='gcm')
    ap.add_argument('--device-id', default='', help='phone identifier for signing')
    ap.add_argument('--lang', default='en')
    ap.add_argument('--apk', default=B.APK_DEFAULT)
    ap.add_argument('--cert', default=B.CERT_DEFAULT)
    ap.add_argument('--sec', default=B.SEC_DEFAULT)
    ap.add_argument('--alg', default=B.ALG_DEFAULT)
    ap.add_argument('--app-secret', default=B.APP_SECRET_DEFAULT)
    ap.add_argument('--app-id', default=B.APP_ID_DEFAULT)
    ap.add_argument('--md', type=int, default=0)
    a = ap.parse_args()
    a.counter = Counter()

    if a.self_test:
        try:
            return self_test(a)
        except Fail as e:
            print(T.bad('FAIL %s: %s' % (e.kind, e.detail)), file=sys.stderr)
            return 2

    try:
        seq = resolve_sequence(a)
        ns = make_ns(a)
        mode = 'LIVE' if a.execute_live else 'DRY RUN'
        print('Smart Life account reader   [%s]   steps: %s'
              % (T.good(mode) if a.execute_live else T.dim(mode),
                 ' -> '.join(seq)))
        print('credentials come from env vars or a hidden prompt, never the command line')
        if not a.execute_live:
            print('dry run -- nothing is sent; add --execute-live to act')

        disc = session = keys = None
        dev_id = a.devId

        if 'discovery' in seq:
            disc = stage_discovery(a, ns)
            if disc and not dev_id:
                dev_id = disc.get('gwId')

        if 'login' in seq:
            session = stage_login(a, ns)      # live: sends; dry: prints the plan

        if 'read' in seq:
            # A held session may be supplied by env (resume without a login).
            if session is None and not a.execute_live:
                pass
            if session is None and a.execute_live:
                env_sid = os.environ.get('SMARTLIFE_SID')
                env_ecode = os.environ.get('SMARTLIFE_ECODE')
                if env_sid:
                    session = {'sid': env_sid,
                               'ecode': env_ecode or None,
                               'uid': None, 'harness': None,
                               'source': 'env'}
                else:
                    session = stage_login(a, ns)
            if session is None and not a.execute_live:
                # dry-run read: still show the request shape with a synthetic sid
                h = boot_harness(ns)
                session = {'sid': '<sid from login>', 'ecode': None,
                           'uid': None, 'harness': h, 'source': 'synthetic'}
            keys = stage_read(a, ns, session, dev_id)

        gid_homes = None
        dl_devices = None
        dl_gid = a.gid
        if 'gid' in seq:
            gsession = session
            if gsession is None:
                if a.execute_live:
                    env_sid = os.environ.get('SMARTLIFE_SID')
                    env_ecode = os.environ.get('SMARTLIFE_ECODE')
                    if env_sid:
                        gsession = {'sid': env_sid, 'ecode': env_ecode or None,
                                    'uid': None, 'harness': None, 'source': 'env'}
                    else:
                        gsession = stage_login(a, ns)
                else:
                    gsession = {'sid': '<sid from login>', 'ecode': None,
                                'uid': None, 'harness': boot_harness(ns),
                                'source': 'synthetic'}
            gid_homes = stage_gid(a, ns, gsession)

        if 'devicelist' in seq:
            dsession = session
            if dsession is None:
                if a.execute_live:
                    env_sid = os.environ.get('SMARTLIFE_SID')
                    env_ecode = os.environ.get('SMARTLIFE_ECODE')
                    if env_sid:
                        dsession = {'sid': env_sid, 'ecode': env_ecode or None,
                                    'uid': None, 'harness': None, 'source': 'env'}
                    else:
                        dsession = stage_login(a, ns)
                else:
                    dsession = {'sid': '<sid from login>', 'ecode': None,
                                'uid': None, 'harness': boot_harness(ns),
                                'source': 'synthetic'}
            dl_gid = resolve_gid(a, gid_homes)
            dl_devices = stage_devicelist(a, ns, dsession, dl_gid)

        if 'devicelist-batch' in seq:
            bsession = session
            if bsession is None:
                if a.execute_live:
                    env_sid = os.environ.get('SMARTLIFE_SID')
                    env_ecode = os.environ.get('SMARTLIFE_ECODE')
                    if env_sid:
                        bsession = {'sid': env_sid, 'ecode': env_ecode or None,
                                    'uid': None, 'harness': None, 'source': 'env'}
                    else:
                        bsession = stage_login(a, ns)
                else:
                    bsession = {'sid': '<sid from login>', 'ecode': None,
                                'uid': None, 'harness': boot_harness(ns),
                                'source': 'synthetic'}
            b_gid = resolve_gid(a, gid_homes)
            stage_devicelist_batch(a, ns, bsession, b_gid)

        if 'upgrade-info' in seq:
            usession = session
            if usession is None:
                if a.execute_live:
                    env_sid = os.environ.get('SMARTLIFE_SID')
                    env_ecode = os.environ.get('SMARTLIFE_ECODE')
                    if env_sid:
                        usession = {'sid': env_sid, 'ecode': env_ecode or None,
                                    'uid': None, 'harness': None, 'source': 'env'}
                    else:
                        usession = stage_login(a, ns)
                else:
                    usession = {'sid': '<sid from login>', 'ecode': None,
                                'uid': None, 'harness': boot_harness(ns),
                                'source': 'synthetic'}
            stage_upgrade_info(a, ns, usession, dev_id)

        if 'dump' in seq:
            dsession = session
            if dsession is None:
                if a.execute_live:
                    env_sid = os.environ.get('SMARTLIFE_SID')
                    env_ecode = os.environ.get('SMARTLIFE_ECODE')
                    if env_sid:
                        dsession = {'sid': env_sid, 'ecode': env_ecode or None,
                                    'uid': None, 'harness': None, 'source': 'env'}
                    else:
                        dsession = stage_login(a, ns)
                else:
                    dsession = {'sid': '<sid from login>', 'ecode': None,
                                'uid': None, 'harness': boot_harness(ns),
                                'source': 'synthetic'}
            stage_dump(a, ns, dsession, dl_devices, dl_gid, gid_homes)

        if 'probe' in seq:
            psession = session
            if psession is None:
                if a.execute_live:
                    env_sid = os.environ.get('SMARTLIFE_SID')
                    env_ecode = os.environ.get('SMARTLIFE_ECODE')
                    if env_sid:
                        psession = {'sid': env_sid, 'ecode': env_ecode or None,
                                    'uid': None, 'harness': None, 'source': 'env'}
                    else:
                        psession = stage_login(a, ns)
                else:
                    psession = {'sid': '<sid from login>', 'ecode': None,
                                'uid': None, 'harness': boot_harness(ns),
                                'source': 'synthetic'}
            stage_probe(a, ns, psession, dl_devices, dl_gid)

        if 'hmac' in seq:
            hmac_hex = stage_hmac(a, ns, keys)

        if 'ota' in seq:
            ota_rc = stage_ota(a, ns, keys)
            if ota_rc:
                # R7: this return value used to be dropped entirely, so a
                # failed or truncated transfer still printed "done" below
                # and exited 0.
                print(T.bad('\nOTA did not complete cleanly (rc=%s). Do NOT power-cycle '
                            'the unit -- check it with tools/wedge_healthcheck.py before '
                            'anything else.' % ota_rc), file=sys.stderr)
                return ota_rc

        if a.execute_live:
            print('\ndone -- %d Smart Life request(s) sent.' % a.counter.sent)
        else:
            print('\ndry run complete -- nothing was sent.')
            print('add --execute-live (plus --yes for a flash) to act for real.')
        return 0
    except Fail as e:
        print(T.bad('\nFAIL %s: %s' % (e.kind, e.detail)), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('\ninterrupted', file=sys.stderr)
        return 130


if __name__ == '__main__':
    sys.exit(main())
