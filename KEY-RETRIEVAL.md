# Reading your keys

The Series 4 reflash needs two of the device's keys: `localKey`, which opens the
LAN session, and `secKey`, which signs the OTA completion check. What each key
is and why the reflash needs it: [ARCHITECTURE.md](ARCHITECTURE.md). This page
is how you read them from your own device.

There are two routes, and they recover the same two keys.

| Route | Case open | UART | Needs a cloud credential | Gets |
|---|---|---|---|---|
| A: flash dump | Yes | Yes | No | Every key in flash, factory-burned ones included |
| B: cloud read | No | No | Your Tuya account password | The activation-issued `localKey` and `secKey` |

Route A is in [FLASHING.md](FLASHING.md): open the case, dump the stock
firmware over UART, and run `tools/kv_decode.py` over the dump. It is the only
route that needs no account, and it is how every dump in [`dump/`](dump/README.md)
was taken.

Route B reads the keys from your own account over the network, with the case
shut. The rest of this page is Route B.

## Smart Life, not Grid Connect

Grid Connect is Arlec's Australian branding of the Tuya app. The two apps talk
to the same Tuya cloud, but everything here was built and tested against **Smart
Life**, and Smart Life is the supported path. The signer this tool runs (below)
is bound to the Smart Life APK's signing certificate and assets, so a Grid
Connect build would need its own extraction and has not been tried.

If your plug is paired in Grid Connect, add it to Smart Life and read it there.
Re-pairing re-activates the unit and mints a fresh `localKey`, which is fine:
read the keys after it is back online in Smart Life.

## What Route B needs

- The plug added to a Smart Life account you control, and currently activated.
  A factory-fresh unit has no activation-issued keys yet, so Route B cannot
  reach it until it has been added to the app at least once.
- The plug on the same LAN segment as the machine running the tool.
- Your Smart Life account email and password.
- Python 3.12, with the Route B dependencies installed: `pip install -r
  requirements.txt` (that file also lists the Route A serial extras, which
  Route B does not need).
- Nothing from the Smart Life APK. The signer and everything it needs ship in
  the repo under `vendor/smartlife/`; see below.

## The vendor signer

Every Tuya cloud request carries a `sign` computed by native code inside the
Smart Life app (`libthing_security.so`). Rather than reimplement that code, the
tool runs the vendor's own library offline in an emulator: the same bytes go in
and the same signature comes out, so no phone is involved.

The signer runs on two native libraries, `libthing_security.so` and its
companion `libthing_security_algorithm.so`, plus two of the app's assets
(`t_s.bmp`, `tecrkcehc_ext`) and the APK's signing certificate. All of it ships
in this repo under `vendor/smartlife/`, so there is nothing to extract from the
APK. The build it was taken from is Smart Life 7.12.0, versionCode 874; the file
names, sizes and hashes are in
[`vendor/smartlife/README.md`](vendor/smartlife/README.md).

## The tool

`tools/smartlife_reflash.py` runs the whole chain: find the device, log in, read
its keys, and (optionally) serve the OTA. It runs one stage or the lot, and it
is a dry run until you say otherwise.

**It is a dry run by default.** Without `--execute-live` it performs only the
offline and read-nothing steps, and prints the exact cloud request or flash
command it would send, redacted, then stops. `--execute-live` is required before
any cloud POST or any `:6668` contact. The flash write needs `--yes` on top of
that, because a truncated transfer bricks the unit and the only recovery is
UART.

The stages this page uses (`read`, `devicelist`, `gid`, `dump`) are plain reads:
the key read is `thing.m.device.get`, and none of them calls `keys.get.create` or
anything that binds or rotates your device. `--stage probe` is different: by
default it only probes other read endpoints, but passing `--probe-keys` or
`--probe-bind` adds calls that may mint a key pair or re-bind the device, so
both are off unless you ask for them, and `--probe-bind` also requires `--devId`
so it is never fired at every device in the account at once. Credentials come
from `SMARTLIFE_EMAIL` and `SMARTLIFE_PASSWORD` in the environment, or a
terminal prompt. They are never passed on the command line and are held in
memory for the one run. Each run logs in once, because the session's `ecode`
rotates per login.

### Read the keys

Set your region if the account is not on the US data centre (the default). Pass
`--region` with the data centre your account lives on, or set
`SMARTLIFE_API_URL`.

List every device in the account and its keys:

```powershell
$env:SMARTLIFE_EMAIL = 'you@example.com'; $env:SMARTLIFE_PASSWORD = '...'
python tools/smartlife_reflash.py --stage devicelist --execute-live
```

Or read one device, once you know its `devId`:

```powershell
python tools/smartlife_reflash.py --stage read --devId <devId> --execute-live
```

Either prints `localKey` and `secKey` for the device. Run it once without
`--execute-live` first to see what it will send.

### Reflash with the keys in hand

With both keys read, the reflash rides Tuya's own LAN OTA path. The served
image, the identity patch and the flash write are the same ones Route A feeds;
[SERIES-4.md](SERIES-4.md) covers the OTA path and [PROVISIONING.md](PROVISIONING.md)
covers what to do once OpenBeken boots. To drive the write from this tool:

```powershell
$env:SMARTLIFE_LOCALKEY = '...'; $env:SMARTLIFE_SECKEY = '...'
python tools/smartlife_reflash.py --stage ota --host <device IP> `
    --container served-images/RCZL-r34d-openbeken.bin --execute-live --yes
```

## What Route B cannot give you

The factory-burned pair, `psk30_key` and `auth_key`, never leaves the flash.
Route B never sees it, and the reflash does not need it. If you want those keys,
that is Route A.
