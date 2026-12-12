# vendor/smartlife

The phone-free key read ([../../KEY-RETRIEVAL.md](../../KEY-RETRIEVAL.md)) runs
the Smart Life app's own request signer offline, in an emulator. That signer is
Tuya's native code; it reads a couple of the app's assets and checks the app's
signing certificate. All of it ships here, so the key read needs nothing pulled
from the APK.

`tools/appsign_emu.py` sets the default paths (`APK_DEFAULT`, `CERT_DEFAULT`,
`SEC_DEFAULT`, `ALG_DEFAULT`) to these files, and every other tool inherits
them; each is overridable with `--apk`, `--cert`, `--sec` and `--alg`.

| file | bytes | sha256 |
|---|---|---|
| `libthing_security.so` | 210,040 | `dc760fb0b3c8dad58778b4f6820488917dc8dae23244abbf8bd728c734ef1b2c` |
| `libthing_security_algorithm.so` | 79,168 | `401954bae1c402b3b4b4145ebd5b180bd90d0e18f02ff67b6c804e143512f903` |
| `com.tuya.smartlife.sign-assets.zip` | 22,992 | `ae2db615996c33b0187c3eb4a156dd2778859904d081ad5c3f73ec564deeb05e` |
| `apksig_cert.der` | 903 | `0fc361999cc0c35ba8aca57daa5593a20cf55727702ea85ad7b3228949f888fe` |

The zip carries only the two assets the signer actually reads, `assets/t_s.bmp`
and `assets/tecrkcehc_ext`.

These are the build the tools were written against: **Smart Life 7.12.0,
versionCode 874**. The signer is tied to this build's certificate and assets, so
they travel together. A different build of the app may well work, but has not
been tried; see the Grid Connect note in
[KEY-RETRIEVAL.md](../../KEY-RETRIEVAL.md).

## Not committed

Raw APK containers (`*.apk`, `*.xapk`) are ignored by git (see the repository
`.gitignore`); there is no need to ship the whole app. Everything the signer
needs is in the files above.
