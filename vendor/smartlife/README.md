# vendor/smartlife

The phone-free key read ([../../KEY-RETRIEVAL.md](../../KEY-RETRIEVAL.md)) runs
the Smart Life app's own request signer offline, in an emulator. That signer is
Tuya's native code; it reads a couple of the app's assets and checks the app's
signing certificate.

Two of the pieces it needs ship here: the sign assets (as a zip) and the signing
certificate. The two native libraries are Tuya's compiled code and are not
redistributed -- you supply those, from the Smart Life Android APK.

`tools/appsign_emu.py` sets the default paths (`APK_DEFAULT`, `CERT_DEFAULT`,
`SEC_DEFAULT`, `ALG_DEFAULT`) and every other tool inherits them; each is also
overridable with `--apk`, `--cert`, `--sec` and `--alg`.

## Shipped here

| file | bytes | sha256 |
|---|---|---|
| `com.tuya.smartlife.sign-assets.zip` | 22,992 | `ae2db615996c33b0187c3eb4a156dd2778859904d081ad5c3f73ec564deeb05e` |
| `apksig_cert.der` | 903 | `0fc361999cc0c35ba8aca57daa5593a20cf55727702ea85ad7b3228949f888fe` |

The zip carries only the two assets the signer actually reads, `assets/t_s.bmp`
and `assets/tecrkcehc_ext`.

## You supply

| file | bytes | sha256 |
|---|---|---|
| `libthing_security.so` | 210,040 | `dc760fb0b3c8dad58778b4f6820488917dc8dae23244abbf8bd728c734ef1b2c` |
| `libthing_security_algorithm.so` | 79,168 | `401954bae1c402b3b4b4145ebd5b180bd90d0e18f02ff67b6c804e143512f903` |

The hashes are the build these tools were written against: **Smart Life 7.12.0,
versionCode 874**. A different build may well work, but has not been tried; the
signer is tied to this build's certificate and assets.

### Getting the libraries

You need the Smart Life Android APK for the build above. Get it from the Play
Store on a device (`adb` pull), or from an APK archive site. The arm64-v8a split
carries both native libraries:

```sh
unzip config.arm64_v8a.apk lib/arm64-v8a/libthing_security.so
unzip config.arm64_v8a.apk lib/arm64-v8a/libthing_security_algorithm.so
```

Drop both in this directory. Verify them against the table above before running
anything. If the hashes do not match, you have a different build, and the Grid
Connect note in [KEY-RETRIEVAL.md](../../KEY-RETRIEVAL.md) applies: untested.

## Not committed

The native libraries (`*.so`) and any raw APK container (`*.apk`, `*.xapk`) are
ignored by git (see the repository `.gitignore`). The sign assets and the
certificate are committed.
