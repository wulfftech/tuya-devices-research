# vendor/smartlife

The phone-free key read ([../../KEY-RETRIEVAL.md](../../KEY-RETRIEVAL.md)) runs
the Smart Life app's own request signer offline, in an emulator. That signer is
Tuya's native code, and it reads two of the app's own assets and checks the
app's signing certificate. None of that is redistributed here. You supply it,
from the Smart Life Android APK, and drop it in this directory.

The tools look for these four files here by default. `tools/appsign_emu.py`
sets the paths (`APK_DEFAULT`, `CERT_DEFAULT`, `SEC_DEFAULT`, `ALG_DEFAULT`) and
every other tool inherits them; each is also overridable with `--apk`, `--cert`,
`--sec` and `--alg`.

| file | bytes | sha256 |
|---|---|---|
| `com.tuya.smartlife.sign-assets.zip` | 45,664 | `75f553ec8ad64488c880db13476b04c8e9dce76aeeaba16dcb4fa416ecca0f87` |
| `apksig_cert.der` | 903 | `0fc361999cc0c35ba8aca57daa5593a20cf55727702ea85ad7b3228949f888fe` |
| `libthing_security.so` | 210,040 | `dc760fb0b3c8dad58778b4f6820488917dc8dae23244abbf8bd728c734ef1b2c` |
| `libthing_security_algorithm.so` | 79,168 | `401954bae1c402b3b4b4145ebd5b180bd90d0e18f02ff67b6c804e143512f903` |

The hashes are the build these tools were written against: **Smart Life 7.12.0,
versionCode 874**. A different build may well work, but has not been tried; the
signer is tied to this build's certificate and assets.

## Getting the files

You need the Smart Life Android APK for the exact build above. Get it from the
Play Store on a device (`adb` pull), or from an APK archive site. The arm64-v8a
split carries the two native libraries.

The `.so` files:

```sh
unzip config.arm64_v8a.apk lib/arm64-v8a/libthing_security.so
unzip config.arm64_v8a.apk lib/arm64-v8a/libthing_security_algorithm.so
```

The signing certificate is the first certificate in the base APK's signing
block. The two assets the signer reads are `assets/t_s.bmp` and
`assets/tecrkcehc_ext`; the tool opens `com.tuya.smartlife.sign-assets.zip` and
reads them as `assets/<name>`, so build that zip with those two entries (a third,
`assets/fixed_key.bmp`, is requested by the loader and is harmless to include).

Verify what you place here against the table above before running anything. If
the hashes do not match, you have a different build, and the Grid Connect note
in [KEY-RETRIEVAL.md](../../KEY-RETRIEVAL.md) applies: untested.

## Not committed

Everything in this directory except this README is ignored by git (see the
repository `.gitignore`). These are Tuya's files; keep them local.
