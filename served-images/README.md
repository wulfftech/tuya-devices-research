# Served images

OTA containers for Tuya's own LAN OTA path, the same path the Tuya app uses, with
the unit's own activation-issued keys. One file is a stock firmware sample, not
an installer.

**Series 4 (BK7238) only.** These containers are for the product whose stock
firmware implements the LAN OTA receiver. The Series 3 has no such receiver;
see [SERIES-3.md](../SERIES-3.md).

| File | What it is |
|---|---|
| `RCZL-r34d-openbeken.bin` | OpenBeken. Flashed and booted on a unit. Passes `../tools/ota_flash.py`'s preflight and is its default image. |
| `RCZL-unit3-noop-fixed.bin` | A no-op image in the same container format (repackages the unit's existing stock content unchanged). Used to validate the packaging against the device's own checks before trusting a real payload to it. Passes the same preflight. |
| `stock-app-sample-DO-NOT-FLASH.bin` | **Do not flash.** A stock firmware sample, not an installer: the stock app read from logical `0x11000`, one page past its base at `0x10000`. It holds no OpenBeken. The preflight rejects it. Formerly `RCZL.bin`. |

The repository does not record which image the other units were really flashed with.

`SHA256SUMS.txt` in [`../dump/`](../dump/) covers all three.
