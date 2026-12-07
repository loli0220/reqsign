# reqsign

High-performance native **Rust** rewrite of `unidbg-fetch-qsign` with direct ARM64 Unicorn emulation, zero JVM/Gradle/Netty overhead, and full adaptation for modern **QQ 9.x** fields and mechanisms (while remaining backward-compatible with `8.9.x`).

## Highlights

- **Zero JVM / Single-Binary Static Unicorn 2**: Built directly on the official `unicorn-engine` (Unicorn 2.1.5, `arch_aarch64`-only) crate statically compiled into a single ~4.9 MB stripped binary — no external `libunicorn.so`, no JVM/Gradle/Netty.
- **High Speed & Low Memory**: Native Rust `memset` acceleration + real host `madvise(MADV_DONTNEED)` physical page reclamation + automatic JNI local-reference GC. Warm `/sign` and `/energy` execute in **~25 ms** with **~75 MB** active RSS (and **~16 MB** idle RSS).
- **QQ 9.x & Modern Protocol Adaptation**:
  - Automatic companion library loading (`libQSec.so` + `unidbg.extra_libs` in `config.json`).
  - **Random class probe bypass (`white_mode`)** for QQ 8.9.78+ / 9.x anti-emulation checks.
  - Full `DeviceConfig` device fingerprint consistency across both JNI (`Dtc.getPropSafe`, `Build`, `QSecConfig`, `QsecEst`) and native Bionic properties.
  - Extended `Dtc` MMKV keys (`kO3WhiteCmdListKey`, `kO3SecSwitchKey`, `o3_xwid_switch`, `DeviceToken-*`, read-after-write persistence).
  - QQ 9.x native & HTTP endpoints: `POST /sign` (both `x-www-form-urlencoded` and `application/json`, supporting `buffer` and `src`), `/cmd_whitelist`, `/est`, `/lite_sign`, `/attach`, `/health`, plus all classic QSign endpoints (`/`, `/register`, `/destroy`, `/sign`, `/energy`, `/custom_energy`, `/get_byte`, `/submit`, `/request_token`, `/friend_sign`, `/group_sign`).
- **Removed Legacy Versions**: Legacy TIM (`3.5.1`/`3.5.2`) and old `8.9.63`–`8.9.71` libraries are removed; includes a ready-to-use QQ 9.x template in `txlib/9.x-template/config.json` and `txlib/8.9.73/` for out-of-the-box verification.

## Directory Layout

```text
reqsign/
├── Cargo.toml
├── build.rs
├── runtime/
│   └── android/arm64/*.so            # Android ARM64 Bionic sysroot (libc, libm, libc++, libz, ...)
├── txlib/
│   ├── 9.x-template/config.json      # QQ 9.x config template (drop in your 9.x libfekit.so + dtconfig.json)
│   └── 8.9.73/                       # Optional local test fixture (not tracked in git)
└── src/
    ├── main.rs                       # CLI (--basePath, --port, --debug, --smoke-test)
    ├── config.rs                     # QSignConfig, ProtocolConfig, DeviceConfig, EnvData
    ├── session.rs                    # Per-account FEKit sessions and shared worker pool
    ├── server.rs                     # Multi-threaded HTTP/1.1 server (GET + POST form/JSON)
    ├── crypto/                       # QQ TEA, FEBound, SelfBase64, Hex/MD5
    ├── emu/                          # unicorn-engine 2.x wrapper, ELF64 AArch64 linker, Linux syscalls, VFS, JNI runtime
    └── qsec/                         # QSecVm, QSecJni, FEKit/QQSecuritySign/Dtn/QSec/Dandelion/ChannelManager
```

## Build & Run

```bash
# Release build
cargo build --release

# Run with QQ 9.x txlib (drop libfekit.so, dtconfig.json, optional libQSec.so into txlib/9.1.50/)
./target/release/reqsign --basePath=txlib/9.1.50

# Or test with bundled fixture
./target/release/reqsign --basePath=txlib/8.9.73

# Local self-test & benchmark
./target/release/reqsign --basePath=txlib/8.9.73 --smoke-test
```

## Native ARM64 Linux

On an ARM64 Linux host, pass `--native-loader` to execute the Android libraries directly through libhybris. The bundled Bionic runtime uses Android API 23, so the libhybris installation needs its `mm.so` linker plugin. [libhybris build guide](https://github.com/libhybris/libhybris/wiki/building)

```bash
HYBRIS_ANDROID_SDK_VERSION=23 HYBRIS_LINKER_DIR=/path/to/libhybris/linker \
  ./target/release/reqsign --basePath=txlib/9.3.90 \
  --native-loader /path/to/libhybris-common.so
```

`--runtime-dir` selects the Android libraries. Libhybris uses that directory when `HYBRIS_LD_LIBRARY_PATH` is unset. Native mode uses a dedicated process per account, even with `share_token` enabled in the configuration. Re-registering replaces that process, and destroying the account ends it. Add `--smoke-test` to check native initialization, signing, and energy before starting the server.

## HTTP API Endpoints

The default configuration gives each registered account one FEKit instance. Signing, SSO callbacks, and token refresh for that account run serially on the same instance. Separate accounts can run in parallel. The `share_token` option selects a shared worker pool, whose size and reload interval are configured by `count` and `reload_interval`.

| Endpoint | Methods | Description |
|---|---|---|
| `/` | `GET` | Server info, protocol config, PID, active VMs, uptime, RSS |
| `/health` | `GET` | Lightweight health & memory check |
| `/ping` | `GET` | icqq health check |
| `/ver` | `GET` | Loaded QQ version keyed by Android package name |
| `/register` | `GET`, `POST` | Register UIN (`uin`, `android_id`, `guid`, `qimei36`, `key`, optional `qua`/`version`/`code`/`o3did`) |
| `/destroy` | `GET`, `POST` | Destroy UIN session (`uin`, `key`) |
| `/sign` | `GET`, `POST` (form/JSON) | Compute `sign`, `extra`, `token`, `o3did`, `requestCallback` (`uin`, `cmd`, `seq`, `buffer`/`src`, optional `qua`/`qimei36`/`android_id`/`guid`) |
| `/energy` | `GET`, `POST` | TLV544 energy (`v1`–`v4` auto-detection) |
| `/custom_energy` | `GET`, `POST` | Raw `Dandelion.energy(data, salt)` |
| `/get_byte` | `GET`, `POST` | `QSec.getEst` + `ByteData.getByte` |
| `/submit` | `GET`, `POST` | Submit an SSO response (`callback_id` or `callbackId`) and return resulting callbacks |
| `/request_token` | `GET`, `POST` | Trigger `QQSecuritySign.requestToken` |
| `/friend_sign` / `/group_sign` | `GET` | Add-friend / add-group energy |
| `/cmd_whitelist` | `GET` | QQ 9.x O3 command whitelist in `data.list` |
| `/est` | `GET` | `QSecEst.d` device est payload |
| `/lite_sign` | `GET`, `POST` | QQ 9.x `QSec.getLiteSign` |
| `/attach` | `GET`, `POST` | QQ 9.x `QSec.getFeKitAttach` |
