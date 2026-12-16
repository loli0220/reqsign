# reqsign

**Rust** signing service for **QQ 9.x** with native ARM64 and Unicorn backends.

## Highlights

- **Zero JVM / Single-Binary Static Unicorn 2**: Built directly on the official `unicorn-engine` (Unicorn 2.1.5, `arch_aarch64`-only) crate statically compiled into a single ~4.9 MB stripped binary — no external `libunicorn.so`, no JVM/Gradle/Netty.
- Native Rust `memset` acceleration, host page reclamation with `madvise(MADV_DONTNEED)`, and automatic JNI local-reference collection.
- **QQ 9.x & Modern Protocol Adaptation**:
  - Automatic companion library loading (`libQSec.so` and `emulator.extra_libs` in the QQ profile).
  - JNI class whitelist (`white_mode`).
  - Full `DeviceConfig` device fingerprint consistency across both JNI (`Dtc.getPropSafe`, `Build`, `QSecConfig`, `QsecEst`) and native Bionic properties.
  - Extended `Dtc` MMKV keys (`kO3WhiteCmdListKey`, `kO3SecSwitchKey`, `o3_xwid_switch`, `DeviceToken-*`, read-after-write persistence).
  - `POST /sign` accepts `application/x-www-form-urlencoded` and `application/json` with either `buffer` or `src`.

## Directory Layout

```text
reqsign/
├── Cargo.toml
├── build.rs
├── config.example.toml              # Global service settings
├── runtime/
│   └── android/arm64/*.so            # Android ARM64 Bionic sysroot (libc, libm, libc++, libz, ...)
├── txlib/
│   ├── 9.x-template/qq.toml          # QQ 9.x profile template
│   └── 9.3.90/                      # Default directory for local QQ assets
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
cargo build --release
cp config.example.toml config.toml

# Run directly from the original APK
./target/release/reqsign --apk /path/to/QQ.apk

# Extract the signing libraries, dtconfig.toml, and qq.toml for later use
./target/release/reqsign dump --apk /path/to/QQ.apk --output txlib/9.3.90
./target/release/reqsign --basePath=txlib/9.3.90

# Local self-test and benchmark
./target/release/reqsign --apk /path/to/QQ.apk --smoke-test

# Runtime integration test with the local QQ 9.3.90 assets
cargo test --release test_vm_sign_and_energy -- --ignored
```

`config.toml` contains service settings such as the bind address, API key, account restrictions, logging, and worker pools. Use `--config PATH` to select a different service file. In directory mode, reqsign looks for `qq.toml` alongside `libfekit.so` and `dtconfig.toml`. Re-run `dump` into a new directory to generate TOML assets from an APK.

`dump` and direct APK mode extract `libfekit.so`, `libQSec.so` when present, and any libraries named in `emulator.extra_libs`.

Direct APK mode extracts the libraries into a temporary directory. The QQ profile uses the protocol version and build code from `assets/qua.ini`, the package and target SDK from the Android manifest, and the certificate MD5 from the APK v2/v3 signing block. The generated profile also includes reqsign's defaults for device properties, FEKit report version, and command whitelist. Use `--qq-config PATH` or `--dtconfig PATH` to supply overrides for a particular APK. Extracted directories can optionally include the original APK as `QQ.apk`.

QQ Watch 9.0.7 builds 2564 and 2591 use an ARM32 `libfekit.so`. `dump` reads their QUA from `classes.dex`, the version and build from the manifest, and the FEBound tables from the DEX files. Reqsign automatically selects ARM32 Unicorn for these APKs. Place the Android API 23 ARM32 `libc.so` and `libm.so` in `runtime/android/arm/`, or pass their directory to `--runtime-dir`. A runtime root containing both `arm/` and `arm64/` also works with `--runtime-dir` in multi-version mode.

The `rootfs/lib/` libraries from the unidroid release were used for ARM32 validation. In icqqjs, select the Watch 9.0.7 profile. If both watch builds are configured, use an instance URL because they share the same QUA. [Tested runtime source](https://github.com/zhoupb01/unidroid/releases/tag/v0.8.1)

```bash
./target/release/reqsign --apk QQ-Watch-9.0.7-2564.apk --smoke-test
```

The `en` and `de` tables in `dtconfig.toml` correspond to FEBound modes 1 and 2. Each table has 32 rows, with one permutation of 0–15 per row. Reqsign extracts the DEX defaults by field name and follows the mode passed by `libfekit.so` to the JNI callback. In QQ 9.3.90, `JNI_OnLoad` calls both modes independently on the same 256-byte input and combines their output nibbles into a 512-byte table inside the library. O3 channel establishment can also call mode 1 on its own.

## Multiple QQ versions

Add an `[[instances]]` entry for each QQ build in `config.toml` and start reqsign with `./target/release/reqsign`. Each entry uses either an APK or an extracted directory. Paths are relative to the TOML file. Use `qq_config` for a separate QQ profile and `dtconfig` for an APK table override.

```toml
[[instances]]
name = "9.3.90"
apk = "apks/QQ-9.3.90.apk"

[[instances]]
name = "9.3.60"
base_path = "txlib/9.3.60"
```

Set icqq's signing service URL to `http://127.0.0.1:8080/instances/9.3.90/` for the first instance. Keep the trailing slash so icqq can append endpoint names. Every endpoint is available under this URL, including registration, signing, token requests, and SSO callbacks. HTTP callers can also send the `instance` parameter.

With multiple instances configured, unprefixed requests can select a build by the client fields `ver` and `qua`. The `/register` and `/sign` endpoints also recognize protocol `version` and `code` for routing. A request with no selector follows the UIN's registered instance when there is exactly one, or uses the first configured instance for a new UIN. An ambiguous request requires an explicit instance. Use an instance URL throughout the session when signing for the same UIN on multiple builds.

Instance assets, account registrations, and FEKit state are isolated. Multi-version mode keeps one session per UIN per instance. The backend is selected for each build using the normal automatic detection. `--apk` and `--basePath` select a single session service from the command line.

## Native ARM64 Linux

On ARM64 Linux, reqsign automatically uses libhybris for Android ARM64 libraries when a compatible loader is available. The fallback is Unicorn. Install libhybris with its Android API 23 `mm.so` linker plugin, or place `libhybris-common.so.1` and `mm.so` beside the reqsign executable. [libhybris build guide](https://github.com/libhybris/libhybris/wiki/building)

```bash
./target/release/reqsign
```

Use `--backend=unicorn` to run with Unicorn or `--backend=native` to require libhybris. For a custom libhybris build, `--native-loader PATH` selects the loader and `HYBRIS_LINKER_DIR` can specify the directory containing its linker plugin.

`--runtime-dir` selects the Android libraries. Libhybris uses that directory when `HYBRIS_LD_LIBRARY_PATH` is unset. Native mode uses a dedicated process per account, even with `share_token` enabled in the configuration. Re-registering replaces that process, and destroying the account ends it. Add `--smoke-test` to check initialization, signing, and energy with the selected backend.

## HTTP API Endpoints

The default configuration gives each registered account one FEKit instance. Signing, SSO callbacks, and token refresh for that account run serially on the same instance. Separate accounts can run in parallel. The `share_token` option selects a shared worker pool, whose size and reload interval are configured by `count` and `reload_interval`.

| Endpoint | Methods | Description |
|---|---|---|
| `/` | `GET` | Server info, protocol config, PID, active VMs, uptime, RSS |
| `/health` | `GET` | Lightweight health & memory check |
| `/ping` | `GET` | icqq health check |
| `/ver` | `GET` | Loaded QQ versions keyed by Android package name. An instance URL reports its own version |
| `/instances` | `GET` | Instance URLs, QQ profiles, selected backends, and the default instance |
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
