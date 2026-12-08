# reqsign

Native **Rust** rewrite of `unidbg-fetch-qsign` for **QQ 9.x** with ARM64 Unicorn emulation.

## Highlights

- **Zero JVM / Single-Binary Static Unicorn 2**: Built directly on the official `unicorn-engine` (Unicorn 2.1.5, `arch_aarch64`-only) crate statically compiled into a single ~4.9 MB stripped binary — no external `libunicorn.so`, no JVM/Gradle/Netty.
- Native Rust `memset` acceleration, host page reclamation with `madvise(MADV_DONTNEED)`, and automatic JNI local-reference collection.
- **QQ 9.x & Modern Protocol Adaptation**:
  - Automatic companion library loading (`libQSec.so` + `unidbg.extra_libs` in `config.json`).
  - JNI class whitelist (`white_mode`).
  - Full `DeviceConfig` device fingerprint consistency across both JNI (`Dtc.getPropSafe`, `Build`, `QSecConfig`, `QsecEst`) and native Bionic properties.
  - Extended `Dtc` MMKV keys (`kO3WhiteCmdListKey`, `kO3SecSwitchKey`, `o3_xwid_switch`, `DeviceToken-*`, read-after-write persistence).
  - `POST /sign` accepts `application/x-www-form-urlencoded` and `application/json` with either `buffer` or `src`.

## Directory Layout

```text
reqsign/
├── Cargo.toml
├── build.rs
├── runtime/
│   └── android/arm64/*.so            # Android ARM64 Bionic sysroot (libc, libm, libc++, libz, ...)
├── txlib/
│   ├── 9.x-template/config.json      # QQ 9.x config template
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

Place a matching `config.json`, `libfekit.so`, and `dtconfig.json` in `txlib/9.3.90/`. Include `libQSec.so` when available. Use `--basePath` to select another QQ 9.x asset directory. The `protocol.version` field must identify a QQ 9.x release.

```bash
# Release build
cargo build --release

# Start the server with the default QQ 9.3.90 assets
./target/release/reqsign

# Local self-test & benchmark
./target/release/reqsign --smoke-test

# Runtime integration test with the local QQ 9.3.90 assets
cargo test --release test_vm_sign_and_energy -- --ignored
```

## Native ARM64 Linux

On ARM64 Linux, reqsign automatically uses libhybris when a compatible loader is available. Otherwise it starts with Unicorn. Install libhybris with its Android API 23 `mm.so` linker plugin, or place `libhybris-common.so.1` and `mm.so` beside the reqsign executable. [libhybris build guide](https://github.com/libhybris/libhybris/wiki/building)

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
