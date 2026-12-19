# reqsign

A standalone **Rust** signing service for **QQ**.

## Supported Platforms

| Platform | Asset Source | Supported APIs | Notes |
|---|---|---|---|
| **Android** (ARM64 / Watch ARM32) | Official `.apk` or `dump` directory | QSign / Yogurt Android (`/sign`, `/energy`, `/get_tlv553`) & Lagrange V2 | Automatically uses built-in pure-Rust native ARM64 loader on ARM64 Linux and Dynarmic JIT elsewhere — zero external `.so` dependencies |
| **iPhone / iPad** | Decrypted `.ipa` or `dump` directory | QSign & Lagrange V2 (`V1_IPH_SQ_*` / `V1_IPD_SQ_*`) | A single `[[instances]]` entry enables both iPhone and iPad by default |
| **Linux / Windows / macOS** (QQNT) | Official `.deb`, `.exe`, `.dmg`, or extracted `wrapper.node` | Lagrange V2 (`/api/sign/sec-sign`) & QSign | Local signing |

## Quick Start

### 1. Build

Requires a C++20 compiler, CMake, and Boost headers (e.g. `libboost-dev` on Debian/Ubuntu, `boost` on Arch, `brew install boost` on macOS, or `BOOST_ROOT=/path/to/boost`).

```bash
cargo build --release
cp config.example.toml config.toml
```

### 2. Load or Extract Packages

```bash
./target/release/reqsign --package QQ-9.5.0.apk --package QQ_7.0.6_261216_01.dmg
./target/release/reqsign dump --package QQ_7.0.6_261216_01.dmg --output txlib/mac-55723
./target/release/reqsign --package txlib/mac-55723 --smoke-test
./target/release/reqsign inspect QQ_7.0.6_261216_01.dmg
```

`--package` accepts APK, IPA, Debian, Windows, and macOS installer files regardless of their filename suffix. It also accepts `dump` output directories and standalone `wrapper.node` files. iOS packages enable both iPhone and iPad by default.

## Multi-Platform & Multi-Version Configuration

List packages or extracted directories in `config.toml` and start `./target/release/reqsign`. Relative paths resolve against the configuration file directory. See [config.example.toml](config.example.toml) for the full template.

```toml
key = "your-secret-key"
packages = [
  "QQ-9.5.0.apk",
  "com.tencent.mqq_9.3.95.ipa",
  "packages/QQ_3.2.33_260902_amd64_01.deb",
  "packages/QQ_7.0.6_261216_01.dmg",
]

[server]
host = "127.0.0.1"
port = 8080
workers = 16
```

For a package that needs a custom name or device, use a `[[instances]]` entry in place of its list entry.

```toml
[[instances]]
package = "com.tencent.mqq_9.3.95.ipa"
name = "iphone-9.3.95"
device = "iphone"
```

## Client Integration & Routing

Every loaded instance is exposed on both the **QSign HTTP API** and the **Lagrange V2 API**:

- **Explicit Instance Selection**:
  - Use `http://127.0.0.1:8080/instances/<name>/` (keep the trailing slash for icqq) or pass `instance=<name>`.
  - Dual-device iOS entries (e.g. `name = "ios-9.3.95"`) can be called either via `/instances/ios-9.3.95/` (automatically dispatching to iPhone or iPad by `qua` / `platform` / `device`, defaulting to iPhone) or explicitly via `/instances/ios-9.3.95-iphone/` and `/instances/ios-9.3.95-ipad/`.
- **Automatic Routing**: Unprefixed calls to `/sign`, `/energy`, `/get_tlv553`, and `/api/sign/sec-sign` automatically route by `qua`, `platform` + `ver`/`version`/`code`, or registered UIN affinity.
- **Yogurt**:
  - **Android**: point `protocol.signApiUrl` to `http://127.0.0.1:8080` (or `/instances/<name>`). Supports `/sign`, `/energy` (TLV 0x544), and `/get_tlv553` (TLV 0x553).
  - **PC (Linux / Windows / macOS)**: point `protocol.signApiUrl` to `http://127.0.0.1:8080` and set `protocol.pcLagrangeSignToken` to the configured API key.

PC signing uses the full QUA of the client's active protocol build. For Mac 7.0.6-55723, use `V1_MAC_NQ_7.0.6_55723_GW_B`. The name of a saved login session directory has no effect on signing routes. If a signer is unavailable for a valid QUA, the V2 error lists any configured QUAs for the requested platform.

## API Key Authentication

Protect all signing endpoints using constant-time key verification (keys must be printable ASCII without whitespace):

- The server uses one key for both QSign and Lagrange V2. It checks `--key`, the `REQSIGN_KEY` environment variable, then the top-level `key` in `config.toml`, in that order.
- **Client Credentials**: send `Authorization: Bearer <key>`, `X-API-Key: <key>`, or the `key` query/form/JSON parameter on QSign endpoints.
- **Public Health Probes**: only `GET /health` and `GET /ping` bypass authentication; all other requests return HTTP `401` on missing or invalid credentials.

## Account access lists

Configure QQ account UINs at the top level of `config.toml`.

```toml
white_list = [123456789, 987654321]
black_list = [987654321]
```

The example permits account `123456789`. An empty `white_list` allows all accounts outside `black_list`. A nonempty whitelist permits only the listed accounts, and the blacklist always takes precedence. Account restrictions are applied across all instances, QSign account operations, and Lagrange V2 signing. Denied requests return QSign application code `1` or HTTP `403` on Lagrange V2. API key authentication is applied independently. Configuration changes take effect on service restart.

## Common CLI Options

- `--config PATH`: path to the service config file (default: `./config.toml`).
- `--host HOST` / `--port PORT` / `--key SECRET`: override listen host (e.g. `0.0.0.0`), port, and API key.
- `--log-level LEVEL` / `--log-format text|json` / `--log-file PATH`: override log level, output format, and log file path.
- `--backend auto|native|dynarmic`: select Android execution mode (`auto` uses the built-in pure-Rust native ARM64 loader on ARM64 Linux for ARM64 APKs and Dynarmic JIT elsewhere; zero external runtime `.so` files required).
- `--ios-device both|iphone|ipad` selects the devices to load from iOS packages (default: `both`).
- `--pc-qua QUA` sets or verifies the QUA for one desktop source selected with `--package`.

PC installers are extracted directly to obtain `package.json` and `wrapper.node`. Debian and solid 7z archives decode both requested files in one pass, and macOS UDIF `.dmg` chunks decompress in parallel across CPU cores. Subsequent starts reuse the extracted files directly from an atomic directory cache keyed by a parallel Merkle SHA-256 of the installer. The cache lives in `reqsign/pc-installers-v3` under `XDG_CACHE_HOME` (default `~/.cache` on Linux, `~/Library/Caches` on macOS, or `LOCALAPPDATA` on Windows). The service verifies both cached files by SHA-256 and rebuilds damaged entries automatically.

## Logging

```toml
[log]
level = "info"
format = "text"
# file = "logs/reqsign.log"
```

- `level` accepts `off`, `error`, `warn`, `info`, `debug`, and `trace`. `--debug` and the top-level `debug = true` raise the default level to at least `debug`. Use `RUST_LOG=info,access=warn` to override levels by target. CLI flags `--log-level`, `--log-format`, and `--log-file` override the corresponding settings.
- Logs go to stderr. Text output on a terminal uses colors unless `NO_COLOR` is set. Set `file` to also write to a file with 50 MiB rotation and five backups. Relative log paths resolve against the config file directory.
- With `format = "json"`, logs are emitted as single-line JSON objects (JSON Lines) with native structured fields on `access` entries. In `text` format, control characters and newlines are escaped to prevent log injection.
- Access logs include the request ID, route, status, selected instance, account and command when available, body sizes, timings, and errors. Requests lasting at least two seconds generate a warning. Successful health probes under two seconds are skipped.

## HTTP API Reference

Idle HTTP keep-alive connections release their request worker. Desktop and iOS runtimes are scoped to an instance and UIN. Each account executes requests serially, while different accounts can execute concurrently. Windows, macOS, and iOS can queue one additional request per account. The `count` setting (default 4) bounds retained account runtimes per desktop or iOS instance. Use `/instances/<name>/destroy` to release a finished account. Requests beyond capacity return HTTP 503 on Lagrange V2 or JSON `code = 1` on QSign. Android and Watch sessions each retain a dedicated VM or native worker.

### Session and callback continuity

- Initialization, signing, token refresh, and callback submission can access mutable SDK state and must use the same account runtime. A successful `/register` replaces that account's session on the mobile backends.
- Desktop SDK storage callbacks and iOS persistence delegates keep values in runtime-owned memory. These values are retained across requests within an active session and discarded when the session is destroyed or the service restarts.
- Retain the instance selector and UIN for each account. Consistent GUID and protocol metadata keep the same desktop or iOS runtime. A changed device identity starts a fresh session. Android device identity changes require explicit registration. A later QIMEI value can be applied within the active mobile session.
- Mobile `/sign` and `/request_token` may return callback packets. Keep the returned command and callback ID together on `/submit`. A successful submission can return further packets. Nonnegative IDs identify pending callbacks for the originating session. Session replacement, destruction, or a consumed callback invalidates its ID. Negative IDs represent packets without a callback submission.
- icqq can queue callbacks while logging in and handle them asynchronously when the account is online. Handling a callback can itself involve a signing request. The server therefore serializes individual operations within an account, retaining outstanding callbacks across subsequent signatures.
- Callbacks accumulated during initialization or operations that return only bytes remain pending in the account runtime until a callback-bearing response is produced. Lagrange V2 includes a `value.requestCallback` array when callbacks are present. Client-side callback handling is required for these responses.

| Endpoint | Methods | Description |
|---|---|---|
| `/` | `GET` | Server info, protocol metadata, active sessions, and memory usage |
| `/health`, `/ping` | `GET` | Health probes (no authentication required) |
| `/instances` | `GET` | List all loaded instances (`platform`, `engine`, `capabilities`, `protocol`) |
| `/profile` | `GET`, `POST` | Return the full protocol and device configuration for a matched instance by `platform`, `version`/`code`, or `qua` (optional `sub_type=phone\|pad`, `uin`) |
| `/ver` | `GET` | Loaded QQ versions grouped by package name |
| `/api/sign/sec-sign` | `POST` (JSON) | Unified Lagrange V2 signing routed by `qua` across PC, iOS, and Android |
| `/api/sign/backends` | `GET` | List all backends available for Lagrange V2 signing |
| `/sign` | `GET`, `POST` | Compute packet signature (form or JSON; accepts `buffer` or `src`) |
| `/energy` | `GET`, `POST` | Android TLV 0x544 energy (supports both Yogurt `ver`+`version` and legacy QSign) |
| `/get_tlv553` | `GET`, `POST` | Android TLV 0x553 Debug XWID (Yogurt Android spec) |
| `/custom_energy` | `GET`, `POST` | Raw `Dandelion.energy(data, salt)` with custom hex salt |
| `/register`, `/destroy` | `GET`, `POST` | Register or destroy an account session |
| `/submit`, `/request_token` | `GET`, `POST` | Submit SSO callback responses or trigger token refresh |
| `/cmd_whitelist` | `GET` | Fetch the O3 signing command whitelist |
| `/est`, `/lite_sign`, `/attach` | `GET`, `POST` | `QSecEst`, `getLiteSign`, and `getFeKitAttach` endpoints |
| `/friend_sign`, `/group_sign` | `GET` | Add-friend and add-group verification energy |
