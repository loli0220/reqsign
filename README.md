# reqsign

A standalone **Rust** multi-platform, multi-version signing service for **QQ** with zero JVM or Node.js dependencies. Run **Android, iPhone, iPad, Linux, Windows, and macOS** signing simultaneously inside a single process.

## Supported Platforms

| Platform | Asset Source | Supported APIs | Notes |
|---|---|---|---|
| **Android** (ARM64 / Watch ARM32) | Official `.apk` or `dump` directory | QSign / Yogurt Android (`/sign`, `/energy`, `/get_tlv553`) & Lagrange V2 | Automatically uses built-in pure-Rust native ARM64 loader on ARM64 Linux and Dynarmic JIT elsewhere — zero external `.so` dependencies |
| **iPhone / iPad** | Decrypted `.ipa` or `dump --ipa` directory | QSign & Lagrange V2 (`V1_IPH_SQ_*` / `V1_IPD_SQ_*`) | A single `[[instances]]` entry enables both iPhone and iPad by default |
| **Linux / Windows / macOS** (QQNT) | Official `.deb`, `.exe`, `.dmg`, or extracted `wrapper.node` | Lagrange V2 (`/api/sign/sec-sign`) & QSign | Local signing |

## Quick Start

### 1. Build

Requires a C++20 compiler, CMake, and Boost headers (e.g. `libboost-dev` on Debian/Ubuntu, `boost` on Arch, `brew install boost` on macOS, or `BOOST_ROOT=/path/to/boost`).

```bash
cargo build --release
cp config.example.toml config.toml
```

### 2. Single-Platform Usage & Self-Test

```bash
# Android: run directly from an APK, or extract once with `dump`
./target/release/reqsign --apk QQ-9.5.0.apk
./target/release/reqsign dump --apk QQ-9.5.0.apk --output txlib/9.5.0
./target/release/reqsign --basePath txlib/9.5.0

# iOS: run directly from an IPA (enables both iPhone & iPad by default), or extract once for faster restarts
./target/release/reqsign --ipa com.tencent.mqq_9.3.95.ipa
./target/release/reqsign dump --ipa com.tencent.mqq_9.3.95.ipa --output txlib/ios-9.3.95
./target/release/reqsign --ipa txlib/ios-9.3.95

# PC (Linux / Windows / macOS)
./target/release/reqsign --pc-installer QQ_7.0.6_261216_01.dmg
./target/release/reqsign --pc-wrapper txlib/pc/linux-52892/wrapper.node

# Inspect package metadata or run a local signing smoke test
./target/release/reqsign inspect QQ-9.5.0.apk
./target/release/reqsign --apk QQ-9.5.0.apk --smoke-test
```

## Multi-Platform & Multi-Version Configuration

Add one `[[instances]]` entry per build/platform in `config.toml` (relative paths resolve against the config file directory) and start `./target/release/reqsign`. See [config.example.toml](config.example.toml) for the full template.

```toml
key = "your-secret-key"
auto_register = true

[server]
host = "127.0.0.1"
port = 8080
workers = 16

# Multiple Android versions
[[instances]]
name = "android-9.5.0"
base_path = "txlib/9.5.0"

[[instances]]
name = "android-9.3.90"
base_path = "txlib/9.3.90"

# iOS: one entry enables BOTH iPhone and iPad (set `device = "iphone"` or `"ipad"` for a single family)
[[instances]]
name = "ios-9.3.95"
ipa = "txlib/ios-9.3.95"

# Multiple PC platforms and versions
[[instances]]
name = "linux-52892"
installer = "packages/QQ_3.2.33_260902_amd64_01.deb"

[[instances]]
name = "windows-52892"
installer = "packages/QQ_9.9.35_260902_x64_01.exe"

[[instances]]
name = "mac-55723"
installer = "packages/QQ_7.0.6_261216_01.dmg"
```

`installer` uses reqsign's built-in extractors to read the QUA from `package.json` and unpack the matching `wrapper.node` into a temporary directory during startup. The Linux and Windows backends use x86_64 builds. The Windows installer must contain the QQ 7z resource. The macOS installer must contain an HFS+ volume and a wrapper with an ARM64 slice. If you set `qua`, it must match the installer. Use `wrapper` as the source if you already have an extracted `wrapper.node`.

Use `inspect` to read the platform, version, and QUA from an installer without starting a backend.

```bash
./target/release/reqsign inspect QQ_7.0.6_261216_01.dmg
```

You can also combine multiple platforms and versions directly via repeatable CLI flags:

```bash
./target/release/reqsign \
  --basePath txlib/9.5.0 \
  --basePath txlib/9.3.90 \
  --ipa txlib/ios-9.3.95 \
  --pc-installer packages/QQ_3.2.33_260902_amd64_01.deb \
  --pc-installer packages/QQ_9.9.35_260902_x64_01.exe \
  --pc-installer packages/QQ_7.0.6_261216_01.dmg
```

> Backwards compatibility: existing `[pc_sign]` and `[mac_sign]` sections remain fully supported.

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

- **Configuration**: set top-level `key = "..."` or `key_env = "REQSIGN_KEY"` in `config.toml`, or pass `--key <secret>` via CLI (CLI takes precedence). To use a separate secret for `/api/sign/*`, set `key` or `key_env` under `[pc_sign]`.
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
- `--ios-device both|iphone|ipad`: choose which iOS device families to load for CLI `--ipa` (default: `both`).
- `--pc-installer PATH` loads a PC `.deb`, `.exe`, or `.dmg`. Repeat it to load multiple instances. `--pc-qua QUA` checks the detected QUA when specifying a single installer.

PC installers are extracted directly to obtain `package.json` and `wrapper.node`. Debian and solid 7z archives decode both requested files in one pass, and macOS UDIF `.dmg` chunks decompress in parallel across CPU cores. Subsequent starts reuse the extracted files directly from an atomic directory cache keyed by a parallel Merkle SHA-256 of the installer. The cache lives in `reqsign/pc-installers-v3` under `XDG_CACHE_HOME` (default `~/.cache` on Linux, `~/Library/Caches` on macOS, or `LOCALAPPDATA` on Windows). The service verifies both cached files by SHA-256 and rebuilds damaged entries automatically.

## Logging

Service logs include a UTC timestamp, severity, component, process ID, and request ID (`req=<id>`) while handling HTTP requests (including across ARM64 native worker processes). Startup logs report instance readiness, installer extraction or cache hits, and the HTTP listener configuration. Runtime logs cover session lifecycle, backend errors/timeouts, native worker exit status/signals, and thread panics.

```toml
[log]
level = "info"
# filter = "access=warn,session=debug"
format = "text"     # "text" or "json"
color = "auto"      # "auto", "always", or "never" (stderr only; files never include ANSI escapes)
stderr = true       # may be set to false when `file` is configured
access = true
health = false
slow_ms = 2000      # warn when total request duration >= slow_ms (0 disables)
# file = "logs/reqsign.log"
max_size_mb = 50    # rotate when the file reaches this size in MiB (0 disables)
max_files = 5       # rotated backups to keep (<file>.1 .. <file>.N)
```

- `level` accepts `off`, `error`, `warn`, `info`, `debug`, and `trace`. `--debug` and the top-level `debug = true` raise the default level to at least `debug`. Optional `filter` sets per-component rules in `config.toml`; `RUST_LOG` (e.g. `RUST_LOG=info,access=warn`) overrides both. CLI flags `--log-level`, `--log-format`, and `--log-file` override the corresponding settings.
- Logs go to stderr by default (colored automatically on TTYs unless `NO_COLOR` is set or `color = "never"`). Set `file` to also append to a file with built-in size-based rotation and automatic reopen after external `logrotate` or multi-process rotation. Relative paths resolve against the config file directory.
- With `format = "json"`, logs are emitted as single-line JSON objects (JSON Lines) with native structured fields on `access` entries. In `text` format, control characters and newlines are escaped to prevent log injection.
- With `access = true`, entries include the request ID, TCP peer, method, path, HTTP status, application code, selected instance, account UIN and command (or energy `data`) when available, body sizes, queue and total durations, response write status, slow flag, and error summary on failures. Queries, authentication headers, and raw bodies are omitted. Successful `GET /health` and `GET /ping` probes are included when `health = true`.

## HTTP API Reference

Idle HTTP keep-alive connections release their request worker. Desktop and iOS runtimes are scoped to an instance and UIN. Each account executes requests serially, while different accounts can execute concurrently. Windows, macOS, and iOS can queue one additional request per account. The `count` setting (default 4) bounds retained account runtimes per desktop or iOS instance. Use `/instances/<name>/destroy` to release a finished account. Requests beyond capacity return HTTP 503 on Lagrange V2 or JSON `code = 1` on QSign. Android and Watch sessions each retain a dedicated VM or native worker.

### Session and callback continuity

- Initialization, signing, token refresh, and callback submission can access mutable SDK state and must use the same account runtime. A successful `/register` replaces that account's session on the mobile backends. Legacy `share_token` configurations also use isolated account sessions, with session recreation controlled by registration and destruction.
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
