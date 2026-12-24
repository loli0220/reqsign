# reqsign

Rust signing service for QQ with QSign and Lagrange V2 HTTP APIs.

| Platform | Package or assets |
| --- | --- |
| Android ARM64 and Watch ARM32 | QQ APK or extracted Android assets |
| iPhone and iPad | Decrypted IPA or extracted iOS assets |
| Linux, Windows, and macOS | QQNT installer (`.deb`, `.exe`, or `.dmg`) or `wrapper.node` |

## Quick Start

Build with Rust, a C++20 compiler, CMake, and Boost headers.

```sh
cargo build --release
export REQSIGN_KEY='replace-with-your-key'
./target/release/reqsign --package QQ-9.5.0.apk --package QQ_7.0.6_261216_01.dmg
```

The server listens on `127.0.0.1:8080` by default. Repeat `--package` to load multiple builds. The service detects the package type from its contents. Each iOS package enables both iPhone and iPad by default.

```sh
./target/release/reqsign inspect QQ_7.0.6_261216_01.dmg
./target/release/reqsign dump --package QQ_7.0.6_261216_01.dmg --output txlib/mac-55723
./target/release/reqsign --package txlib/mac-55723 --smoke-test
```

## Configuration

List packages in `config.toml` to start without package arguments. Paths are relative to the configuration file. See the [configuration template](config.example.toml).

```toml
packages = ["QQ-9.5.0.apk", "QQ_7.0.6_261216_01.dmg"]

[[instances]]
package = "com.tencent.mqq_9.3.95.ipa"
name = "iphone-9.3.95"
device = "iphone"
```

Use `[[instances]]` for a package that needs a custom name or device profile. Use `--config PATH` to select a different configuration file.

- Both APIs share one key. The server checks `--key`, then `REQSIGN_KEY`, then the top-level `key` setting.
- Set `white_list` and `black_list` to control account access. The blacklist takes precedence. An empty whitelist permits all accounts outside the blacklist.
- Set `log.level`, `log.format` (`text` or `json`), and optionally `log.file`. Use `RUST_LOG` for per-target filters.

## Development

Enable the pre-commit hook with Python 3.8 or newer, Rustfmt, and Clippy available.

```sh
git config --local core.hooksPath .githooks
```

The hook formats staged Rust files and runs Clippy on the proposed commit.

## HTTP API

- **Scallion API v1** *(recommended)*: Unified JSON REST API routed under `/api/v1` across all platforms. See the [Scallion API v1 guide](docs/scallion-api-v1.md) and [OpenAPI 3.1 specification](docs/scallion-v1.openapi.yaml).
- **Legacy QSign & Lagrange V2**: See the [legacy OpenAPI 3.1 specification](docs/openapi.yaml).

```sh
curl -H "Authorization: Bearer ${REQSIGN_KEY}" http://127.0.0.1:8080/api/v1/instances
```

- **Scallion API v1** uses `/api/v1/instances/<name>/...` with uniform `{ ok, data | error }` envelopes, header-only auth, `snake_case` fields, and `retryable` error metadata. `GET /api/v1/health` is a public health check.
- **QSign** uses `/instances/<name>/` as the base URL for a specific build. Discover names and capabilities with `GET /instances`.
- **Lagrange V2** uses the server root. Discover the exact QUA for a build with `GET /api/sign/backends`.
- `GET /` is a public health check. `GET /instances` returns the reqsign version, each loaded QQ build, and its protocol details.
