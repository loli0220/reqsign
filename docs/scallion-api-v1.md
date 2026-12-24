# Scallion API v1 (`/api/v1`)

**Scallion API v1** is `reqsign`'s unified, domain-oriented JSON REST API covering all supported QQ platforms (**Linux**, **macOS**, **Windows**, **Android**, **iPhone**, **iPad**, and **Watch**) under one consistent contract.

An OpenAPI 3.1.0 machine-readable specification is available at [`docs/scallion-v1.openapi.yaml`](scallion-v1.openapi.yaml).

---

## 1. Conventions

- **Base URL**: `http://<host>:<port>/api/v1`
- **Content-Type**: All request and response bodies are `application/json`.
- **Naming**: Strictly `snake_case` across all request and response fields.
- **Binary payloads**: Lowercase hexadecimal strings (empty string `""` is valid where explicitly permitted).
- **Authentication**: Header-only (query string keys are **rejected**):
  - `Authorization: Bearer <api_key>` (takes precedence), or
  - `X-API-Key: <api_key>`
  - Only `GET /api/v1/health` is unauthenticated.

---

## 2. Response Envelope & Error Semantics

### Success (`200 OK`)

```json
{
  "ok": true,
  "data": { ... }
}
```

### Error (`4xx` / `5xx`)

```json
{
  "ok": false,
  "error": {
    "code": "SESSION_NOT_FOUND",
    "message": "Instance does not exist.",
    "retryable": false
  }
}
```

### Error Codes & Retry Guidance

| HTTP Status | `error.code` | `retryable` | Meaning |
| --- | --- | --- | --- |
| `400` | `BAD_REQUEST` | `false` | Malformed JSON, invalid hex, out-of-range `seq`, mismatched `qua`, invalid `kind` or `engine` |
| `400` | `MISSING_DEVICE_INFO` | `false` | Required device identity (`guid`, `android_id`) missing |
| `401` | `UNAUTHORIZED` | `false` | Missing or invalid `Authorization` / `X-API-Key` header |
| `403` | `ACCOUNT_BLOCKED` | `false` | Account UIN is blacklisted |
| `403` | `ACCOUNT_NOT_WHITELISTED` | `false` | Account UIN is absent from configured whitelist |
| `404` | `INSTANCE_NOT_FOUND` | `false` | Target instance name does not exist |
| `404` | `SESSION_NOT_FOUND` | `false` | Account session not registered on this backend |
| `404` | `ROUTE_NOT_FOUND` | `false` | Unknown `/api/v1/*` path |
| `405` | `METHOD_NOT_ALLOWED` | `false` | Wrong HTTP method for a valid `/api/v1/*` route |
| `501` | `UNSUPPORTED_OPERATION` | `false` | Target platform backend does not support this operation (check `capabilities`) |
| `503` | `BACKEND_BUSY` | `true` | Backend worker pool is temporarily saturated |
| `503` | `ACCOUNT_LIMIT_REACHED` | `false` | Per-instance session `count` limit reached (release via `DELETE /sessions/{uin}`) |
| `504` | `TIMEOUT` | `true` | Signing backend timed out |
| `500` | `INTERNAL_ERROR` | `true` | Internal runtime or native SDK error |

Clients should **only** retry automatically on network errors or when `error.retryable == true`.

---

## 3. Platform Capability Matrix

| Domain | Endpoint | Linux / macOS / Windows | Android | iPhone / iPad | Watch |
| --- | --- | :---: | :---: | :---: | :---: |
| Discovery | `GET /api/v1/health` | ✅ | ✅ | ✅ | ✅ |
| Discovery | `GET /api/v1/instances` | ✅ | ✅ | ✅ | ✅ |
| Discovery | `GET /api/v1/instances/{name}` | ✅ | ✅ | ✅ | ✅ |
| Discovery | `GET /api/v1/instances/{name}/profile` | ✅ | ✅ | ✅ | ✅ |
| Discovery | `GET /api/v1/instances/{name}/whitelist` | ✅ | ✅ | ✅ | ✅ (empty) |
| Sessions | `POST /api/v1/instances/{name}/sessions` | ❌ (`501`) | ✅ | ✅ | ❌ |
| Sessions | `DELETE /api/v1/instances/{name}/sessions/{uin}` | ✅ | ✅ | ✅ | ❌ |
| Signing | `POST /api/v1/instances/{name}/sign` | ✅ | ✅ | ✅ | ❌ |
| Signing | `POST /api/v1/instances/{name}/sign/lite` | ❌ (`501`) | ✅ | ✅ | ❌ |
| Signing | `POST /api/v1/instances/{name}/sign/relation` | ❌ (`501`) | ✅ | ❌ (`501`) | ❌ |
| Channel | `POST /api/v1/instances/{name}/callbacks/submit` | ✅ | ✅ | ✅ | ❌ |
| Channel | `POST /api/v1/instances/{name}/tokens/refresh` | ❌ (`501`) | ✅ | ✅ | ❌ |
| WtLogin | `POST /api/v1/instances/{name}/wtlogin/tlv544` | ❌ (`501`) | ✅ | ❌ (`501`) | ❌ |
| WtLogin | `POST /api/v1/instances/{name}/wtlogin/tlv548` | ❌ (`501`) | ✅ | ❌ (`501`) | ❌ |
| WtLogin | `POST /api/v1/instances/{name}/wtlogin/tlv553` | ❌ (`501`) | ✅ | ❌ (`501`) | ❌ |
| WtLogin | `POST /api/v1/instances/{name}/wtlogin/bundle` | ❌ (`501`) | ✅ | ❌ (`501`) | ❌ |

---

## 4. Endpoint Reference

### Discovery & Metadata

#### `GET /api/v1/health`
Public liveness check.

```json
{
  "ok": true,
  "data": {
    "api": "scallion/v1",
    "server": "reqsign",
    "version": "2.0.0",
    "status": "healthy",
    "instances": 2
  }
}
```

#### `GET /api/v1/instances`
Lists all configured backends with exact `qua`, `platform`, `capabilities`, and runtime `stats`.

#### `GET /api/v1/instances/{name}`
Returns a single instance summary.

#### `GET /api/v1/instances/{name}/profile?sub_type=<phone|pad>`
Returns official protocol constants (`qua`, `app_id`, `sub_id`, `pad_sub_id`, `sso_version`, `sdk_ver`, `nt_login_type`, `misc_bitmap`, `main_sig_map`, `sub_sig_map`, `cmd_whitelist`) and minimal platform identity (`os`, `kernel`, `vendor_os`). Client-side device identity (`guid`, `android_id`, hardware model/fingerprint) is owned by the client and optionally supplied via `POST /sessions`.

#### `GET /api/v1/instances/{name}/whitelist?uin=<i64>`
Returns the command signing whitelist and its provenance:
- `"source": "native"` — extracted live from an active native SDK/VM (`wrapper.node`, `libfekit.so`, `FGESDK`).
- `"source": "config"` — fallback static configuration list (clients should union-merge with platform static defaults).

```json
{
  "ok": true,
  "data": {
    "source": "native",
    "commands": ["MessageSvc.PbSendMsg", "wtlogin.login"]
  }
}
```

---

### Sessions

#### `POST /api/v1/instances/{name}/sessions`
Registers or replaces an account session (Android / iOS). Optionally accepts a `device` object to override per-account hardware/OS fingerprint fields inside the signing VM/runtime (`brand`, `manufacturer`, `model`, `device`, `board`, `hardware`, `android_os`/`os_version`, `sdk_int`, `build_id`, `incremental`, `security_patch`, `fingerprint`, `screen_size`, `density`, `font_dpi`, `oaid`, `hw_model`, `os_build`).

```json
{
  "uin": 123456789,
  "guid": "0123456789abcdef0123456789abcdef",
  "android_id": "0123456789abcdef",
  "qimei36": "0123456789abcdef0123456789abcdef0123",
  "qua": "V1_AND_SQ_9.3.90_17090_YYB_D",
  "o3did": "",
  "device": {
    "brand": "Xiaomi",
    "manufacturer": "Xiaomi",
    "model": "23127PN0CC",
    "device": "houji",
    "android_os": "14",
    "sdk_int": 34,
    "fingerprint": "Xiaomi/houji/houji:14/UKQ1.230804.001/V816.0.45.0.UNCCNXM:user/release-keys"
  }
}
```

Response: `{ "ok": true, "data": { "uin": 123456789, "replaced": false } }`

#### `DELETE /api/v1/instances/{name}/sessions/{uin}`
Destroys an account session and releases backend VM/runtime capacity.

Response: `{ "ok": true, "data": { "uin": 123456789, "destroyed": true } }`

---

### Signing

#### `POST /api/v1/instances/{name}/sign`
Signs an MSF SSO packet for any platform.

Request:
```json
{
  "uin": 123456789,
  "cmd": "MessageSvc.PbSendMsg",
  "seq": 70001,
  "body": "01020304",
  "guid": "0123456789abcdef0123456789abcdef",
  "qua": "V1_MAC_NQ_7.0.6_55723_GW_B",
  "android_id": "",
  "qimei36": ""
}
```

Response:
```json
{
  "ok": true,
  "data": {
    "sign": "a1b2...",
    "token": "c3d4...",
    "extra": "e5f6...",
    "o3did": "",
    "callbacks": [
      {
        "cmd": "trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey",
        "body": "deadbeef",
        "callback_id": 4503599627370497
      }
    ]
  }
}
```

#### `POST /api/v1/instances/{name}/sign/lite` (Android / iOS)
Computes a mobile lightweight business signature.
```json
{ "uin": 123456789, "cmd": "...", "body": "<hex>", "guid": "<hex>", "android_id": "", "qimei36": "" }
```
Response: `{ "ok": true, "data": { "data": "<hex>" } }`

#### `POST /api/v1/instances/{name}/sign/relation` (Android)
Computes an add-friend or join-group anti-spam signature (`kind`: `"friend"` or `"group"`).
```json
{
  "uin": 123456789,
  "kind": "friend",
  "target_uin": 987654321,
  "source": 3001,
  "sub_source": 0,
  "guid": "<hex>",
  "android_id": "..."
}
```
Response: `{ "ok": true, "data": { "data": "<hex>" } }`

---

### Security Channel

#### `POST /api/v1/instances/{name}/callbacks/submit`
Submits the QQ server's MSF response payload for a pending security callback packet (`callback_id > 0`). May return follow-up `callbacks`.

```json
{
  "uin": 123456789,
  "cmd": "trpc.o3.ecdh_access.EcdhAccess.SsoEstablishShareKey",
  "callback_id": 4503599627370497,
  "body": "08001204...",
  "guid": "0123456789abcdef0123456789abcdef",
  "android_id": ""
}
```
Response: `{ "ok": true, "data": { "callbacks": [] } }`

#### `POST /api/v1/instances/{name}/tokens/refresh` (Android / iOS)
Triggers a mobile security token refresh and returns any O3/QSec callback packets to transmit over MSF.

```json
{
  "uin": 123456789,
  "guid": "0123456789abcdef0123456789abcdef",
  "android_id": "0123456789abcdef",
  "qimei36": "0123456789abcdef0123456789abcdef0123"
}
```
Response: `{ "ok": true, "data": { "callbacks": [ ... ] } }`

---

### WtLogin Risk-Control Proofs (Android)

Android WtLogin flows (login, captcha, SMS, ticket exchange) carry up to three companion risk-control TLVs: **TLV `0x544`** (Dandelion / ByteData), **TLV `0x548`** (QSec EST), and **TLV `0x553`** (DebugXwid / FeKitAttach).

#### `POST /api/v1/instances/{name}/wtlogin/tlv544`
Computes **WtLogin TLV `0x544`** (unifying legacy `/energy`, `/custom_energy`, and `/get_byte`).
- `engine`: `"dandelion"` (default) or `"bytedata"` (`guid` required for `bytedata`).
- Supports built-in salt modes (`810_9`, `810_a`, `810_d`, `810_f`, `810_2`, `810_7`, `810_24`, `810_25`, `812_a`, `812_b`, `812_5`) or explicit `custom_salt` (hex).
- When `sdk_version` is omitted, defaults to the instance's configured WtLogin `sdk_ver`.

```json
{
  "uin": 123456789,
  "data": "810_9",
  "engine": "dandelion",
  "mode": "v2",
  "sdk_version": "6.0.0.2589",
  "guid": "0123456789abcdef0123456789abcdef",
  "android_id": "0123456789abcdef",
  "custom_salt": ""
}
```
Response: `{ "ok": true, "data": { "data": "<hex>" } }`

#### `POST /api/v1/instances/{name}/wtlogin/tlv548`
Computes **WtLogin TLV `0x548`** (QSec EST device probe).
```json
{ "uin": 123456789, "guid": "<hex>", "android_id": "...", "qimei36": "..." }
```
Response: `{ "ok": true, "data": { "data": "<hex>" } }`

#### `POST /api/v1/instances/{name}/wtlogin/tlv553`
Computes **WtLogin TLV `0x553`** (unifying legacy `/get_tlv553` and `/attach`).
- Default: calls `QSec.getXwDebugID(data)`.
- When `attach_cmd` is non-empty: calls `QSec.getFeKitAttach(uin, attach_cmd, attach_sub_cmd)`.

```json
{ "uin": 123456789, "data": "810_9", "attach_cmd": "", "attach_sub_cmd": "", "guid": "<hex>", "android_id": "..." }
```
Response: `{ "ok": true, "data": { "data": "<hex>" } }`

#### `POST /api/v1/instances/{name}/wtlogin/bundle`
Aggregated single-roundtrip endpoint that generates **TLV `0x544`** + **TLV `0x553`** (and optionally **TLV `0x548`** when `include_tlv548: true`) in one request.

Request:
```json
{
  "uin": 123456789,
  "data": "810_9",
  "engine": "dandelion",
  "sdk_version": "6.0.0.2589",
  "guid": "0123456789abcdef0123456789abcdef",
  "android_id": "0123456789abcdef",
  "qimei36": "0123456789abcdef0123456789abcdef0123",
  "include_tlv548": true
}
```

Response:
```json
{
  "ok": true,
  "data": {
    "tlv544": "<hex>",
    "tlv553": "<hex>",
    "tlv548": "<hex>"
  }
}
```
