//! Scallion API v1 (`/api/v1/*`) — unified, domain-oriented JSON REST API over all `reqsign` backends.
//!
//! Design guarantees:
//! - Uniform JSON envelope:
//!   - Success (`200`): `{ "ok": true, "data": { ... } }`
//!   - Error (`4xx`/`5xx`): `{ "ok": false, "error": { "code": "...", "message": "...", "retryable": bool } }`
//! - Header-only authentication (`Authorization: Bearer <key>` or `X-API-Key: <key>`), except `GET /api/v1/health`.
//! - Strict `snake_case` JSON fields everywhere (no legacy QSign alias soup).
//! - Clean domain grouping:
//!   - Discovery: `/health`, `/instances`, `/instances/{name}`, `/instances/{name}/profile`, `/instances/{name}/whitelist`
//!   - Sessions:  `POST /instances/{name}/sessions`, `DELETE /instances/{name}/sessions/{uin}`
//!   - Signing:   `POST /instances/{name}/sign`, `/sign/lite`, `/sign/relation`
//!   - Channel:   `POST /instances/{name}/callbacks/submit`, `/tokens/refresh`
//!   - WtLogin:   `POST /instances/{name}/wtlogin/tlv544`, `/wtlogin/tlv548`, `/wtlogin/tlv553`, `/wtlogin/bundle`

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;

use crate::backend::{
    BackendError, BackendRegistry, Platform, RegisterInput, SignBackend, SignInput,
};
use crate::config::{AccountPolicy, DeviceOverride};
use crate::crypto::hex;
use crate::qsec::jni_impl::SsoPacket;

use super::access::Context;
use super::http::HttpRequest;
use super::{HEALTHY, authorize_headers, qsign, signing_sequence};

pub(super) const API_VERSION: &str = "scallion/v1";

#[derive(Serialize)]
struct OkEnvelope<T: Serialize> {
    ok: bool,
    data: T,
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    ok: bool,
    error: ErrorDetail<'a>,
}

#[derive(Serialize)]
struct ErrorDetail<'a> {
    code: &'a str,
    message: String,
    retryable: bool,
}

#[derive(Serialize)]
struct ScallionCallback {
    cmd: String,
    body: String,
    callback_id: i64,
}

impl From<SsoPacket> for ScallionCallback {
    fn from(pkt: SsoPacket) -> Self {
        Self {
            cmd: pkt.cmd,
            body: pkt.body,
            callback_id: pkt.callback_id,
        }
    }
}

fn ok_v1<T: Serialize>(data: T) -> (u16, Vec<u8>) {
    (
        200,
        serde_json::to_vec(&OkEnvelope { ok: true, data }).unwrap_or_default(),
    )
}

fn err_v1(status: u16, code: &str, message: impl Into<String>, retryable: bool) -> (u16, Vec<u8>) {
    (
        status,
        serde_json::to_vec(&ErrorEnvelope {
            ok: false,
            error: ErrorDetail {
                code,
                message: message.into(),
                retryable,
            },
        })
        .unwrap_or_default(),
    )
}

fn map_backend_err_v1(instance: &str, err: BackendError) -> (u16, Vec<u8>) {
    let (status, code, retryable) = err.scallion_error();
    match &err {
        BackendError::Internal(_) => {
            log::error!(target: "backend", "scallion/v1 instance={instance:?}: {err}");
        }
        BackendError::Timeout(_) => {
            log::warn!(target: "backend", "scallion/v1 instance={instance:?}: {err}");
        }
        _ => {}
    }
    err_v1(status, code, err.to_string(), retryable)
}

fn check_auth(req: &HttpRequest, expected_key: &str) -> bool {
    if expected_key.is_empty() {
        return true;
    }
    let auth = req.headers.get("authorization").map(String::as_str);
    let api_key = req.headers.get("x-api-key").map(String::as_str);
    authorize_headers(auth, api_key, expected_key).unwrap_or(false)
}

fn parse_json_body<T: for<'de> Deserialize<'de>>(req: &HttpRequest) -> Result<T, (u16, Vec<u8>)> {
    if req.body.is_empty() {
        return Err(err_v1(
            400,
            "BAD_REQUEST",
            "Request body must be a JSON object",
            false,
        ));
    }
    serde_json::from_slice(&req.body)
        .map_err(|e| err_v1(400, "BAD_REQUEST", format!("Invalid JSON body: {e}"), false))
}

fn decode_hex_field(field: &str, raw: &str) -> Result<Vec<u8>, (u16, Vec<u8>)> {
    hex::decode(raw).map_err(|e| {
        err_v1(
            400,
            "BAD_REQUEST",
            format!("Invalid hex in field `{field}`: {e}"),
            false,
        )
    })
}

fn is_valid_hex(raw: &str) -> bool {
    raw.len().is_multiple_of(2) && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn check_account(account_policy: &AccountPolicy, uin: i64) -> Result<(), (u16, Vec<u8>)> {
    account_policy.check(uin).map_err(|denial| {
        let be: BackendError = denial.into();
        let (status, code, retryable) = be.scallion_error();
        err_v1(status, code, be.to_string(), retryable)
    })
}

fn instance_summary(backend: &dyn SignBackend) -> Value {
    let meta = backend.meta();
    let stats = backend.stats();
    json!({
        "name": meta.name,
        "platform": meta.platform.as_str(),
        "engine": meta.engine,
        "version": meta.display_version(),
        "qua": meta.protocol.qua,
        "package_name": meta.protocol.package_name,
        "capabilities": meta.capabilities,
        "stats": {
            "uptime_secs": stats.uptime_secs,
            "registered_uins": stats.registered_uins,
            "active_vms": stats.active_vms,
            "total_requests": stats.total_requests,
        },
    })
}

/// Dispatches all `/api/v1/*` requests for Scallion API v1.
pub(super) fn handle(
    req: &HttpRequest,
    registry: &BackendRegistry,
    server_key: &str,
    account_policy: &AccountPolicy,
    access: &mut Context,
) -> (u16, Vec<u8>) {
    let method = req.method.as_str();
    let sub = req
        .path
        .strip_prefix("/api/v1")
        .unwrap_or("")
        .trim_end_matches('/');

    // Public health endpoint
    if sub == "/health" {
        if method != "GET" {
            return err_v1(
                405,
                "METHOD_NOT_ALLOWED",
                "Expected GET /api/v1/health",
                false,
            );
        }
        return ok_v1(json!({
            "api": API_VERSION,
            "server": "reqsign",
            "version": env!("CARGO_PKG_VERSION"),
            "status": HEALTHY,
            "instances": registry.len(),
        }));
    }

    if !check_auth(req, server_key) {
        return err_v1(401, "UNAUTHORIZED", "Missing or invalid API key", false);
    }

    if sub == "/instances" {
        if method != "GET" {
            return err_v1(
                405,
                "METHOD_NOT_ALLOWED",
                "Expected GET /api/v1/instances",
                false,
            );
        }
        let items: Vec<Value> = registry
            .all()
            .iter()
            .map(|b| instance_summary(b.as_ref()))
            .collect();
        return ok_v1(json!({
            "api": API_VERSION,
            "server_version": env!("CARGO_PKG_VERSION"),
            "default_instance": registry.default_backend().map(|b| &b.meta().name),
            "instances": items,
        }));
    }

    let Some(rest) = sub.strip_prefix("/instances/") else {
        return err_v1(
            404,
            "ROUTE_NOT_FOUND",
            format!("Route not found: {method} {}", req.path),
            false,
        );
    };
    let (instance_name, tail) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if instance_name.is_empty() {
        return err_v1(404, "INSTANCE_NOT_FOUND", "Instance name is empty", false);
    }

    let Some(backend) = registry
        .get_by_name(instance_name)
        .or_else(|| registry.resolve_instance(instance_name, tail, &req.query))
    else {
        return err_v1(
            404,
            "INSTANCE_NOT_FOUND",
            format!("Unknown instance {instance_name:?}"),
            false,
        );
    };
    let backend = backend.as_ref();
    let inst_name = backend.meta().name.as_str();
    access.backend(inst_name);

    match (method, tail) {
        ("GET", "") => {
            backend.inc_requests();
            ok_v1(instance_summary(backend))
        }
        ("GET", "/profile") => {
            backend.inc_requests();
            if let Some(uin_str) = req.query.get("uin").filter(|s| !s.is_empty()) {
                let Ok(uin) = uin_str.parse::<i64>() else {
                    return err_v1(400, "BAD_REQUEST", "Invalid `uin` query parameter", false);
                };
                if let Err(resp) = check_account(account_policy, uin) {
                    return resp;
                }
                access.account(Some(uin), None);
            }
            let mut data = qsign::build_profile_data(&req.query, backend);
            if let Some(inst) = data.get_mut("instance").and_then(Value::as_object_mut) {
                inst.insert(
                    "path".into(),
                    json!(format!("/api/v1/instances/{inst_name}")),
                );
            }
            ok_v1(data)
        }
        ("GET", "/whitelist") => {
            backend.inc_requests();
            let uin = match req.query.get("uin").filter(|s| !s.is_empty()) {
                Some(s) => match s.parse::<i64>() {
                    Ok(u) => {
                        if let Err(resp) = check_account(account_policy, u) {
                            return resp;
                        }
                        access.account(Some(u), None);
                        Some(u)
                    }
                    Err(_) => {
                        return err_v1(400, "BAD_REQUEST", "Invalid `uin` query parameter", false);
                    }
                },
                None => None,
            };
            match backend.cmd_whitelist_with_source(uin) {
                Ok((commands, source)) => ok_v1(json!({
                    "source": source,
                    "commands": commands,
                })),
                Err(e) => map_backend_err_v1(inst_name, e),
            }
        }
        ("POST", "/sessions") => handle_create_session(req, backend, account_policy, access),
        ("DELETE", path) if path.starts_with("/sessions/") => {
            let uin_str = &path["/sessions/".len()..];
            if uin_str.is_empty() || uin_str.contains('/') {
                return err_v1(
                    400,
                    "BAD_REQUEST",
                    "Expected DELETE /api/v1/instances/{name}/sessions/{uin}",
                    false,
                );
            }
            let Ok(uin) = uin_str.parse::<i64>() else {
                return err_v1(400, "BAD_REQUEST", "Invalid `uin` path parameter", false);
            };
            if let Err(resp) = check_account(account_policy, uin) {
                return resp;
            }
            access.account(Some(uin), None);
            backend.inc_requests();
            match backend.destroy(uin) {
                Ok(destroyed) => ok_v1(json!({ "uin": uin, "destroyed": destroyed })),
                Err(e) => map_backend_err_v1(inst_name, e),
            }
        }
        // Signing
        ("POST", "/sign") => handle_sign(req, backend, account_policy, access),
        ("POST", "/sign/lite") => handle_lite_sign(req, backend, account_policy, access),
        ("POST", "/sign/relation") => handle_relation_sign(req, backend, account_policy, access),
        // Security channel
        ("POST", "/callbacks/submit") => handle_submit(req, backend, account_policy, access),
        ("POST", "/tokens/refresh") => handle_refresh_tokens(req, backend, account_policy, access),
        // WtLogin proofs (Android TLV 0x544 / 0x548 / 0x553 + bundle)
        ("POST", "/wtlogin/tlv544") => handle_wtlogin_tlv544(req, backend, account_policy, access),
        ("POST", "/wtlogin/tlv548") => handle_wtlogin_tlv548(req, backend, account_policy, access),
        ("POST", "/wtlogin/tlv553") => handle_wtlogin_tlv553(req, backend, account_policy, access),
        ("POST", "/wtlogin/bundle") => handle_wtlogin_bundle(req, backend, account_policy, access),
        (
            _,
            "" | "/profile" | "/whitelist" | "/sessions" | "/sign" | "/sign/lite"
            | "/sign/relation" | "/callbacks/submit" | "/tokens/refresh" | "/wtlogin/tlv544"
            | "/wtlogin/tlv548" | "/wtlogin/tlv553" | "/wtlogin/bundle",
        ) => err_v1(
            405,
            "METHOD_NOT_ALLOWED",
            format!("Method {method} is not allowed on {}", req.path),
            false,
        ),
        (_, path) if path.starts_with("/sessions/") => err_v1(
            405,
            "METHOD_NOT_ALLOWED",
            format!("Method {method} is not allowed on {}", req.path),
            false,
        ),
        _ => err_v1(
            404,
            "ROUTE_NOT_FOUND",
            format!("Route not found: {method} {}", req.path),
            false,
        ),
    }
}

#[derive(Deserialize)]
struct CreateSessionReq {
    uin: i64,
    #[serde(default)]
    guid: String,
    #[serde(default)]
    android_id: String,
    #[serde(default)]
    qimei36: String,
    #[serde(default)]
    qua: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    o3did: Option<String>,
    #[serde(default)]
    device: Option<DeviceOverride>,
}

fn handle_create_session(
    req: &HttpRequest,
    backend: &dyn SignBackend,
    account_policy: &AccountPolicy,
    access: &mut Context,
) -> (u16, Vec<u8>) {
    let body: CreateSessionReq = match parse_json_body(req) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    access.account(Some(body.uin), None);
    if let Err(resp) = check_account(account_policy, body.uin) {
        return resp;
    }
    if !body.guid.is_empty() && !is_valid_hex(&body.guid) {
        return err_v1(400, "BAD_REQUEST", "Field `guid` must be valid hex", false);
    }
    if let Some(qua) = body.qua.as_deref().filter(|s| !s.is_empty())
        && !backend.meta().protocol.qua.is_empty()
        && qua != backend.meta().protocol.qua
    {
        return err_v1(
            400,
            "BAD_REQUEST",
            format!(
                "Supplied `qua` ({qua:?}) does not match instance QUA ({:?})",
                backend.meta().protocol.qua
            ),
            false,
        );
    }
    if backend.meta().platform == Platform::Android
        && (body.guid.is_empty() || body.android_id.is_empty())
    {
        return err_v1(
            400,
            "MISSING_DEVICE_INFO",
            "Android session registration requires non-empty `guid` and `android_id`",
            false,
        );
    }
    backend.inc_requests();
    let input = RegisterInput {
        uin: body.uin,
        android_id: body.android_id,
        guid: body.guid.to_ascii_lowercase(),
        qimei36: body.qimei36.to_ascii_lowercase(),
        qua: body.qua.filter(|s| !s.is_empty()),
        version: body.version.filter(|s| !s.is_empty()),
        code: body.code.filter(|s| !s.is_empty()),
        o3did: body.o3did.filter(|s| !s.is_empty()),
        device: body.device,
    };
    match backend.register(&input) {
        Ok(replaced) => ok_v1(json!({ "uin": body.uin, "replaced": replaced })),
        Err(e) => map_backend_err_v1(&backend.meta().name, e),
    }
}

#[derive(Deserialize)]
struct SignReq {
    uin: i64,
    cmd: String,
    seq: i64,
    #[serde(default)]
    body: String,
    #[serde(default)]
    guid: String,
    #[serde(default)]
    qua: Option<String>,
    #[serde(default)]
    android_id: String,
    #[serde(default)]
    qimei36: String,
}

fn handle_sign(
    req: &HttpRequest,
    backend: &dyn SignBackend,
    account_policy: &AccountPolicy,
    access: &mut Context,
) -> (u16, Vec<u8>) {
    let body: SignReq = match parse_json_body(req) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    access.account(Some(body.uin), Some(&body.cmd));
    if let Err(resp) = check_account(account_policy, body.uin) {
        return resp;
    }
    if body.cmd.is_empty() {
        return err_v1(400, "BAD_REQUEST", "Field `cmd` must not be empty", false);
    }
    let Some(seq) = signing_sequence(body.seq) else {
        return err_v1(
            400,
            "BAD_REQUEST",
            "Field `seq` is outside the 32-bit range",
            false,
        );
    };
    if !body.guid.is_empty() && !is_valid_hex(&body.guid) {
        return err_v1(400, "BAD_REQUEST", "Field `guid` must be valid hex", false);
    }
    if let Some(qua) = body.qua.as_deref().filter(|s| !s.is_empty())
        && !backend.meta().protocol.qua.is_empty()
        && qua != backend.meta().protocol.qua
    {
        return err_v1(
            400,
            "BAD_REQUEST",
            format!(
                "Supplied `qua` ({qua:?}) does not match instance QUA ({:?})",
                backend.meta().protocol.qua
            ),
            false,
        );
    }
    let payload = match decode_hex_field("body", &body.body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    backend.inc_requests();
    let input = SignInput {
        uin: body.uin,
        cmd: body.cmd,
        seq,
        body: payload,
        qua: body.qua.filter(|s| !s.is_empty()),
        guid: body.guid.to_ascii_lowercase(),
        qimei36: body.qimei36.to_ascii_lowercase(),
        android_id: body.android_id,
    };
    match backend.sign(&input) {
        Ok(out) => {
            let callbacks: Vec<ScallionCallback> =
                out.callbacks.into_iter().map(Into::into).collect();
            ok_v1(json!({
                "sign": hex::encode_lower(&out.sign),
                "token": hex::encode_lower(&out.token),
                "extra": hex::encode_lower(&out.extra),
                "o3did": out.o3did,
                "callbacks": callbacks,
            }))
        }
        Err(e) => map_backend_err_v1(&backend.meta().name, e),
    }
}

#[derive(Deserialize)]
struct LiteSignReq {
    uin: i64,
    cmd: String,
    body: String,
    #[serde(default)]
    guid: String,
    #[serde(default)]
    android_id: String,
    #[serde(default)]
    qimei36: String,
}

fn handle_lite_sign(
    req: &HttpRequest,
    backend: &dyn SignBackend,
    account_policy: &AccountPolicy,
    access: &mut Context,
) -> (u16, Vec<u8>) {
    let body: LiteSignReq = match parse_json_body(req) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    access.account(Some(body.uin), Some(&body.cmd));
    if let Err(resp) = check_account(account_policy, body.uin) {
        return resp;
    }
    if body.cmd.is_empty() {
        return err_v1(400, "BAD_REQUEST", "Field `cmd` must not be empty", false);
    }
    let payload = match decode_hex_field("body", &body.body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    backend.inc_requests();
    match backend.lite_sign(
        body.uin,
        &body.cmd,
        &payload,
        &body.android_id,
        &body.guid,
        &body.qimei36,
    ) {
        Ok(out) => ok_v1(json!({ "data": hex::encode_lower(&out) })),
        Err(e) => map_backend_err_v1(&backend.meta().name, e),
    }
}

#[derive(Deserialize)]
struct RelationSignReq {
    uin: i64,
    kind: String,
    target_uin: i64,
    source: i32,
    #[serde(default)]
    sub_source: i32,
    #[serde(default)]
    guid: String,
    #[serde(default)]
    android_id: String,
}

fn handle_relation_sign(
    req: &HttpRequest,
    backend: &dyn SignBackend,
    account_policy: &AccountPolicy,
    access: &mut Context,
) -> (u16, Vec<u8>) {
    let body: RelationSignReq = match parse_json_body(req) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    access.account(Some(body.uin), Some(&body.kind));
    if let Err(resp) = check_account(account_policy, body.uin) {
        return resp;
    }
    backend.inc_requests();
    let res = match body.kind.as_str() {
        "friend" => backend.friend_sign(
            body.uin,
            body.target_uin,
            body.source,
            body.sub_source,
            &body.android_id,
            &body.guid,
        ),
        "group" => backend.group_sign(
            body.uin,
            body.target_uin,
            body.source,
            body.sub_source,
            &body.android_id,
            &body.guid,
        ),
        other => {
            return err_v1(
                400,
                "BAD_REQUEST",
                format!("Field `kind` must be \"friend\" or \"group\", got {other:?}"),
                false,
            );
        }
    };
    match res {
        Ok(out) => ok_v1(json!({ "data": hex::encode_lower(&out) })),
        Err(e) => map_backend_err_v1(&backend.meta().name, e),
    }
}

#[derive(Deserialize)]
struct SubmitCallbackReq {
    #[serde(default)]
    uin: Option<i64>,
    cmd: String,
    callback_id: i64,
    #[serde(default)]
    body: String,
    #[serde(default)]
    guid: String,
    #[serde(default)]
    android_id: String,
}

fn handle_submit(
    req: &HttpRequest,
    backend: &dyn SignBackend,
    account_policy: &AccountPolicy,
    access: &mut Context,
) -> (u16, Vec<u8>) {
    let body: SubmitCallbackReq = match parse_json_body(req) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    access.account(body.uin, Some(&body.cmd));
    if let Some(uin) = body.uin
        && let Err(resp) = check_account(account_policy, uin)
    {
        return resp;
    }
    if body.cmd.is_empty() {
        return err_v1(400, "BAD_REQUEST", "Field `cmd` must not be empty", false);
    }
    let payload = match decode_hex_field("body", &body.body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    backend.inc_requests();
    match backend.submit(
        body.uin,
        &body.cmd,
        &payload,
        body.callback_id,
        &body.android_id,
        &body.guid,
    ) {
        Ok(packets) => {
            let callbacks: Vec<ScallionCallback> = packets.into_iter().map(Into::into).collect();
            ok_v1(json!({ "callbacks": callbacks }))
        }
        Err(e) => map_backend_err_v1(&backend.meta().name, e),
    }
}

#[derive(Deserialize)]
struct DeviceContextReq {
    uin: i64,
    #[serde(default)]
    guid: String,
    #[serde(default)]
    android_id: String,
    #[serde(default)]
    qimei36: String,
}

fn handle_refresh_tokens(
    req: &HttpRequest,
    backend: &dyn SignBackend,
    account_policy: &AccountPolicy,
    access: &mut Context,
) -> (u16, Vec<u8>) {
    let body: DeviceContextReq = match parse_json_body(req) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    access.account(Some(body.uin), None);
    if let Err(resp) = check_account(account_policy, body.uin) {
        return resp;
    }
    backend.inc_requests();
    match backend.request_token(body.uin, &body.android_id, &body.guid, &body.qimei36) {
        Ok(packets) => {
            let callbacks: Vec<ScallionCallback> = packets.into_iter().map(Into::into).collect();
            ok_v1(json!({ "callbacks": callbacks }))
        }
        Err(e) => map_backend_err_v1(&backend.meta().name, e),
    }
}

#[derive(Deserialize)]
struct Tlv544Req {
    uin: i64,
    data: String,
    /// `"dandelion"` (default) or `"bytedata"`.
    #[serde(default)]
    engine: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    sdk_version: String,
    #[serde(default)]
    guid: String,
    #[serde(default)]
    android_id: String,
    #[serde(default)]
    phone: String,
    #[serde(default)]
    receipt: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    custom_salt: String,
}

fn tlv544_params_map(req: &Tlv544Req, backend: &dyn SignBackend) -> HashMap<String, String> {
    let mut m = HashMap::new();
    if !req.mode.is_empty() {
        m.insert("mode".into(), req.mode.clone());
    }
    if !req.sdk_version.is_empty() {
        m.insert("ver".into(), req.sdk_version.clone());
    } else if !backend.meta().protocol.sdk_ver.is_empty() {
        m.insert("ver".into(), backend.meta().protocol.sdk_ver.clone());
    }
    if !req.guid.is_empty() {
        m.insert("guid".into(), req.guid.clone());
    }
    if !req.phone.is_empty() {
        m.insert("phone".into(), req.phone.clone());
    }
    if !req.receipt.is_empty() {
        m.insert("receipt".into(), req.receipt.clone());
    }
    if !req.code.is_empty() {
        m.insert("code".into(), req.code.clone());
    }
    m
}

fn compute_tlv544(body: &Tlv544Req, backend: &dyn SignBackend) -> Result<String, (u16, Vec<u8>)> {
    if body.data.is_empty() {
        return Err(err_v1(
            400,
            "BAD_REQUEST",
            "Field `data` must not be empty",
            false,
        ));
    }
    let engine = if body.engine.is_empty() {
        "dandelion"
    } else {
        body.engine.as_str()
    };
    match engine {
        "dandelion" => {
            if !body.custom_salt.is_empty() {
                let salt = decode_hex_field("custom_salt", &body.custom_salt)?;
                return backend
                    .custom_energy(body.uin, &body.data, &salt, &body.android_id, &body.guid)
                    .map(|out| hex::encode_lower(&out))
                    .map_err(|e| map_backend_err_v1(&backend.meta().name, e));
            }
            let params = tlv544_params_map(body, backend);
            let salt = qsign::build_energy_salt(&params, body.uin, &body.data, None)
                .map_err(|(_, msg)| err_v1(400, "BAD_REQUEST", msg, false))?;
            backend
                .energy(body.uin, &body.data, &salt, &body.android_id, &body.guid)
                .map(|out| hex::encode_lower(&out))
                .map_err(|e| map_backend_err_v1(&backend.meta().name, e))
        }
        "bytedata" => {
            if body.guid.is_empty() || !is_valid_hex(&body.guid) {
                return Err(err_v1(
                    400,
                    "BAD_REQUEST",
                    "Field `guid` is required and must be valid hex for `bytedata` engine",
                    false,
                ));
            }
            let mut params = tlv544_params_map(body, backend);
            let salt = qsign::build_energy_salt(&params, body.uin, &body.data, Some(&body.guid))
                .map_err(|(_, msg)| err_v1(400, "BAD_REQUEST", msg, false))?;
            params.insert("uin".into(), body.uin.to_string());
            params.insert("data".into(), body.data.clone());
            params.insert("android_id".into(), body.android_id.clone());
            if let Some((_status, raw)) = backend.route_native_qsign("POST", "/get_byte", &params)
                && let Ok(parsed) = serde_json::from_slice::<Value>(&raw)
            {
                if parsed["code"].as_i64() == Some(0)
                    && let Some(hex_str) = parsed["data"].as_str()
                {
                    return Ok(hex_str.to_string());
                }
                let msg = parsed["msg"]
                    .as_str()
                    .unwrap_or("native get_byte failed")
                    .to_string();
                return Err(err_v1(500, "INTERNAL_ERROR", msg, true));
            }
            backend
                .get_byte(body.uin, &body.data, &salt, &body.android_id, &body.guid)
                .map(|out| hex::encode_lower(&out))
                .map_err(|e| map_backend_err_v1(&backend.meta().name, e))
        }
        other => Err(err_v1(
            400,
            "BAD_REQUEST",
            format!("Field `engine` must be \"dandelion\" or \"bytedata\", got {other:?}"),
            false,
        )),
    }
}

fn handle_wtlogin_tlv544(
    req: &HttpRequest,
    backend: &dyn SignBackend,
    account_policy: &AccountPolicy,
    access: &mut Context,
) -> (u16, Vec<u8>) {
    let body: Tlv544Req = match parse_json_body(req) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    access.account(Some(body.uin), Some(&body.data));
    if let Err(resp) = check_account(account_policy, body.uin) {
        return resp;
    }
    backend.inc_requests();
    match compute_tlv544(&body, backend) {
        Ok(hex_data) => ok_v1(json!({ "data": hex_data })),
        Err(resp) => resp,
    }
}

fn handle_wtlogin_tlv548(
    req: &HttpRequest,
    backend: &dyn SignBackend,
    account_policy: &AccountPolicy,
    access: &mut Context,
) -> (u16, Vec<u8>) {
    let body: DeviceContextReq = match parse_json_body(req) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    access.account(Some(body.uin), None);
    if let Err(resp) = check_account(account_policy, body.uin) {
        return resp;
    }
    backend.inc_requests();
    match backend.est(body.uin, &body.android_id, &body.guid, &body.qimei36) {
        Ok(out) => ok_v1(json!({ "data": hex::encode_lower(&out) })),
        Err(e) => map_backend_err_v1(&backend.meta().name, e),
    }
}

#[derive(Deserialize)]
struct Tlv553Req {
    uin: i64,
    #[serde(default)]
    data: String,
    /// When set, invokes `QSec.getFeKitAttach(uin, attach_cmd, attach_sub_cmd)` instead of `QSec.getXwDebugID(data)`.
    #[serde(default)]
    attach_cmd: String,
    #[serde(default)]
    attach_sub_cmd: String,
    #[serde(default)]
    guid: String,
    #[serde(default)]
    android_id: String,
}

fn handle_wtlogin_tlv553(
    req: &HttpRequest,
    backend: &dyn SignBackend,
    account_policy: &AccountPolicy,
    access: &mut Context,
) -> (u16, Vec<u8>) {
    let body: Tlv553Req = match parse_json_body(req) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let label = if !body.attach_cmd.is_empty() {
        body.attach_cmd.as_str()
    } else {
        body.data.as_str()
    };
    access.account(Some(body.uin), Some(label));
    if let Err(resp) = check_account(account_policy, body.uin) {
        return resp;
    }
    backend.inc_requests();
    let res = if !body.attach_cmd.is_empty() {
        backend.attach(
            body.uin,
            &body.attach_cmd,
            &body.attach_sub_cmd,
            &body.android_id,
            &body.guid,
        )
    } else {
        backend.tlv553(body.uin, &body.data, &body.android_id, &body.guid)
    };
    match res {
        Ok(out) => ok_v1(json!({ "data": hex::encode_lower(&out) })),
        Err(e) => map_backend_err_v1(&backend.meta().name, e),
    }
}

#[derive(Deserialize)]
struct WtLoginBundleReq {
    uin: i64,
    data: String,
    #[serde(default)]
    engine: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    sdk_version: String,
    #[serde(default)]
    guid: String,
    #[serde(default)]
    android_id: String,
    #[serde(default)]
    qimei36: String,
    #[serde(default)]
    phone: String,
    #[serde(default)]
    receipt: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    custom_salt: String,
    /// Optional override for TLV 0x553 `data` (defaults to `data`).
    #[serde(default)]
    tlv553_data: String,
    /// When `true`, also computes TLV 0x548 (EST device probe).
    #[serde(default)]
    include_tlv548: bool,
}

fn handle_wtlogin_bundle(
    req: &HttpRequest,
    backend: &dyn SignBackend,
    account_policy: &AccountPolicy,
    access: &mut Context,
) -> (u16, Vec<u8>) {
    let body: WtLoginBundleReq = match parse_json_body(req) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    access.account(Some(body.uin), Some(&body.data));
    if let Err(resp) = check_account(account_policy, body.uin) {
        return resp;
    }
    backend.inc_requests();

    let t544_req = Tlv544Req {
        uin: body.uin,
        data: body.data.clone(),
        engine: body.engine,
        mode: body.mode,
        sdk_version: body.sdk_version,
        guid: body.guid.clone(),
        android_id: body.android_id.clone(),
        phone: body.phone,
        receipt: body.receipt,
        code: body.code,
        custom_salt: body.custom_salt,
    };
    let tlv544 = match compute_tlv544(&t544_req, backend) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let t553_data = if body.tlv553_data.is_empty() {
        body.data.as_str()
    } else {
        body.tlv553_data.as_str()
    };
    let tlv553 = match backend.tlv553(body.uin, t553_data, &body.android_id, &body.guid) {
        Ok(out) => hex::encode_lower(&out),
        Err(e) => return map_backend_err_v1(&backend.meta().name, e),
    };

    let tlv548 = if body.include_tlv548 {
        match backend.est(body.uin, &body.android_id, &body.guid, &body.qimei36) {
            Ok(out) => Some(hex::encode_lower(&out)),
            Err(e) => return map_backend_err_v1(&backend.meta().name, e),
        }
    } else {
        None
    };

    ok_v1(json!({
        "tlv544": tlv544,
        "tlv553": tlv553,
        "tlv548": tlv548,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::tests::DummyBackend;
    use crate::server::http::make_req;

    fn test_registry() -> BackendRegistry {
        let mut reg = BackendRegistry::new();
        reg.register(DummyBackend::new(
            "mac-55723",
            Platform::Mac,
            "7.0.6",
            "55723",
            "V1_MAC_NQ_7.0.6_55723_GW_B",
        ))
        .unwrap();
        reg.register(DummyBackend::new(
            "and-9390",
            Platform::Android,
            "9.3.90",
            "17090",
            "V1_AND_SQ_9.3.90_17090_YYB_D",
        ))
        .unwrap();
        reg
    }

    #[test]
    fn health_is_public_and_auth_uses_headers_only() {
        let reg = test_registry();
        let req = make_req("GET", "/api/v1/health", &[], b"");
        let (st, raw) = handle(
            &req,
            &reg,
            "secret",
            &AccountPolicy::default(),
            &mut Context::default(),
        );
        assert_eq!(st, 200);
        let v: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["data"]["api"], "scallion/v1");

        // Query ?key= must NOT authenticate Scallion API v1
        let req = make_req("GET", "/api/v1/instances?key=secret", &[], b"");
        let (st, raw) = handle(
            &req,
            &reg,
            "secret",
            &AccountPolicy::default(),
            &mut Context::default(),
        );
        assert_eq!(st, 401);
        let v: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"]["code"], "UNAUTHORIZED");
        assert_eq!(v["error"]["retryable"], false);

        // Bearer auth works
        let req = make_req(
            "GET",
            "/api/v1/instances",
            &[("Authorization", "Bearer secret")],
            b"",
        );
        let (st, raw) = handle(
            &req,
            &reg,
            "secret",
            &AccountPolicy::default(),
            &mut Context::default(),
        );
        assert_eq!(st, 200);
        let v: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["data"]["instances"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn sign_wtlogin_and_errors_follow_scallion_v1_contract() {
        let reg = test_registry();

        // Sign succeeds with full snake_case payload
        let body = serde_json::to_vec(&json!({
            "uin": 12345,
            "cmd": "MessageSvc.PbSendMsg",
            "seq": 42,
            "body": "010203",
            "guid": "0123456789abcdef0123456789abcdef",
            "qua": "V1_MAC_NQ_7.0.6_55723_GW_B",
        }))
        .unwrap();
        let req = make_req("POST", "/api/v1/instances/mac-55723/sign", &[], &body);
        let (st, raw) = handle(
            &req,
            &reg,
            "",
            &AccountPolicy::default(),
            &mut Context::default(),
        );
        assert_eq!(st, 200);
        let v: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["ok"], true);
        assert!(v["data"]["sign"].is_string());
        assert!(v["data"]["callbacks"].is_array());

        // Mismatched QUA -> 400 BAD_REQUEST, retryable=false
        let bad_qua = serde_json::to_vec(&json!({
            "uin": 12345,
            "cmd": "MessageSvc.PbSendMsg",
            "seq": 42,
            "body": "010203",
            "qua": "V1_LNX_NQ_3.2.33_52892_GW_B",
        }))
        .unwrap();
        let req = make_req("POST", "/api/v1/instances/mac-55723/sign", &[], &bad_qua);
        let (st, raw) = handle(
            &req,
            &reg,
            "",
            &AccountPolicy::default(),
            &mut Context::default(),
        );
        assert_eq!(st, 400);
        let v: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["error"]["code"], "BAD_REQUEST");
        assert_eq!(v["error"]["retryable"], false);

        // Unsupported wtlogin/tlv544 & wtlogin/bundle on Mac -> 501 UNSUPPORTED_OPERATION
        let t544_body = serde_json::to_vec(&json!({
            "uin": 12345,
            "data": "810_9",
            "sdk_version": "6.0.0.2589",
            "guid": "0123456789abcdef0123456789abcdef",
        }))
        .unwrap();
        for route in [
            "/api/v1/instances/mac-55723/wtlogin/tlv544",
            "/api/v1/instances/mac-55723/wtlogin/bundle",
        ] {
            let req = make_req("POST", route, &[], &t544_body);
            let (st, raw) = handle(
                &req,
                &reg,
                "",
                &AccountPolicy::default(),
                &mut Context::default(),
            );
            assert_eq!(st, 501);
            let v: Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(v["error"]["code"], "UNSUPPORTED_OPERATION");
            assert_eq!(v["error"]["retryable"], false);
        }

        // Invalid tlv544 engine -> 400 BAD_REQUEST
        let bad_engine = serde_json::to_vec(&json!({
            "uin": 12345,
            "data": "810_9",
            "engine": "unknown",
        }))
        .unwrap();
        let req = make_req(
            "POST",
            "/api/v1/instances/and-9390/wtlogin/tlv544",
            &[],
            &bad_engine,
        );
        let (st, raw) = handle(
            &req,
            &reg,
            "",
            &AccountPolicy::default(),
            &mut Context::default(),
        );
        assert_eq!(st, 400);
        let v: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["error"]["code"], "BAD_REQUEST");

        // Unknown instance -> 404 INSTANCE_NOT_FOUND
        let req = make_req("GET", "/api/v1/instances/nonexistent/profile", &[], b"");
        let (st, raw) = handle(
            &req,
            &reg,
            "",
            &AccountPolicy::default(),
            &mut Context::default(),
        );
        assert_eq!(st, 404);
        let v: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["error"]["code"], "INSTANCE_NOT_FOUND");

        // Wrong method on /wtlogin/tlv548 -> 405 METHOD_NOT_ALLOWED
        let req = make_req(
            "GET",
            "/api/v1/instances/mac-55723/wtlogin/tlv548",
            &[],
            b"",
        );
        let (st, raw) = handle(
            &req,
            &reg,
            "",
            &AccountPolicy::default(),
            &mut Context::default(),
        );
        assert_eq!(st, 405);
        let v: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["error"]["code"], "METHOD_NOT_ALLOWED");

        // Profile returns /api/v1 path & protocol metadata
        let req = make_req(
            "GET",
            "/api/v1/instances/mac-55723/profile?uin=12345",
            &[],
            b"",
        );
        let (st, raw) = handle(
            &req,
            &reg,
            "",
            &AccountPolicy::default(),
            &mut Context::default(),
        );
        assert_eq!(st, 200);
        let v: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["data"]["instance"]["path"], "/api/v1/instances/mac-55723");
        assert_eq!(v["data"]["protocol"]["qua"], "V1_MAC_NQ_7.0.6_55723_GW_B");

        // Create session accepts optional `device` override payload
        let reg_body = serde_json::to_vec(&json!({
            "uin": 12345,
            "guid": "0123456789abcdef0123456789abcdef",
            "android_id": "deadbeef12345678",
            "qimei36": "0123456789abcdef0123456789abcdef0123",
            "device": {
                "brand": "Xiaomi",
                "manufacturer": "Xiaomi",
                "model": "23127PN0CC",
                "device": "houji",
                "android_os": "14",
                "sdk_int": 34,
                "fingerprint": "Xiaomi/houji/houji:14/UKQ1.230804.001/V816.0.45.0.UNCCNXM:user/release-keys",
                "oaid": "1122334455667788"
            }
        }))
        .unwrap();
        let req = make_req(
            "POST",
            "/api/v1/instances/and-9390/sessions",
            &[],
            &reg_body,
        );
        let (st, raw) = handle(
            &req,
            &reg,
            "",
            &AccountPolicy::default(),
            &mut Context::default(),
        );
        assert_eq!(st, 501); // DummyBackend doesn't implement register, confirming payload parsed cleanly
        let v: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["error"]["code"], "UNSUPPORTED_OPERATION");
    }

    #[test]
    fn device_override_applies_selectively_to_android_config() {
        let mut cfg = crate::config::DeviceConfig::default();
        let ov: DeviceOverride = serde_json::from_value(json!({
            "brand": "OnePlus",
            "model": "PJD110",
            "os_version": "14",
            "sdk_int": 34,
            "oaid": "abcd1234"
        }))
        .unwrap();
        ov.apply_to_android(&mut cfg);
        assert_eq!(cfg.brand, "OnePlus");
        assert_eq!(cfg.model, "PJD110");
        assert_eq!(cfg.android_os, "14");
        assert_eq!(cfg.sdk_int, 34);
        assert_eq!(cfg.oaid, "abcd1234");
        // Unspecified fields retain instance defaults
        assert!(!cfg.board.is_empty());
        assert!(!cfg.screen_size.is_empty());
    }
}
