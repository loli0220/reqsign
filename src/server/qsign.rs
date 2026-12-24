use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashMap;

use crate::backend::{RegisterInput, SignBackend, SignInput};
use crate::crypto::{crypt, hex};
use crate::qsec::jni_impl::SsoPacket;

use super::{ApiResult, err_json, map_backend_err, ok_json, signing_sequence};

#[derive(Serialize)]
struct SignResponse {
    token: String,
    extra: String,
    sign: String,
    o3did: String,
    #[serde(rename = "requestCallback")]
    request_callback: Vec<SsoPacket>,
}

pub(super) fn route_backend(
    method: &str,
    path: &str,
    params: &HashMap<String, String>,
    backend: &dyn SignBackend,
) -> (u16, Vec<u8>) {
    match (method, path) {
        ("GET" | "POST", "/register") => handle_register(params, backend),
        ("GET" | "POST", "/destroy") => handle_destroy(params, backend),
        ("GET" | "POST", "/sign") => handle_sign(params, backend),
        ("GET" | "POST", "/energy") => handle_energy(params, backend),
        ("GET" | "POST", "/custom_energy") => handle_custom_energy(params, backend),
        ("GET" | "POST", "/get_byte") => handle_get_byte(params, backend),
        ("GET" | "POST", "/submit") => handle_submit(params, backend),
        ("GET" | "POST", "/request_token") => handle_request_token(params, backend),
        ("GET", "/friend_sign") => handle_friend_sign(params, backend),
        ("GET", "/group_sign") => handle_group_sign(params, backend),
        ("GET", "/cmd_whitelist") => handle_cmd_whitelist(params, backend),
        ("GET", "/est") => handle_est(params, backend),
        ("GET" | "POST", "/lite_sign") => handle_lite_sign(params, backend),
        ("GET" | "POST", "/attach") => handle_attach(params, backend),
        ("GET" | "POST", "/get_tlv553") => handle_tlv553(params, backend),
        ("GET" | "POST", "/profile") => handle_profile(params, backend),
        _ => (
            404,
            serde_json::to_vec(&ApiResult {
                code: 404,
                msg: format!("Route not found: {method} {path}"),
                data: Value::Null,
            })
            .unwrap_or_default(),
        ),
    }
}

fn req_param<'a>(
    params: &'a HashMap<String, String>,
    key: &str,
) -> std::result::Result<&'a str, (i32, String)> {
    params
        .get(key)
        .map(|s| s.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (-1, format!("lack of {}", key)))
}

fn request_qimei36(params: &HashMap<String, String>) -> &str {
    params
        .get("qimei36")
        .or_else(|| params.get("q36"))
        .map_or("", String::as_str)
}

fn handle_register(params: &HashMap<String, String>, backend: &dyn SignBackend) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let needs_android_id = backend.meta().platform == crate::backend::Platform::Android;
    let android_id =
        match req_param(params, "android_id").or_else(|_| req_param(params, "androidId")) {
            Ok(v) => v.to_string(),
            Err((c, m)) if needs_android_id => return err_json(c, m, Value::Null),
            Err(_) => String::new(),
        };
    let guid = match req_param(params, "guid") {
        Ok(v) => v.to_lowercase(),
        Err((c, m)) if needs_android_id => return err_json(c, m, Value::Null),
        Err(_) => String::new(),
    };
    let req = RegisterInput {
        uin,
        android_id,
        guid,
        qimei36: request_qimei36(params).to_lowercase(),
        qua: params.get("qua").cloned(),
        version: params.get("version").cloned(),
        code: params.get("code").cloned(),
        o3did: params.get("o3did").cloned(),
    };
    match backend.register(&req) {
        Ok(true) => ok_json(
            "The QQ has already loaded an instance, so this time it is deleting the existing instance and creating a new one.",
            "",
        ),
        Ok(false) => ok_json("Instance loaded successfully.", ""),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

fn handle_destroy(params: &HashMap<String, String>, backend: &dyn SignBackend) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    match backend.destroy(uin) {
        Ok(true) => ok_json("Instance destroyed successfully.", ""),
        Ok(false) => err_json(1, "Instance does not exist.", Value::Null),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

fn handle_sign(params: &HashMap<String, String>, backend: &dyn SignBackend) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let cmd = match req_param(params, "cmd") {
        Ok(v) => v.to_string(),
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let seq: i32 = match req_param(params, "seq").and_then(|s| {
        s.parse()
            .ok()
            .and_then(signing_sequence)
            .ok_or_else(|| (-1, "invalid seq".into()))
    }) {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    // Prefer a nonempty buffer, then src. An explicit empty payload can be signed.
    let buffer_param = params.get("buffer");
    let Some(buf_hex) = buffer_param
        .filter(|value| !value.is_empty())
        .or_else(|| params.get("src"))
        .or(buffer_param)
    else {
        return err_json(-1, "lack of src", Value::Null);
    };
    let body = match hex::decode(buf_hex) {
        Ok(b) => b,
        Err(e) => return err_json(-1, format!("invalid buffer hex: {}", e), Value::Null),
    };
    let input = SignInput {
        uin,
        cmd,
        seq,
        body,
        qua: params.get("qua").filter(|s| !s.is_empty()).cloned(),
        guid: params.get("guid").cloned().unwrap_or_default(),
        qimei36: request_qimei36(params).to_string(),
        android_id: params
            .get("android_id")
            .or_else(|| params.get("androidId"))
            .cloned()
            .unwrap_or_default(),
    };
    match backend.sign(&input) {
        Ok(res) => ok_json(
            "success",
            SignResponse {
                token: hex::encode_lower(&res.token),
                extra: hex::encode_lower(&res.extra),
                sign: hex::encode_lower(&res.sign),
                o3did: res.o3did,
                request_callback: res.callbacks,
            },
        ),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

pub(super) fn build_energy_salt(
    params: &HashMap<String, String>,
    uin: i64,
    data: &str,
    guid_override: Option<&str>,
) -> std::result::Result<Vec<u8>, (i32, String)> {
    if !(data.starts_with("810_") || data.starts_with("812_")) {
        return Err((-2, "data参数不合法".into()));
    }
    let default_mode = match data {
        "810_d" | "810_a" | "810_f" | "810_9" => "v2",
        "810_2" | "810_25" | "810_7" | "810_24" => "v1",
        "812_a" | "812_b" => "v3",
        "812_5" => "v4",
        _ => "",
    };
    let mode = params
        .get("mode")
        .filter(|s| !s.is_empty())
        .map(|s| s.as_str())
        .unwrap_or(default_mode);
    if mode.is_empty() {
        return Err((-3, "无法自动决断mode，请主动提供".into()));
    }

    // Yogurt sends the wtlogin SDK version in `ver` (e.g. "6.0.0.2589") and QQ version in `version`.
    // Legacy QSign/icqq sends the SDK version in `version` without `ver`.
    let sdk_version = || {
        params
            .get("ver")
            .filter(|s| !s.is_empty())
            .map(|s| Ok(s.as_str()))
            .unwrap_or_else(|| req_param(params, "version"))
    };

    let mut salt = Vec::with_capacity(64);
    match mode {
        "v1" => {
            let version = sdk_version()?;
            let guid_hex = guid_override
                .filter(|s| !s.is_empty())
                .map(Ok)
                .unwrap_or_else(|| req_param(params, "guid"))?;
            let guid = hex::decode(guid_hex).map_err(|e| (-1, format!("invalid guid: {}", e)))?;
            let sub = u32::from_str_radix(&data[4..], 16)
                .map_err(|_| (-2, "invalid data subcmd".into()))?;
            salt.extend_from_slice(&uin.to_be_bytes());
            salt.extend_from_slice(&(guid.len() as u16).to_be_bytes());
            salt.extend_from_slice(&guid);
            salt.extend_from_slice(&(version.len() as u16).to_be_bytes());
            salt.extend_from_slice(version.as_bytes());
            salt.extend_from_slice(&sub.to_be_bytes());
        }
        "v2" => {
            let version = sdk_version()?;
            let guid_hex = guid_override
                .filter(|s| !s.is_empty())
                .map(Ok)
                .unwrap_or_else(|| req_param(params, "guid"))?;
            let guid = hex::decode(guid_hex).map_err(|e| (-1, format!("invalid guid: {}", e)))?;
            let sub = u32::from_str_radix(&data[4..], 16)
                .map_err(|_| (-2, "invalid data subcmd".into()))?;
            salt.extend_from_slice(&0u32.to_be_bytes());
            salt.extend_from_slice(&(guid.len() as u16).to_be_bytes());
            salt.extend_from_slice(&guid);
            salt.extend_from_slice(&(version.len() as u16).to_be_bytes());
            salt.extend_from_slice(version.as_bytes());
            salt.extend_from_slice(&sub.to_be_bytes());
            salt.extend_from_slice(&0u32.to_be_bytes());
        }
        "v3" => {
            let version = sdk_version()?;
            let phone = req_param(params, "phone")?.as_bytes();
            salt.extend_from_slice(phone);
            salt.extend_from_slice(&0u16.to_be_bytes());
            salt.extend_from_slice(&(version.len() as u16).to_be_bytes());
            salt.extend_from_slice(version.as_bytes());
            salt.extend_from_slice(&0u16.to_be_bytes());
        }
        "v4" => {
            let receipt = req_param(params, "receipt")?.as_bytes();
            let code = req_param(params, "code")?;
            let key = hex::md5_bytes(code.as_bytes());
            let encrypted = crypt::encrypt(receipt, &key);
            salt.extend_from_slice(receipt);
            salt.extend_from_slice(&(encrypted.len() as u16).to_be_bytes());
            salt.extend_from_slice(&encrypted);
        }
        _ => return Err((-3, format!("invalid energy mode: {mode}"))),
    }
    Ok(salt)
}

fn handle_energy(params: &HashMap<String, String>, backend: &dyn SignBackend) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let data = match req_param(params, "data") {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let salt = match build_energy_salt(params, uin, data, None) {
        Ok(s) => s,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let android_id = params.get("android_id").map(String::as_str).unwrap_or("");
    let guid = params.get("guid").map(String::as_str).unwrap_or("");
    match backend.energy(uin, data, &salt, android_id, guid) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

fn handle_custom_energy(
    params: &HashMap<String, String>,
    backend: &dyn SignBackend,
) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let data = match req_param(params, "data") {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let salt_hex = match req_param(params, "salt") {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let salt = match hex::decode(salt_hex) {
        Ok(b) => b,
        Err(e) => return err_json(-1, format!("invalid salt hex: {}", e), Value::Null),
    };
    let android_id = params.get("android_id").map(String::as_str).unwrap_or("");
    let guid = params.get("guid").map(String::as_str).unwrap_or("");
    match backend.custom_energy(uin, data, &salt, android_id, guid) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

fn handle_get_byte(params: &HashMap<String, String>, backend: &dyn SignBackend) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let guid = match req_param(params, "guid") {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let data = match req_param(params, "data") {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let salt = match build_energy_salt(params, uin, data, Some(guid)) {
        Ok(s) => s,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let android_id = params.get("android_id").map(String::as_str).unwrap_or("");
    match backend.get_byte(uin, data, &salt, android_id, guid) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

fn handle_submit(params: &HashMap<String, String>, backend: &dyn SignBackend) -> (u16, Vec<u8>) {
    let uin = match params.get("uin").map(|s| s.parse::<i64>()).transpose() {
        Ok(uin) => uin,
        Err(_) => return err_json(-1, "invalid uin", Value::Null),
    };
    let cmd = match req_param(params, "cmd") {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let callback_id: i64 = match req_param(params, "callback_id")
        .or_else(|_| req_param(params, "callbackId"))
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid callback_id".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let Some(buf_hex) = params.get("buffer").or_else(|| params.get("src")) else {
        return err_json(-1, "lack of buffer", Value::Null);
    };
    let buffer = match hex::decode(buf_hex) {
        Ok(b) => b,
        Err(e) => return err_json(-1, format!("invalid buffer: {}", e), Value::Null),
    };
    let android_id = params.get("android_id").map(String::as_str).unwrap_or("");
    let guid = params.get("guid").map(String::as_str).unwrap_or("");
    match backend.submit(uin, cmd, &buffer, callback_id, android_id, guid) {
        Ok(packets) => ok_json("submit success", packets),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

fn handle_request_token(
    params: &HashMap<String, String>,
    backend: &dyn SignBackend,
) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let android_id = params.get("android_id").map(String::as_str).unwrap_or("");
    let guid = params.get("guid").map(String::as_str).unwrap_or("");
    let qimei36 = request_qimei36(params);
    match backend.request_token(uin, android_id, guid, qimei36) {
        Ok(packets) => ok_json("submit success", packets),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

fn handle_friend_sign(
    params: &HashMap<String, String>,
    backend: &dyn SignBackend,
) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let add_uin: i64 = match req_param(params, "add_uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid add_uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let source: i32 = match req_param(params, "source")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid source".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let sub_source: i32 = params
        .get("sub_source")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let android_id = params.get("android_id").map(String::as_str).unwrap_or("");
    let guid = params.get("guid").map(String::as_str).unwrap_or("");
    match backend.friend_sign(uin, add_uin, source, sub_source, android_id, guid) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

fn handle_group_sign(
    params: &HashMap<String, String>,
    backend: &dyn SignBackend,
) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let group_uin: i64 = match req_param(params, "group_uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid group_uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let source: i32 = match req_param(params, "source")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid source".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let sub_source: i32 = params
        .get("sub_source")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let android_id = params.get("android_id").map(String::as_str).unwrap_or("");
    let guid = params.get("guid").map(String::as_str).unwrap_or("");
    match backend.group_sign(uin, group_uin, source, sub_source, android_id, guid) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

fn handle_cmd_whitelist(
    params: &HashMap<String, String>,
    backend: &dyn SignBackend,
) -> (u16, Vec<u8>) {
    let uin = params.get("uin").and_then(|s| s.parse::<i64>().ok());
    match backend.cmd_whitelist(uin) {
        Ok(list) => ok_json("success", json!({ "list": list })),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

fn handle_est(params: &HashMap<String, String>, backend: &dyn SignBackend) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let android_id = params.get("android_id").map(String::as_str).unwrap_or("");
    let guid = params.get("guid").map(String::as_str).unwrap_or("");
    let qimei36 = request_qimei36(params);
    match backend.est(uin, android_id, guid, qimei36) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

fn handle_lite_sign(params: &HashMap<String, String>, backend: &dyn SignBackend) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let cmd = match req_param(params, "cmd") {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let buf_hex = match req_param(params, "buffer").or_else(|_| req_param(params, "src")) {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let buffer = match hex::decode(buf_hex) {
        Ok(b) => b,
        Err(e) => return err_json(-1, format!("invalid buffer: {}", e), Value::Null),
    };
    let android_id = params.get("android_id").map(String::as_str).unwrap_or("");
    let guid = params.get("guid").map(String::as_str).unwrap_or("");
    let qimei36 = request_qimei36(params);
    match backend.lite_sign(uin, cmd, &buffer, android_id, guid, qimei36) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

fn handle_attach(params: &HashMap<String, String>, backend: &dyn SignBackend) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let cmd = match req_param(params, "cmd") {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let sub_cmd = params.get("sub_cmd").map(String::as_str).unwrap_or("");
    let android_id = params.get("android_id").map(String::as_str).unwrap_or("");
    let guid = params.get("guid").map(String::as_str).unwrap_or("");
    match backend.attach(uin, cmd, sub_cmd, android_id, guid) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

fn handle_tlv553(params: &HashMap<String, String>, backend: &dyn SignBackend) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let data = params
        .get("data")
        .or_else(|| params.get("sub_cmd"))
        .or_else(|| params.get("cmd"))
        .map(String::as_str)
        .unwrap_or("");
    let android_id = params.get("android_id").map(String::as_str).unwrap_or("");
    let guid = params.get("guid").map(String::as_str).unwrap_or("");
    match backend.tlv553(uin, data, android_id, guid) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => map_backend_err(Some(&backend.meta().name), e),
    }
}

fn handle_profile(params: &HashMap<String, String>, backend: &dyn SignBackend) -> (u16, Vec<u8>) {
    ok_json("success", build_profile_data(params, backend))
}

pub(super) fn build_profile_data(
    params: &HashMap<String, String>,
    backend: &dyn SignBackend,
) -> Value {
    use crate::backend::Platform;

    let meta = backend.meta();
    let proto = &meta.protocol;
    let is_pad_sub = params
        .get("sub_type")
        .or_else(|| params.get("device_type"))
        .is_some_and(|v| v.eq_ignore_ascii_case("pad"));

    let mut device = backend.device_profile();
    if let Some(obj) = device.as_object_mut() {
        if meta.platform == Platform::Android {
            obj.entry("os").or_insert_with(|| {
                Value::String(if is_pad_sub { "ANDROID" } else { "Android" }.into())
            });
            obj.entry("vendor_os")
                .or_insert_with(|| Value::String("android".into()));
            obj.entry("kernel")
                .or_insert_with(|| Value::String("Android".into()));
        }
        // If caller passes `uin`, derive deterministic `guid` (and Android `android_id`/`qimei36`)
        // so clients can bootstrap a complete device identity immediately.
        if let Some(uin_str) = params.get("uin").filter(|s| !s.is_empty())
            && let Ok(uin) = uin_str.parse::<i64>()
        {
            let seed = format!("reqsign:{}:{}:{uin}", meta.platform.slug(), meta.name);
            let h1 = hex::md5_bytes(seed.as_bytes());
            let h2 = hex::md5_bytes(format!("{seed}:qimei").as_bytes());
            let guid = hex::encode_lower(&h1);
            let android_id = hex::encode_lower(&h1[..8]);
            let qimei36 = format!("{}{}", hex::encode_lower(&h2), &guid[..4]);
            obj.entry("guid").or_insert_with(|| Value::String(guid));
            if meta.platform == Platform::Android {
                obj.entry("android_id")
                    .or_insert_with(|| Value::String(android_id));
                obj.entry("qimei36")
                    .or_insert_with(|| Value::String(qimei36));
            }
        }
    }

    let (
        app_id,
        sub_id,
        current_version,
        pt_version,
        sso_version,
        sdk_ver,
        app_client_version,
        misc_bitmap,
        main_sig_map,
        sub_sig_map,
        nt_login_type,
    ) = match meta.platform {
        Platform::Android => {
            let sub_id = if is_pad_sub && proto.pad_sub_id != 0 {
                proto.pad_sub_id
            } else {
                proto.sub_id
            };
            let current_version = if proto.revision.is_empty() {
                proto.version.clone()
            } else {
                proto.revision.clone()
            };
            let sdk_ver = if proto.sdk_ver.is_empty() {
                "6.0.0.2589".to_string()
            } else {
                proto.sdk_ver.clone()
            };
            (
                if proto.app_id != 0 { proto.app_id } else { 16 },
                sub_id,
                current_version,
                proto.version.clone(),
                22u32,
                sdk_ver,
                0u32,
                150_470_524u64,
                16_724_722u64,
                66_560u64,
                0u32,
            )
        }
        Platform::Linux | Platform::Windows | Platform::Mac => {
            let (default_app_id, nt_login_type, sso_version) = match meta.platform {
                Platform::Linux => (1_600_001_615u32, 1u32, 19u32),
                Platform::Windows => (1_600_001_604u32, 5u32, 23u32),
                Platform::Mac => (1_600_001_602u32, 5u32, 23u32),
                _ => unreachable!(),
            };
            let sdk_ver = if proto.sdk_ver.is_empty() {
                "nt.wtlogin.0.0.1".to_string()
            } else {
                proto.sdk_ver.clone()
            };
            (
                if proto.app_id != 0 {
                    proto.app_id
                } else {
                    default_app_id
                },
                proto.sub_id,
                meta.display_version(),
                "2.0.0".to_string(),
                sso_version,
                sdk_ver,
                proto.code.parse::<u32>().unwrap_or(0),
                32_764u64,
                169_742_560u64,
                0u64,
                nt_login_type,
            )
        }
        Platform::IPhone | Platform::IPad => {
            let sdk_ver = if proto.sdk_ver.is_empty() {
                "6.0.0.2589".to_string()
            } else {
                proto.sdk_ver.clone()
            };
            (
                if proto.app_id != 0 { proto.app_id } else { 16 },
                proto.sub_id,
                meta.display_version(),
                proto.version.clone(),
                22u32,
                sdk_ver,
                0u32,
                0u64,
                0u64,
                0u64,
                0u32,
            )
        }
    };

    let apk_signature_md5_bytes: Vec<u8> =
        hex::decode(&proto.apk_signature_md5).unwrap_or_default();

    json!({
        "instance": {
            "name": meta.name,
            "path": format!("/instances/{}/", meta.name),
            "platform": meta.platform.as_str(),
            "engine": meta.engine,
            "capabilities": meta.capabilities,
        },
        "protocol": {
            "qua": proto.qua,
            "version": proto.version,
            "current_version": current_version,
            "pt_version": pt_version,
            "code": proto.code,
            "app_client_version": app_client_version,
            "package_name": proto.package_name,
            "fe_version": proto.fe_version,
            "apk_signature_md5": proto.apk_signature_md5,
            "apk_signature_md5_bytes": apk_signature_md5_bytes,
            "app_id": app_id,
            "sub_id": sub_id,
            "pad_sub_id": proto.pad_sub_id,
            "sso_version": sso_version,
            "sdk_ver": sdk_ver,
            "build_time": proto.build_time,
            "revision": proto.revision,
            "misc_bitmap": misc_bitmap,
            "main_sig_map": main_sig_map,
            "sub_sig_map": sub_sig_map,
            "nt_login_type": nt_login_type,
            "cmd_whitelist": proto.cmd_whitelist,
        },
        "device": device,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn energy_salt_prefers_yogurt_ver_and_falls_back_to_legacy_version() {
        let yogurt_params = HashMap::from([
            ("guid".into(), "0123456789abcdef0123456789abcdef".into()),
            ("ver".into(), "6.0.0.2589".into()),
            ("version".into(), "9.3.90".into()),
        ]);
        let legacy_params = HashMap::from([
            ("guid".into(), "0123456789abcdef0123456789abcdef".into()),
            ("version".into(), "6.0.0.2589".into()),
        ]);
        let s1 = build_energy_salt(&yogurt_params, 123456, "810_9", None).unwrap();
        let s2 = build_energy_salt(&legacy_params, 123456, "810_9", None).unwrap();
        assert_eq!(s1, s2);
        assert!(s1.windows(b"6.0.0.2589".len()).any(|w| w == b"6.0.0.2589"));
        assert!(!s1.windows(b"9.3.90".len()).any(|w| w == b"9.3.90"));
    }
}
