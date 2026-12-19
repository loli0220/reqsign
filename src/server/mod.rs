use anyhow::{Result, bail};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use subtle::ConstantTimeEq;

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
use crate::backend::android::AndroidBackend;
use crate::backend::{BackendError, BackendRegistry, SignBackend};
use crate::config::{AccountPolicy, ProtocolConfig, ServiceConfig};
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
use crate::session::SessionManager;

use self::http::{HttpRequest, serve};
use self::qsign::route_backend;

mod access;
mod http;
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
pub(crate) mod native_worker;
mod qsign;
mod sign_v2;
#[cfg(test)]
mod tests;

const HEALTHY: &str = "healthy";

#[derive(Serialize)]
struct ApiResult<T: Serialize> {
    code: i32,
    msg: String,
    data: T,
}

#[derive(Serialize)]
struct ApiInfo<'a> {
    status: &'static str,
    version: &'a str,
    versions: BTreeMap<&'a str, Vec<String>>,
    platform: &'a str,
    engine: &'a str,
    protocol: &'a ProtocolConfig,
    pid: u32,
    uptime_secs: u64,
    registered_uins: usize,
    active_vms: usize,
    total_requests: u64,
    rss_kb: u64,
}

pub(crate) fn run_server(config: &ServiceConfig, registry: Arc<BackendRegistry>) -> Result<()> {
    if registry.is_empty() {
        bail!("No QQ signing backends configured");
    }
    let account_policy = config.account_policy();
    let gateway = sign_v2::V2SignGateway::new(
        Arc::clone(&registry),
        account_policy.clone(),
        Some(config.key.clone()),
    );
    let auth_mode = if !config.key.is_empty() {
        "enabled"
    } else {
        "disabled"
    };
    let server_key = config.key.clone();
    serve(
        &config.server,
        auth_mode,
        registry.len(),
        move |request, access| {
            if request.method == "POST" && request.path == "/api/sign/sec-sign" {
                let auth = request.headers.get("authorization").map(String::as_str);
                let api_key = request.headers.get("x-api-key").map(String::as_str);
                return gateway.sign(auth, api_key, &request.body, access);
            }
            if request.method == "GET" && request.path == "/api/sign/backends" {
                let auth = request.headers.get("authorization").map(String::as_str);
                let api_key = request.headers.get("x-api-key").map(String::as_str);
                return gateway.list_backends(auth, api_key);
            }
            route_request(request, &registry, &server_key, &account_policy, access)
        },
    )
}

fn ok_json<T: Serialize>(msg: &str, data: T) -> (u16, Vec<u8>) {
    let body = serde_json::to_vec(&ApiResult {
        code: 0,
        msg: msg.to_string(),
        data,
    })
    .unwrap_or_default();
    (200, body)
}

fn err_json(code: i32, msg: impl Into<String>, data: Value) -> (u16, Vec<u8>) {
    let body = serde_json::to_vec(&ApiResult {
        code,
        msg: msg.into(),
        data,
    })
    .unwrap_or_default();
    (200, body)
}

fn map_backend_err(instance: Option<&str>, err: BackendError) -> (u16, Vec<u8>) {
    let instance = instance.unwrap_or("-");
    if matches!(err, BackendError::Internal(_)) {
        log::error!(target: "backend", "instance={instance:?}: {err}");
    } else if matches!(err, BackendError::Timeout(_)) {
        log::warn!(target: "backend", "instance={instance:?}: {err}");
    }
    err_json(err.qsign_code(), err.to_string(), Value::Null)
}

fn signing_sequence(value: i64) -> Option<i32> {
    i32::try_from(value)
        .or_else(|_| u32::try_from(value).map(|seq| seq as i32))
        .ok()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub(super) fn authorize_headers(
    auth: Option<&str>,
    api_key: Option<&str>,
    expected_key: &str,
) -> Option<bool> {
    if let Some(auth) = auth {
        return Some(auth.split_once(' ').is_some_and(|(scheme, token)| {
            scheme.eq_ignore_ascii_case("Bearer")
                && constant_time_eq(token.trim_start_matches(' '), expected_key)
        }));
    }
    if let Some(token) = api_key {
        return Some(constant_time_eq(token, expected_key));
    }
    None
}

fn is_request_authorized(
    req: &HttpRequest,
    params: &HashMap<String, String>,
    expected_key: &str,
) -> bool {
    if expected_key.is_empty() {
        return true;
    }
    let auth = req.headers.get("authorization").map(String::as_str);
    let api_key = req.headers.get("x-api-key").map(String::as_str);
    if let Some(allowed) = authorize_headers(auth, api_key, expected_key) {
        return allowed;
    }
    params
        .get("key")
        .is_some_and(|token| constant_time_eq(token, expected_key))
}

fn unauthorized_api_json() -> (u16, Vec<u8>) {
    let body = serde_json::to_vec(&ApiResult {
        code: 401,
        msg: "Missing or invalid API key".to_string(),
        data: Value::Null,
    })
    .unwrap_or_default();
    (401, body)
}

fn route_request(
    req: &HttpRequest,
    registry: &BackendRegistry,
    server_key: &str,
    account_policy: &AccountPolicy,
    access: &mut access::Context,
) -> (u16, Vec<u8>) {
    let method = req.method.as_str();
    let params = req.merged_params();
    if !is_request_authorized(req, params.as_ref().unwrap_or(&req.query), server_key) {
        return if (method, req.path.as_str()) == ("GET", "/") {
            health(access)
        } else {
            unauthorized_api_json()
        };
    }
    let mut params = match params {
        Ok(params) => params,
        Err(message) => return err_json(-1, message, Value::Null),
    };
    let selector = params.remove("instance");
    let target = req
        .path
        .strip_prefix("/instances/")
        .filter(|p| !p.is_empty());
    let (prefix, path) = if let Some(target) = target {
        let (name, path) = target.split_at(target.find('/').unwrap_or(target.len()));
        (Some(name), if path.is_empty() { "/" } else { path })
    } else {
        (None, req.path.as_str())
    };

    let command = params.get("cmd").map(String::as_str).or_else(|| {
        matches!(
            path,
            "/energy" | "/custom_energy" | "/get_byte" | "/get_tlv553"
        )
        .then(|| params.get("data").map(String::as_str))
        .flatten()
    });
    access.account(params.get("uin").and_then(|uin| uin.parse().ok()), command);
    if matches!(
        path,
        "/register"
            | "/destroy"
            | "/sign"
            | "/energy"
            | "/custom_energy"
            | "/get_byte"
            | "/submit"
            | "/request_token"
            | "/friend_sign"
            | "/group_sign"
            | "/cmd_whitelist"
            | "/est"
            | "/lite_sign"
            | "/attach"
            | "/get_tlv553"
            | "/profile"
    ) && let Some(uin) = params.get("uin")
    {
        let Ok(uin) = uin.parse() else {
            return err_json(-1, "invalid uin", Value::Null);
        };
        if let Err(denial) = account_policy.check(uin) {
            return map_backend_err(None, denial.into());
        }
    }

    if let Some(name) = prefix.or(selector.as_deref()) {
        if selector.as_deref().is_some_and(|value| value != name) {
            return err_json(1, "Conflicting instance selectors.", Value::Null);
        }
        return match registry.resolve_instance(name, path, &params) {
            Some(backend) if (method, path) == ("GET", "/") => {
                server_info(backend.as_ref(), std::slice::from_ref(backend), access)
            }
            Some(backend) => dispatch_backend(method, path, &params, backend.as_ref(), access),
            None => (
                404,
                err_json(404, format!("Unknown QQ instance {name:?}."), Value::Null).1,
            ),
        };
    }

    if matches!((method, path), ("GET", "/instances" | "/instances/")) {
        let listing: Vec<_> = registry
            .all()
            .iter()
            .map(|backend| {
                let meta = backend.meta();
                json!({
                    "name": meta.name,
                    "path": format!("/instances/{}/", meta.name),
                    "platform": meta.platform.as_str(),
                    "engine": meta.engine,
                    "capabilities": meta.capabilities,
                    "protocol": meta.protocol,
                })
            })
            .collect();
        return ok_json(
            "success",
            json!({
                "default": registry.default_backend().map(|b| &b.meta().name),
                "instances": listing,
            }),
        );
    }

    if (method, path) == ("GET", "/") {
        return match registry.default_backend() {
            Some(backend) => server_info(backend.as_ref(), registry.all(), access),
            None => health(access),
        };
    }

    if registry.is_empty() {
        return (
            404,
            err_json(
                404,
                format!("Route not found: {method} {path}"),
                Value::Null,
            )
            .1,
        );
    }

    match registry.select_for_request(path, &params) {
        Ok(backend) => dispatch_backend(method, path, &params, backend.as_ref(), access),
        Err(message) => err_json(1, message, Value::Null),
    }
}

fn dispatch_backend(
    method: &str,
    path: &str,
    params: &HashMap<String, String>,
    backend: &dyn SignBackend,
    access: &mut access::Context,
) -> (u16, Vec<u8>) {
    access.backend(&backend.meta().name);
    if matches!(path, "/sign" | "/register")
        && params
            .get("qua")
            .is_some_and(|qua| !qua.is_empty() && *qua != backend.meta().protocol.qua)
    {
        return err_json(
            1,
            "The supplied QUA does not match this QQ instance.",
            Value::Null,
        );
    }
    backend.inc_requests();
    if path != "/profile"
        && let Some(reply) = backend.route_native_qsign(method, path, params)
    {
        return reply;
    }
    route_backend(method, path, params, backend)
}

fn server_info(
    backend: &dyn SignBackend,
    backends: &[Arc<dyn SignBackend>],
    access: &mut access::Context,
) -> (u16, Vec<u8>) {
    let meta = backend.meta();
    access.backend(&meta.name);
    backend.inc_requests();
    let stats = backend.stats();
    let mut versions: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for backend in backends {
        let meta = backend.meta();
        let entries = versions.entry(&meta.protocol.package_name).or_default();
        let version = meta.display_version();
        if !entries.contains(&version) {
            entries.push(version);
        }
    }

    let info = ApiInfo {
        status: HEALTHY,
        version: env!("CARGO_PKG_VERSION"),
        versions,
        platform: meta.platform.as_str(),
        engine: meta.engine,
        protocol: &meta.protocol,
        pid: std::process::id(),
        uptime_secs: stats.uptime_secs,
        registered_uins: stats.registered_uins,
        active_vms: stats.active_vms,
        total_requests: stats.total_requests,
        rss_kb: read_self_rss_kb(),
    };
    ok_json("success", info)
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
fn route_params(
    method: &str,
    path: &str,
    params: &HashMap<String, String>,
    mgr: &Arc<SessionManager>,
) -> (u16, Vec<u8>) {
    let backend = AndroidBackend::dynarmic("worker".into(), Arc::clone(mgr), String::new());
    route_backend(method, path, params, backend.as_ref())
}

fn health(access: &mut access::Context) -> (u16, Vec<u8>) {
    access.mark_health_probe();
    ok_json(
        "ok",
        json!({"status": HEALTHY, "rss_kb": read_self_rss_kb()}),
    )
}

pub fn read_self_rss_kb() -> u64 {
    if let Ok(text) = std::fs::read_to_string("/proc/self/status") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:")
                && let Some(num) = rest.split_whitespace().next()
                && let Ok(kb) = num.parse::<u64>()
            {
                return kb;
            }
        }
    }
    0
}
