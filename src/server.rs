use anyhow::{bail, Result};
use percent_encoding::percent_decode_str;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use subtle::ConstantTimeEq;

use crate::config::{EnvData, PcSignConfig, ProtocolConfig, ServerConfig, ServiceConfig};
use crate::crypto::{crypt, hex};
use crate::ios::IosSessionManager;
use crate::qsec::api;
use crate::qsec::jni_impl::SsoPacket;
use crate::session::{SessionError, SessionManager};

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
pub(crate) mod native_worker;
mod pc_sign;

#[derive(Serialize)]
struct ApiResult<T: Serialize> {
    code: i32,
    msg: String,
    data: T,
}

#[derive(Serialize)]
struct ApiInfo<'a> {
    version: &'a str,
    engine: &'a str,
    protocol: &'a ProtocolConfig,
    pid: u32,
    uptime_secs: u64,
    registered_uins: usize,
    active_vms: usize,
    total_requests: u64,
    rss_kb: u64,
}

#[derive(Serialize)]
struct SignResponse {
    token: String,
    extra: String,
    sign: String,
    o3did: String,
    #[serde(rename = "requestCallback")]
    request_callback: Vec<SsoPacket>,
}

struct HttpRequest {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
    keep_alive: bool,
}

impl HttpRequest {
    fn merged_params(&self) -> HashMap<String, String> {
        let mut params = self.query.clone();
        if self.body.is_empty() {
            return params;
        }
        let ct = self
            .headers
            .get("content-type")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();

        if ct.contains("application/json") || self.body.first() == Some(&b'{') {
            if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&self.body) {
                for (k, v) in map {
                    let s = match v {
                        Value::String(st) => st,
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        Value::Null => continue,
                        other => other.to_string(),
                    };
                    params.insert(k, s);
                }
            }
        } else if let Ok(body_str) = std::str::from_utf8(&self.body) {
            parse_form_urlencoded(body_str, &mut params);
        }
        params
    }
}

fn unicorn_engine(manager: &SessionManager) -> &'static str {
    match manager.assets.abi {
        crate::emu::elf::ArmAbi::Arm32 => "reqsign-rust-unicorn-arm32",
        crate::emu::elf::ArmAbi::Arm64 => "reqsign-rust-unicorn-arm64",
    }
}

enum InstanceKind {
    Android {
        manager: Arc<SessionManager>,
        #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
        native: Option<native_worker::Router>,
    },
    Ios {
        manager: Arc<IosSessionManager>,
        source: String,
    },
}

pub(crate) struct Instance {
    name: String,
    kind: InstanceKind,
}

impl Instance {
    pub(crate) fn unicorn(name: String, manager: Arc<SessionManager>) -> Self {
        Self {
            name,
            kind: InstanceKind::Android {
                manager,
                #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
                native: None,
            },
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    pub(crate) fn native(
        name: String,
        manager: Arc<SessionManager>,
        loader: std::path::PathBuf,
    ) -> Result<Self> {
        Ok(Self {
            name,
            kind: InstanceKind::Android {
                manager,
                native: Some(native_worker::Router::new(loader)?),
            },
        })
    }

    pub(crate) fn ios(name: String, manager: Arc<IosSessionManager>, source: String) -> Self {
        Self {
            name,
            kind: InstanceKind::Ios { manager, source },
        }
    }

    fn protocol(&self) -> &ProtocolConfig {
        match &self.kind {
            InstanceKind::Android { manager, .. } => &manager.config.qq.protocol,
            InstanceKind::Ios { manager, .. } => &manager.protocol,
        }
    }

    fn engine(&self) -> &'static str {
        match &self.kind {
            InstanceKind::Android {
                manager,
                #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
                native,
            } => {
                #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
                if native.is_some() {
                    return native_worker::ENGINE;
                }
                unicorn_engine(manager)
            }
            InstanceKind::Ios { manager, .. } => manager.engine(),
        }
    }

    fn is_registered(&self, uin: i64) -> bool {
        match &self.kind {
            InstanceKind::Android {
                manager,
                #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
                native,
            } => {
                #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
                if let Some(router) = native {
                    return router.is_registered(uin);
                }
                manager.is_registered(uin)
            }
            InstanceKind::Ios { manager, .. } => manager.is_registered(uin),
        }
    }

    fn route(
        &self,
        method: &str,
        path: &str,
        params: HashMap<String, String>,
    ) -> (u16, Vec<u8>) {
        match &self.kind {
            InstanceKind::Android {
                manager,
                #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
                native,
            } => {
                manager.inc_requests();
                #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
                if let Some(router) = native {
                    return router.route(method, path, params, manager);
                }
                route_params(method, path, &params, manager)
            }
            InstanceKind::Ios { manager, .. } => {
                manager.inc_requests();
                route_ios_params(method, path, &params, manager)
            }
        }
    }
}

pub(crate) fn run_server(
    config: &ServiceConfig,
    instances: Vec<Instance>,
    pc_sign: Option<PcSignConfig>,
) -> Result<()> {
    let fallback_key = (!config.key.is_empty()).then_some(config.key.as_str());
    let mut shared_ios: HashMap<String, (String, Arc<IosSessionManager>)> = HashMap::new();
    for inst in &instances {
        if let InstanceKind::Ios { manager, source } = &inst.kind {
            shared_ios
                .entry(manager.protocol.qua.clone())
                .or_insert_with(|| (source.clone(), Arc::clone(manager)));
        }
    }
    let pc_sign_cfg = match (pc_sign, shared_ios.is_empty()) {
        (Some(pc), _) => Some(pc),
        (None, false) => Some(PcSignConfig {
            key_env: None,
            key: None,
            backends: Vec::new(),
        }),
        (None, true) => None,
    };
    let pc_sign = pc_sign_cfg
        .map(|pc| pc_sign::PcSign::new(pc, config, &shared_ios, fallback_key))
        .transpose()?;
    if instances.is_empty() && pc_sign.is_none() {
        bail!("No QQ instances configured");
    }
    let auth_mode = if !config.key.is_empty() {
        "enabled"
    } else if pc_sign.as_ref().is_some_and(pc_sign::PcSign::has_key) {
        "pc_sign"
    } else {
        "disabled"
    };
    let server_key = config.key.clone();
    serve(&config.server, auth_mode, move |request| {
        if request.method == "POST" && request.path == "/api/sign/sec-sign" {
            let auth = request.headers.get("authorization").map(String::as_str);
            let api_key = request.headers.get("x-api-key").map(String::as_str);
            return match &pc_sign {
                Some(signer) => signer.sign(auth, api_key, &request.body),
                None => {
                    if !server_key.is_empty()
                        && !authorize_headers(auth, api_key, &server_key).unwrap_or(false)
                    {
                        return pc_sign::error(401, "Missing or invalid API key");
                    }
                    pc_sign::error(404, "PC signing is disabled")
                }
            };
        }
        if request.method == "GET" && request.path == "/api/sign/backends" {
            let auth = request.headers.get("authorization").map(String::as_str);
            let api_key = request.headers.get("x-api-key").map(String::as_str);
            return match &pc_sign {
                Some(signer) => signer.list_backends(auth, api_key),
                None => {
                    if !server_key.is_empty()
                        && !authorize_headers(auth, api_key, &server_key).unwrap_or(false)
                    {
                        return pc_sign::error(401, "Missing or invalid API key");
                    }
                    pc_sign::error(404, "PC signing is disabled")
                }
            };
        }
        route_request(request, &instances, &server_key)
    })
}

fn serve(
    config: &ServerConfig,
    auth_mode: &str,
    route: impl Fn(&HttpRequest) -> (u16, Vec<u8>) + Send + Sync + 'static,
) -> Result<()> {
    let bind_addr = format!("{}:{}", config.host, config.port);
    let listener = TcpListener::bind(&bind_addr)?;
    let num_workers = config.workers.max(4);

    println!(
        "reqsign v{} listening on http://{} (workers={}, auth={})",
        env!("CARGO_PKG_VERSION"),
        bind_addr,
        num_workers,
        auth_mode
    );

    let queue = Arc::new((Mutex::new(std::collections::VecDeque::<TcpStream>::new()), Condvar::new()));
    let route = Arc::new(route);

    for i in 0..num_workers {
        let q = Arc::clone(&queue);
        let route = Arc::clone(&route);
        std::thread::Builder::new()
            .name(format!("http-worker-{}", i))
            .spawn(move || loop {
                let stream = {
                    let (lock, cv) = &*q;
                    let mut guard = lock.lock().unwrap();
                    while guard.is_empty() {
                        guard = cv.wait(guard).unwrap();
                    }
                    guard.pop_front().unwrap()
                };
                handle_connection(stream, &*route);
            })?;
    }

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                let (lock, cv) = &*queue;
                lock.lock().unwrap().push_back(stream);
                cv.notify_one();
            }
            Err(e) => {
                eprintln!("[server] accept error: {}", e);
            }
        }
    }

    Ok(())
}

fn handle_connection(
    mut stream: TcpStream,
    route: &impl Fn(&HttpRequest) -> (u16, Vec<u8>),
) {
    let mut read_buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];

    loop {
        let req = match read_http_request(&mut stream, &mut read_buf, &mut tmp) {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(_) => {
                let _ = write_json_response(
                    &mut stream,
                    400,
                    false,
                    &ApiResult {
                        code: 1,
                        msg: "Bad HTTP request".to_string(),
                        data: Value::Null,
                    },
                );
                break;
            }
        };

        let keep_alive = req.keep_alive;
        let (status, payload) = route(&req);
        if write_raw_json_response(&mut stream, status, keep_alive, &payload).is_err() {
            break;
        }
        if !keep_alive {
            break;
        }
    }
}

fn read_http_request(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    tmp: &mut [u8; 4096],
) -> Result<Option<HttpRequest>> {
    let header_end = loop {
        if let Some(pos) = find_header_end(buf) {
            break pos;
        }
        if buf.len() > 256 * 1024 {
            bail!("HTTP header too large");
        }
        let n = match stream.read(tmp) {
            Ok(0) => return Ok(None),
            Ok(n) => n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::ConnectionReset =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        buf.extend_from_slice(&tmp[..n]);
    };

    let mut headers_arr = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Request::new(&mut headers_arr);
    let status = parsed.parse(&buf[..header_end])?;
    if !status.is_complete() {
        bail!("Incomplete HTTP header");
    }

    let method = parsed.method.unwrap_or("GET").to_string();
    let raw_target = parsed.path.unwrap_or("/").to_string();
    let version = parsed.version.unwrap_or(1);

    let mut headers = HashMap::new();
    for h in parsed.headers.iter() {
        headers.insert(
            h.name.to_ascii_lowercase(),
            String::from_utf8_lossy(h.value).trim().to_string(),
        );
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_len > 16 * 1024 * 1024 {
        bail!("Request body too large");
    }

    let total_needed = header_end + content_len;
    while buf.len() < total_needed {
        let n = stream.read(tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let body = buf[header_end..total_needed.min(buf.len())].to_vec();
    buf.drain(..total_needed.min(buf.len()));

    let keep_alive = match headers.get("connection").map(|s| s.to_ascii_lowercase()) {
        Some(v) if v.contains("close") => false,
        Some(v) if v.contains("keep-alive") => true,
        _ => version >= 1,
    };

    let (path, query) = split_target(&raw_target);

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
        keep_alive,
    }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

fn split_target(target: &str) -> (String, HashMap<String, String>) {
    let mut query = HashMap::new();
    if let Some((p, q)) = target.split_once('?') {
        parse_form_urlencoded(q, &mut query);
        (p.to_string(), query)
    } else {
        (target.to_string(), query)
    }
}

fn parse_form_urlencoded(s: &str, out: &mut HashMap<String, String>) {
    for pair in s.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let kd = percent_decode_str(&k.replace('+', " "))
            .decode_utf8_lossy()
            .into_owned();
        let vd = percent_decode_str(&v.replace('+', " "))
            .decode_utf8_lossy()
            .into_owned();
        out.insert(kd, vd);
    }
}

fn write_json_response<T: Serialize>(
    stream: &mut TcpStream,
    status: u16,
    keep_alive: bool,
    body: &T,
) -> Result<()> {
    let json_bytes = serde_json::to_vec(body)?;
    write_raw_json_response(stream, status, keep_alive, &json_bytes)
}

fn write_raw_json_response(
    stream: &mut TcpStream,
    status: u16,
    keep_alive: bool,
    json_bytes: &[u8],
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Internal Server Error",
    };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let auth_header = if status == 401 {
        "WWW-Authenticate: Bearer\r\n"
    } else {
        ""
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: {}\r\n{auth_header}\r\n",
        status,
        reason,
        json_bytes.len(),
        conn
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(json_bytes)?;
    stream.flush()?;
    Ok(())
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

fn req_param<'a>(params: &'a HashMap<String, String>, key: &str) -> Result<&'a str, (i32, String)> {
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

fn route_request(req: &HttpRequest, instances: &[Instance], server_key: &str) -> (u16, Vec<u8>) {
    let method = req.method.as_str();
    let mut params = req.merged_params();
    let selector = params.remove("instance");
    let target = req.path.strip_prefix("/instances/").filter(|p| !p.is_empty());
    let (prefix, path) = if let Some(target) = target {
        let (name, path) = target.split_at(target.find('/').unwrap_or(target.len()));
        (Some(name), if path.is_empty() { "/" } else { path })
    } else {
        (None, req.path.as_str())
    };

    let is_public_health =
        prefix.is_none() && selector.is_none() && matches!((method, path), ("GET", "/health" | "/ping"));
    if !server_key.is_empty() && !is_public_health && !is_request_authorized(req, &params, server_key)
    {
        return unauthorized_api_json();
    }

    if let Some(name) = prefix.or(selector.as_deref()) {
        if selector.as_deref().is_some_and(|value| value != name) {
            return err_json(1, "Conflicting instance selectors.", Value::Null);
        }
        return match instances.iter().find(|instance| instance.name == name) {
            Some(instance) => instance.route(method, path, params),
            None => (
                404,
                err_json(404, format!("Unknown QQ instance {name:?}."), Value::Null).1,
            ),
        };
    }

    if matches!((method, path), ("GET", "/instances" | "/instances/")) {
        let listing: Vec<_> = instances
            .iter()
            .map(|instance| {
                json!({
                    "name": instance.name,
                    "path": format!("/instances/{}/", instance.name),
                    "engine": instance.engine(),
                    "protocol": instance.protocol(),
                })
            })
            .collect();
        return ok_json(
            "success",
            json!({ "default": instances.first().map(|instance| &instance.name), "instances": listing }),
        );
    }
    let Some(default_instance) = instances.first() else {
        return match (method, path) {
            ("GET", "/health" | "/ping") => health(),
            _ => (
                404,
                err_json(404, format!("Route not found: {method} {path}"), Value::Null).1,
            ),
        };
    };
    if (method, path) == ("GET", "/ver") && instances.len() > 1 {
        let mut versions: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for instance in instances {
            let protocol = instance.protocol();
            let entries = versions.entry(&protocol.package_name).or_default();
            if !entries.contains(&protocol.version.as_str()) {
                entries.push(&protocol.version);
            }
        }
        return ok_json("success", versions);
    }

    let selected = if instances.len() == 1 || matches!(path, "/" | "/health" | "/ping" | "/ver") {
        Ok(default_instance)
    } else {
        select_instance(instances, path, &params)
    };
    match selected {
        Ok(instance) => instance.route(method, path, params),
        Err(message) => err_json(1, message, Value::Null),
    }
}

fn select_instance<'a>(
    instances: &'a [Instance],
    path: &str,
    params: &HashMap<String, String>,
) -> Result<&'a Instance, &'static str> {
    const AMBIGUOUS: &str = "Multiple QQ instances match. Specify an instance.";
    let field = |key| {
        params
            .get(key)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    };
    // Energy can use "version" as the SDK version and "code" as a receipt key.
    let uses_protocol_fields = matches!(path, "/register" | "/sign");
    let hints = [
        field("qua"),
        field("ver"),
        uses_protocol_fields.then(|| field("version")).flatten(),
        uses_protocol_fields.then(|| field("code")).flatten(),
    ];
    if hints.iter().any(Option::is_some) {
        let mut matches = instances.iter().filter(|instance| {
            let protocol = instance.protocol();
            hints
                .iter()
                .zip([&protocol.qua, &protocol.version, &protocol.version, &protocol.code])
                .all(|(hint, expected)| hint.is_none_or(|value| value == expected))
        });
        let found = matches
            .next()
            .ok_or("No QQ instance matches the supplied protocol metadata.")?;
        return if matches.next().is_some() {
            Err(AMBIGUOUS)
        } else {
            Ok(found)
        };
    }

    if let Some(uin) = field("uin").and_then(|value| value.parse().ok()) {
        let mut owners = instances.iter().filter(|instance| instance.is_registered(uin));
        if let Some(owner) = owners.next() {
            return if owners.next().is_some() {
                Err(AMBIGUOUS)
            } else {
                Ok(owner)
            };
        }
    }
    Ok(&instances[0])
}

fn server_info(mgr: &SessionManager, engine: &str, registered: usize, active: usize) -> (u16, Vec<u8>) {
    let info = ApiInfo {
        version: env!("CARGO_PKG_VERSION"),
        engine,
        protocol: &mgr.config.qq.protocol,
        pid: std::process::id(),
        uptime_secs: mgr.start_time.elapsed().as_secs(),
        registered_uins: registered,
        active_vms: active,
        total_requests: mgr.total_requests.load(std::sync::atomic::Ordering::Relaxed),
        rss_kb: read_self_rss_kb(),
    };
    ok_json("IAA 云天明 章北海", info)
}

fn route_params(method: &str, path: &str, params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    match (method, path) {
        ("GET", "/") => server_info(
            mgr,
            unicorn_engine(mgr),
            mgr.registered_count(),
            mgr.active_vm_count(),
        ),
        ("GET", "/health" | "/ping") => health(),
        ("GET", "/ver") => {
            let protocol = &mgr.config.qq.protocol;
            ok_json("success", HashMap::from([(&protocol.package_name, [&protocol.version])]))
        }
        ("GET" | "POST", "/register") => handle_register(params, mgr),
        ("GET" | "POST", "/destroy") => handle_destroy(params, mgr),
        ("GET" | "POST", "/sign") => handle_sign(params, mgr),
        ("GET" | "POST", "/energy") => handle_energy(params, mgr),
        ("GET" | "POST", "/custom_energy") => handle_custom_energy(params, mgr),
        ("GET" | "POST", "/get_byte") => handle_get_byte(params, mgr),
        ("GET" | "POST", "/submit") => handle_submit(params, mgr),
        ("GET" | "POST", "/request_token") => handle_request_token(params, mgr),
        ("GET", "/friend_sign") => handle_friend_sign(params, mgr),
        ("GET", "/group_sign") => handle_group_sign(params, mgr),
        // QQ 9.x extended endpoints
        ("GET", "/cmd_whitelist") => handle_cmd_whitelist(params, mgr),
        ("GET", "/est") => handle_est(params, mgr),
        ("GET" | "POST", "/lite_sign") => handle_lite_sign(params, mgr),
        ("GET" | "POST", "/attach") => handle_attach(params, mgr),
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

fn health() -> (u16, Vec<u8>) {
    ok_json("ok", json!({"status": "healthy", "rss_kb": read_self_rss_kb()}))
}

fn map_session_err(e: SessionError) -> (u16, Vec<u8>) {
    err_json(1, e.to_string(), Value::Null)
}

fn handle_register(params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin").and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into()))) {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let android_id = match req_param(params, "android_id").or_else(|_| req_param(params, "androidId")) {
        Ok(v) => v.to_string(),
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let guid = match req_param(params, "guid") {
        Ok(v) => v.to_lowercase(),
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let qimei36 = request_qimei36(params).to_lowercase();

    let mut env = EnvData::from_config(
        &mgr.config,
        uin,
        android_id,
        guid,
        qimei36,
        params.get("qua").cloned(),
        params.get("version").cloned(),
        params.get("code").cloned(),
    );
    if let Some(o3did) = params.get("o3did") {
        env.o3did = o3did.clone();
    }

    match mgr.register(env) {
        Ok(true) => ok_json(
            "The QQ has already loaded an instance, so this time it is deleting the existing instance and creating a new one.",
            "",
        ),
        Ok(false) => ok_json("Instance loaded successfully.", ""),
        Err(e) => map_session_err(e),
    }
}

fn handle_destroy(params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin").and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into()))) {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    if mgr.close(uin) {
        ok_json("Instance destroyed successfully.", "")
    } else {
        err_json(1, "Instance does not exist.", Value::Null)
    }
}

fn handle_sign(params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    let uin_str = match req_param(params, "uin") {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let uin: i64 = match uin_str.parse() {
        Ok(v) => v,
        Err(_) => return err_json(-1, "invalid uin", Value::Null),
    };
    let cmd = match req_param(params, "cmd") {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let seq: i32 = match req_param(params, "seq").and_then(|s| s.parse().map_err(|_| (-1, "invalid seq".into()))) {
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
    let buffer = match hex::decode(buf_hex) {
        Ok(b) => b,
        Err(e) => return err_json(-1, format!("invalid buffer hex: {}", e), Value::Null),
    };
    let qua = params
        .get("qua")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| mgr.config.qq.protocol.qua.clone());
    let qimei36 = request_qimei36(params);
    let android_id = params
        .get("android_id")
        .or_else(|| params.get("androidId"))
        .map(|s| s.as_str())
        .unwrap_or("");
    let guid = params.get("guid").map(|s| s.as_str()).unwrap_or("");

    let mut guard = match mgr.borrow_or_auto_register(uin, android_id, guid, qimei36, Some(qua.clone())) {
        Ok(g) => g,
        Err(e) => return map_session_err(e),
    };

    let vm = guard.vm_mut();
    vm.set_qimei36(qimei36);

    match api::get_sign(vm, &qua, cmd, &buffer, seq, uin_str) {
        Ok(res) => {
            let o3did = vm.o3did();
            let callbacks = vm.drain_packets();
            ok_json(
                "success",
                SignResponse {
                    token: hex::encode_lower(&res.token),
                    extra: hex::encode_lower(&res.extra),
                    sign: hex::encode_lower(&res.sign),
                    o3did,
                    request_callback: callbacks,
                },
            )
        }
        Err(e) => err_json(-1, format!("sign failed: {}", e), Value::Null),
    }
}

fn build_energy_salt(
    params: &HashMap<String, String>,
    uin: i64,
    data: &str,
    guid_override: Option<&str>,
) -> Result<Vec<u8>, (i32, String)> {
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

    let mut salt = Vec::with_capacity(64);
    match mode {
        "v1" => {
            let version = req_param(params, "version")?;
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
            let version = req_param(params, "version")?;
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
            let version = req_param(params, "version")?;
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

fn handle_energy(params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin").and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into()))) {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let data = match req_param(params, "data") {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let android_id = params.get("android_id").map(|s| s.as_str()).unwrap_or("");
    let guid = params.get("guid").map(|s| s.as_str()).unwrap_or("");

    let salt = match build_energy_salt(params, uin, data, None) {
        Ok(s) => s,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };

    let qimei36 = request_qimei36(params);
    let mut guard = match mgr.borrow_or_auto_register(uin, android_id, guid, qimei36, None) {
        Ok(g) => g,
        Err(e) => return map_session_err(e),
    };

    match api::dandelion_energy(guard.vm_mut(), data, &salt) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => err_json(-1, format!("energy failed: {}", e), Value::Null),
    }
}

fn handle_custom_energy(params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin").and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into()))) {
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
    let android_id = params.get("android_id").map(|s| s.as_str()).unwrap_or("");
    let guid = params.get("guid").map(|s| s.as_str()).unwrap_or("");

    let qimei36 = request_qimei36(params);
    let mut guard = match mgr.borrow_or_auto_register(uin, android_id, guid, qimei36, None) {
        Ok(g) => g,
        Err(e) => return map_session_err(e),
    };

    match api::dandelion_energy(guard.vm_mut(), data, &salt) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => err_json(-1, format!("custom_energy failed: {}", e), Value::Null),
    }
}

fn handle_get_byte(params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin").and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into()))) {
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
    let android_id = params.get("android_id").map(|s| s.as_str()).unwrap_or("");
    let salt = match build_energy_salt(params, uin, data, Some(guid)) {
        Ok(s) => s,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };

    let mut guard = match mgr.borrow_or_auto_register(uin, android_id, guid, "", None) {
        Ok(g) => g,
        Err(e) => return map_session_err(e),
    };

    let vm = guard.vm_mut();
    let _ = api::qsec_get_est(vm);
    match api::bytedata_get_byte(vm, &uin.to_string(), data, &salt, guid) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => err_json(-1, format!("get_byte failed: {}", e), Value::Null),
    }
}

fn handle_submit(params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin").and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into()))) {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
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
    // An SSO reply can have a zero-byte body.
    let Some(buf_hex) = params.get("buffer") else {
        return err_json(-1, "lack of buffer", Value::Null);
    };
    let buffer = match hex::decode(buf_hex) {
        Ok(b) => b,
        Err(e) => return err_json(-1, format!("invalid buffer: {}", e), Value::Null),
    };

    let mut guard = match mgr.borrow(uin) {
        Ok(g) => g,
        Err(e) => return map_session_err(e),
    };

    let vm = guard.vm_mut();
    match api::channel_on_native_receive(vm, cmd, &buffer, callback_id) {
        Ok(()) => ok_json("submit success", vm.drain_packets()),
        Err(e) => err_json(-1, format!("submit failed: {}", e), Value::Null),
    }
}

fn handle_request_token(params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin").and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into()))) {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let mut guard = match mgr.borrow(uin) {
        Ok(g) => g,
        Err(e) => return map_session_err(e),
    };

    let vm = guard.vm_mut();
    match api::request_token(vm) {
        Ok(()) => {
            let packets = vm.drain_packets();
            ok_json("submit success", packets)
        }
        Err(e) => err_json(-1, format!("request_token failed: {}", e), Value::Null),
    }
}

fn handle_friend_sign(params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin").and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into()))) {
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
    let android_id = params.get("android_id").map(|s| s.as_str()).unwrap_or("");
    let guid = params.get("guid").map(|s| s.as_str()).unwrap_or("");

    let mut guard = match mgr.borrow_or_auto_register(uin, android_id, guid, "", None) {
        Ok(g) => g,
        Err(e) => return map_session_err(e),
    };

    let mut payload = Vec::with_capacity(20);
    payload.extend_from_slice(&uin.to_be_bytes());
    payload.extend_from_slice(&add_uin.to_be_bytes());
    payload.extend_from_slice(&source.to_be_bytes());

    match api::dandelion_energy(guard.vm_mut(), "add_friend", &payload) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => err_json(-1, format!("friend_sign failed: {}", e), Value::Null),
    }
}

fn handle_group_sign(params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin").and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into()))) {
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
    let sub_source: i32 = match req_param(params, "sub_source")
        .and_then(|s| s.parse().map_err(|_| (-1, "invalid sub_source".into())))
    {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let android_id = params.get("android_id").map(|s| s.as_str()).unwrap_or("");
    let guid = params.get("guid").map(|s| s.as_str()).unwrap_or("");

    let mut guard = match mgr.borrow_or_auto_register(uin, android_id, guid, "", None) {
        Ok(g) => g,
        Err(e) => return map_session_err(e),
    };

    let mut payload = Vec::with_capacity(24);
    payload.extend_from_slice(&uin.to_be_bytes());
    payload.extend_from_slice(&group_uin.to_be_bytes());
    payload.extend_from_slice(&source.to_be_bytes());
    payload.extend_from_slice(&sub_source.to_be_bytes());

    match api::dandelion_energy(guard.vm_mut(), "add_group", &payload) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => err_json(-1, format!("group_sign failed: {}", e), Value::Null),
    }
}

fn handle_cmd_whitelist(params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    if let Some(uin_s) = params.get("uin") {
        if let Ok(uin) = uin_s.parse::<i64>() {
            if let Ok(mut guard) = mgr.borrow(uin) {
                let list = api::get_cmd_whitelist(guard.vm_mut());
                return ok_json("success", json!({ "list": list }));
            }
        }
    }
    ok_json("success", json!({ "list": mgr.config.qq.protocol.cmd_whitelist }))
}

fn handle_est(params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin").and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into()))) {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let android_id = params.get("android_id").map(|s| s.as_str()).unwrap_or("");
    let guid = params.get("guid").map(|s| s.as_str()).unwrap_or("");
    let mut guard = match mgr.borrow_or_auto_register(uin, android_id, guid, "", None) {
        Ok(g) => g,
        Err(e) => return map_session_err(e),
    };
    match api::qsec_get_est(guard.vm_mut()) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => err_json(-1, format!("est failed: {}", e), Value::Null),
    }
}

fn handle_lite_sign(params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    let uin: i64 = match req_param(params, "uin").and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into()))) {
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
    let android_id = params.get("android_id").map(|s| s.as_str()).unwrap_or("");
    let guid = params.get("guid").map(|s| s.as_str()).unwrap_or("");
    let mut guard = match mgr.borrow_or_auto_register(uin, android_id, guid, "", None) {
        Ok(g) => g,
        Err(e) => return map_session_err(e),
    };
    match api::qsec_get_lite_sign(guard.vm_mut(), cmd, &buffer) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => err_json(-1, format!("lite_sign failed: {}", e), Value::Null),
    }
}

fn handle_attach(params: &HashMap<String, String>, mgr: &SessionManager) -> (u16, Vec<u8>) {
    let uin_str = match req_param(params, "uin") {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let uin: i64 = match uin_str.parse() {
        Ok(v) => v,
        Err(_) => return err_json(-1, "invalid uin", Value::Null),
    };
    let cmd = match req_param(params, "cmd") {
        Ok(v) => v,
        Err((c, m)) => return err_json(c, m, Value::Null),
    };
    let sub_cmd = params.get("sub_cmd").map(|s| s.as_str()).unwrap_or("");
    let android_id = params.get("android_id").map(|s| s.as_str()).unwrap_or("");
    let guid = params.get("guid").map(|s| s.as_str()).unwrap_or("");
    let mut guard = match mgr.borrow_or_auto_register(uin, android_id, guid, "", None) {
        Ok(g) => g,
        Err(e) => return map_session_err(e),
    };
    match api::qsec_get_fekit_attach(guard.vm_mut(), uin_str, cmd, sub_cmd) {
        Ok(out) => ok_json("success", hex::encode_lower(&out)),
        Err(e) => err_json(-1, format!("attach failed: {}", e), Value::Null),
    }
}

fn route_ios_params(
    method: &str,
    path: &str,
    params: &HashMap<String, String>,
    mgr: &IosSessionManager,
) -> (u16, Vec<u8>) {
    match (method, path) {
        ("GET", "/") => {
            let info = ApiInfo {
                version: env!("CARGO_PKG_VERSION"),
                engine: mgr.engine(),
                protocol: &mgr.protocol,
                pid: std::process::id(),
                uptime_secs: mgr.start_time.elapsed().as_secs(),
                registered_uins: mgr.registered_count(),
                active_vms: 1,
                total_requests: mgr
                    .total_requests
                    .load(std::sync::atomic::Ordering::Relaxed),
                rss_kb: read_self_rss_kb(),
            };
            ok_json("IAA 云天明 章北海", info)
        }
        ("GET", "/health" | "/ping") => health(),
        ("GET", "/ver") => ok_json(
            "success",
            HashMap::from([(&mgr.protocol.package_name, [&mgr.protocol.version])]),
        ),
        ("GET" | "POST", "/register") => {
            let uin: i64 = match req_param(params, "uin")
                .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
            {
                Ok(v) => v,
                Err((c, m)) => return err_json(c, m, Value::Null),
            };
            let guid = params
                .get("guid")
                .map(|s| s.to_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("{:032x}", uin as u64));
            let q36 = request_qimei36(params).to_lowercase();
            let qua = params.get("qua").cloned();
            match mgr.register(uin, guid, q36, qua) {
                Ok(true) => ok_json(
                    "The QQ has already loaded an instance, so this time it is deleting the existing instance and creating a new one.",
                    "",
                ),
                Ok(false) => ok_json("Instance loaded successfully.", ""),
                Err(e) => err_json(1, e.to_string(), Value::Null),
            }
        }
        ("GET" | "POST", "/destroy") => {
            let uin: i64 = match req_param(params, "uin")
                .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
            {
                Ok(v) => v,
                Err((c, m)) => return err_json(c, m, Value::Null),
            };
            if mgr.close(uin) {
                ok_json("Instance destroyed successfully.", "")
            } else {
                err_json(1, "Instance does not exist.", Value::Null)
            }
        }
        ("GET" | "POST", "/sign") => {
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
            let seq: i32 = match req_param(params, "seq")
                .and_then(|s| s.parse().map_err(|_| (-1, "invalid seq".into())))
            {
                Ok(v) => v,
                Err((c, m)) => return err_json(c, m, Value::Null),
            };
            let buffer_param = params.get("buffer");
            let Some(buf_hex) = buffer_param
                .filter(|value| !value.is_empty())
                .or_else(|| params.get("src"))
                .or(buffer_param)
            else {
                return err_json(-1, "lack of src", Value::Null);
            };
            let buffer = match hex::decode(buf_hex) {
                Ok(b) => b,
                Err(e) => return err_json(-1, format!("invalid buffer hex: {}", e), Value::Null),
            };
            let guid = params.get("guid").map(String::as_str).unwrap_or("");
            let q36 = request_qimei36(params);
            let qua = params.get("qua").map(String::as_str);
            match mgr.sign(uin, cmd, &buffer, seq, guid, q36, qua) {
                Ok(res) => ok_json(
                    "success",
                    SignResponse {
                        token: hex::encode_lower(&res.token),
                        extra: hex::encode_lower(&res.extra),
                        sign: hex::encode_lower(&res.sign),
                        o3did: String::new(),
                        request_callback: res.callbacks,
                    },
                ),
                Err(e) => err_json(-1, format!("ios sign failed: {}", e), Value::Null),
            }
        }
        ("GET" | "POST", "/submit") => {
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
            let buf_hex = match req_param(params, "buffer").or_else(|_| req_param(params, "src")) {
                Ok(v) => v,
                Err((c, m)) => return err_json(c, m, Value::Null),
            };
            let buffer = match hex::decode(buf_hex) {
                Ok(b) => b,
                Err(e) => return err_json(-1, format!("invalid buffer hex: {}", e), Value::Null),
            };
            match mgr.submit(cmd, &buffer, callback_id) {
                Ok(callbacks) => ok_json("submit", json!({ "requestCallback": callbacks })),
                Err(e) => err_json(-1, format!("ios submit failed: {}", e), Value::Null),
            }
        }
        ("GET" | "POST", "/request_token") => {
            let uin: i64 = match req_param(params, "uin")
                .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
            {
                Ok(v) => v,
                Err((c, m)) => return err_json(c, m, Value::Null),
            };
            let guid = params.get("guid").map(String::as_str).unwrap_or("");
            let q36 = request_qimei36(params);
            match mgr.request_token(uin, guid, q36) {
                Ok(callbacks) => ok_json("submit", callbacks),
                Err(e) => err_json(-1, format!("ios request_token failed: {}", e), Value::Null),
            }
        }
        ("GET", "/cmd_whitelist") => match mgr.cmd_whitelist() {
            Ok(list) => ok_json("success", json!({ "list": list })),
            Err(e) => err_json(-1, format!("ios cmd_whitelist failed: {}", e), Value::Null),
        },
        ("GET", "/est") => {
            let uin: i64 = match req_param(params, "uin")
                .and_then(|s| s.parse().map_err(|_| (-1, "invalid uin".into())))
            {
                Ok(v) => v,
                Err((c, m)) => return err_json(c, m, Value::Null),
            };
            let guid = params.get("guid").map(String::as_str).unwrap_or("");
            let q36 = request_qimei36(params);
            match mgr.est(uin, guid, q36) {
                Ok(out) => ok_json("success", hex::encode_lower(&out)),
                Err(e) => err_json(-1, format!("ios est failed: {}", e), Value::Null),
            }
        }
        ("GET" | "POST", "/lite_sign") => {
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
            let guid = params.get("guid").map(String::as_str).unwrap_or("");
            let q36 = request_qimei36(params);
            match mgr.lite_sign(uin, cmd, &buffer, guid, q36) {
                Ok(out) => ok_json("success", hex::encode_lower(&out)),
                Err(e) => err_json(-1, format!("ios lite_sign failed: {}", e), Value::Null),
            }
        }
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

pub fn read_self_rss_kb() -> u64 {
    if let Ok(text) = std::fs::read_to_string("/proc/self/status") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(num) = rest.split_whitespace().next() {
                    if let Ok(kb) = num.parse::<u64>() {
                        return kb;
                    }
                }
            }
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_req(
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> HttpRequest {
        let (path, query) = split_target(target);
        let headers = headers
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), (*v).to_string()))
            .collect();
        HttpRequest {
            method: method.to_string(),
            path,
            query,
            headers,
            body: body.to_vec(),
            keep_alive: false,
        }
    }

    #[test]
    fn request_auth_checks_headers_params_and_precedence() {
        let secret = "my-secret-token";

        // Disabled when server key is empty
        let plain = make_req("GET", "/instances", &[], b"");
        assert!(is_request_authorized(&plain, &plain.merged_params(), ""));

        // Missing credentials rejected
        assert!(!is_request_authorized(&plain, &plain.merged_params(), secret));

        // Authorization: Bearer (case-insensitive scheme, extra spaces)
        let bearer = make_req(
            "GET",
            "/instances",
            &[("Authorization", "Bearer my-secret-token")],
            b"",
        );
        assert!(is_request_authorized(&bearer, &bearer.merged_params(), secret));

        let bearer_ci = make_req(
            "GET",
            "/instances",
            &[("Authorization", "bearer   my-secret-token")],
            b"",
        );
        assert!(is_request_authorized(
            &bearer_ci,
            &bearer_ci.merged_params(),
            secret
        ));

        // X-API-Key
        let api_key = make_req(
            "GET",
            "/instances",
            &[("X-API-Key", "my-secret-token")],
            b"",
        );
        assert!(is_request_authorized(
            &api_key,
            &api_key.merged_params(),
            secret
        ));

        // Query, form, and JSON key parameters
        let query_req = make_req("GET", "/sign?key=my-secret-token", &[], b"");
        assert!(is_request_authorized(
            &query_req,
            &query_req.merged_params(),
            secret
        ));

        let form_req = make_req(
            "POST",
            "/register",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            b"uin=10001&key=my-secret-token",
        );
        assert!(is_request_authorized(
            &form_req,
            &form_req.merged_params(),
            secret
        ));

        let json_req = make_req(
            "POST",
            "/sign",
            &[("Content-Type", "application/json")],
            br#"{"uin":10001,"key":"my-secret-token"}"#,
        );
        assert!(is_request_authorized(
            &json_req,
            &json_req.merged_params(),
            secret
        ));

        // Strict precedence: wrong Authorization must not fall back to valid X-API-Key or param
        let bad_bearer = make_req(
            "GET",
            "/instances?key=my-secret-token",
            &[
                ("Authorization", "Bearer wrong"),
                ("X-API-Key", "my-secret-token"),
            ],
            b"",
        );
        assert!(!is_request_authorized(
            &bad_bearer,
            &bad_bearer.merged_params(),
            secret
        ));

        let bad_scheme = make_req(
            "GET",
            "/instances?key=my-secret-token",
            &[("Authorization", "Basic bXktc2VjcmV0")],
            b"",
        );
        assert!(!is_request_authorized(
            &bad_scheme,
            &bad_scheme.merged_params(),
            secret
        ));

        // Wrong X-API-Key must not fall back to valid param
        let bad_api_key = make_req(
            "GET",
            "/instances?key=my-secret-token",
            &[("X-API-Key", "wrong")],
            b"",
        );
        assert!(!is_request_authorized(
            &bad_api_key,
            &bad_api_key.merged_params(),
            secret
        ));
    }

    #[test]
    fn route_request_enforces_auth_except_top_level_health() {
        let secret = "top-secret";

        // Public health endpoints remain accessible without a key
        for path in ["/health", "/ping"] {
            let req = make_req("GET", path, &[], b"");
            let (status, _) = route_request(&req, &[], secret);
            assert_eq!(status, 200, "GET {path} should bypass auth");
        }

        // Instance-scoped or protected routes require auth
        for (method, target) in [
            ("GET", "/"),
            ("GET", "/ver"),
            ("GET", "/instances"),
            ("GET", "/instances/foo/health"),
            ("GET", "/health?instance=foo"),
            ("POST", "/sign"),
            ("POST", "/register"),
            ("POST", "/destroy"),
        ] {
            let req = make_req(method, target, &[], b"");
            let (status, body) = route_request(&req, &[], secret);
            assert_eq!(status, 401, "{method} {target} should require auth");
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["code"], 401);
        }

        // Valid credentials allow access to /instances
        for req in [
            make_req("GET", "/instances", &[("Authorization", "Bearer top-secret")], b""),
            make_req("GET", "/instances", &[("X-API-Key", "top-secret")], b""),
            make_req("GET", "/instances?key=top-secret", &[], b""),
        ] {
            let (status, body) = route_request(&req, &[], secret);
            assert_eq!(status, 200);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["code"], 0);
        }
    }
}
