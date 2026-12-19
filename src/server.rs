use anyhow::{Context, Result, bail};
use mio::{Events, Interest, Poll, Token, Waker};
use percent_encoding::percent_decode_str;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

use crate::backend::android::AndroidBackend;
use crate::backend::{BackendError, BackendRegistry, RegisterInput, SignBackend, SignInput};
use crate::config::{AccountPolicy, ProtocolConfig, ServerConfig, ServiceConfig};
use crate::crypto::{crypt, hex};
use crate::qsec::jni_impl::SsoPacket;
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
use crate::session::SessionManager;

mod access;
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
pub(crate) mod native_worker;
mod sign_v2;

const MAX_HTTP_HEADER_BYTES: usize = 256 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_IDLE_BUFFER_CAPACITY: usize = 8192;
const HEALTHY: &str = "healthy";
const HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(30);
const LISTENER_TOKEN: Token = Token(0);
const WORK_COMPLETED_TOKEN: Token = Token(1);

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
    fn merged_params(&self) -> std::result::Result<HashMap<String, String>, &'static str> {
        let mut params = self.query.clone();
        if self.body.is_empty() {
            return Ok(params);
        }
        let media_type = self
            .headers
            .get("content-type")
            .and_then(|value| value.split(';').next())
            .unwrap_or_default()
            .trim();
        let looks_like_json = self.body.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{');
        if media_type.eq_ignore_ascii_case("application/json") || looks_like_json {
            let map: serde_json::Map<String, Value> =
                serde_json::from_slice(&self.body).map_err(|_| "Invalid JSON request body")?;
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
        } else {
            let body_str =
                std::str::from_utf8(&self.body).map_err(|_| "Invalid UTF-8 request body")?;
            parse_form_urlencoded(body_str, &mut params);
        }
        Ok(params)
    }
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

fn serve(
    config: &ServerConfig,
    auth_mode: &str,
    backend_count: usize,
    route: impl Fn(&HttpRequest, &mut access::Context) -> (u16, Vec<u8>) + Send + Sync + 'static,
) -> Result<()> {
    let bind_addr = if config.host.contains(':') && !config.host.starts_with('[') {
        format!("[{}]:{}", config.host, config.port)
    } else {
        format!("{}:{}", config.host, config.port)
    };
    let listener = TcpListener::bind(&bind_addr)
        .with_context(|| format!("Bind HTTP listener to {bind_addr}"))?;
    let num_workers = config.workers.max(4);

    log::info!(target: "server",
        "reqsign v{} listening on http://{} (workers={}, backends={}, auth={})",
        env!("CARGO_PKG_VERSION"),
        listener.local_addr()?,
        num_workers,
        backend_count,
        auth_mode,
    );

    listener.set_nonblocking(true)?;
    let mut listener = mio::net::TcpListener::from_std(listener);
    let mut poll = Poll::new()?;
    poll.registry()
        .register(&mut listener, LISTENER_TOKEN, Interest::READABLE)?;
    let wake = Arc::new(Waker::new(poll.registry(), WORK_COMPLETED_TOKEN)?);
    let (return_to_poll, completed) = mpsc::channel();
    let queue = Arc::new(RequestQueue::default());
    let route = Arc::new(route);

    for i in 0..num_workers {
        let queue = Arc::clone(&queue);
        let route = Arc::clone(&route);
        let return_to_poll = return_to_poll.clone();
        let wake = Arc::clone(&wake);
        std::thread::Builder::new()
            .name(format!("http-worker-{}", i))
            .spawn(move || {
                let mut tmp = [0; 4096];
                loop {
                    let mut connection = queue.next();
                    if handle_request(&mut connection, &mut tmp, &*route)
                        && (return_to_poll.send(connection).is_err() || wake.wake().is_err())
                    {
                        break;
                    }
                }
            })?;
    }

    let mut idle = IdleConnections {
        sockets: HashMap::new(),
        next_token: 2,
    };
    let mut events = Events::with_capacity(1024);
    let mut last_expiry = Instant::now();
    loop {
        match poll.poll(&mut events, Some(Duration::from_secs(1))) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
        for event in &events {
            match event.token() {
                LISTENER_TOKEN => loop {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            let stream = TcpStream::from(stream);
                            let _ = stream.set_nodelay(true);
                            let _ = stream.set_write_timeout(Some(HTTP_IDLE_TIMEOUT));
                            idle.park(
                                poll.registry(),
                                Connection {
                                    stream,
                                    buffer: Vec::new(),
                                    peer,
                                    queued_at: Instant::now(),
                                },
                            );
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) => {
                            log::warn!(target: "server", "Accept failed: {err}");
                            break;
                        }
                    }
                },
                WORK_COMPLETED_TOKEN => {
                    for connection in completed.try_iter() {
                        if connection.buffer.is_empty() {
                            idle.park(poll.registry(), connection);
                        } else {
                            queue.push(connection);
                        }
                    }
                }
                token => {
                    if let Some(connection) = idle.ready(poll.registry(), token) {
                        queue.push(connection);
                    }
                }
            }
        }
        if last_expiry.elapsed() >= Duration::from_secs(1) {
            idle.expire(poll.registry());
            last_expiry = Instant::now();
        }
    }
}

struct Connection {
    stream: TcpStream,
    buffer: Vec<u8>,
    peer: SocketAddr,
    queued_at: Instant,
}

struct RequestReader<'a> {
    stream: &'a TcpStream,
    deadline: Instant,
}

impl Read for RequestReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP request read deadline exceeded",
            ));
        }
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.read(buf)
    }
}

#[derive(Default)]
struct RequestQueue {
    connections: Mutex<VecDeque<Connection>>,
    available: Condvar,
}

impl RequestQueue {
    fn next(&self) -> Connection {
        let mut pending = self.connections.lock().unwrap();
        loop {
            if let Some(connection) = pending.pop_front() {
                return connection;
            }
            pending = self.available.wait(pending).unwrap();
        }
    }

    fn push(&self, mut connection: Connection) {
        connection.queued_at = Instant::now();
        self.connections.lock().unwrap().push_back(connection);
        self.available.notify_one();
    }
}

struct IdleSocket {
    stream: mio::net::TcpStream,
    buffer: Vec<u8>,
    parked: Instant,
    peer: SocketAddr,
}

struct IdleConnections {
    sockets: HashMap<Token, IdleSocket>,
    next_token: usize,
}

impl IdleConnections {
    fn park(&mut self, registry: &mio::Registry, mut connection: Connection) {
        if connection.stream.set_nonblocking(true).is_err() {
            return;
        }
        connection.buffer.shrink_to(MAX_IDLE_BUFFER_CAPACITY);
        let mut stream = mio::net::TcpStream::from_std(connection.stream);
        let token = Token(self.next_token);
        self.next_token += 1;
        if registry
            .register(&mut stream, token, Interest::READABLE)
            .is_ok()
        {
            self.sockets.insert(
                token,
                IdleSocket {
                    stream,
                    buffer: connection.buffer,
                    parked: Instant::now(),
                    peer: connection.peer,
                },
            );
        }
    }

    fn ready(&mut self, registry: &mio::Registry, token: Token) -> Option<Connection> {
        let mut socket = self.sockets.remove(&token)?;
        registry.deregister(&mut socket.stream).ok()?;
        let stream = TcpStream::from(socket.stream);
        stream.set_nonblocking(false).ok()?;
        Some(Connection {
            stream,
            buffer: socket.buffer,
            peer: socket.peer,
            queued_at: Instant::now(),
        })
    }

    fn expire(&mut self, registry: &mio::Registry) {
        self.sockets.retain(|_, socket| {
            if socket.parked.elapsed() < HTTP_IDLE_TIMEOUT {
                return true;
            }
            let _ = registry.deregister(&mut socket.stream);
            false
        });
    }
}

fn handle_request(
    connection: &mut Connection,
    tmp: &mut [u8; 4096],
    route: &impl Fn(&HttpRequest, &mut access::Context) -> (u16, Vec<u8>),
) -> bool {
    let mut request_log = access::RequestLog::new(connection.peer, connection.queued_at);
    let stream = &mut connection.stream;
    let mut reader = RequestReader {
        stream,
        deadline: Instant::now() + HTTP_REQUEST_READ_TIMEOUT,
    };
    let req = match read_http_request(&mut reader, &mut connection.buffer, tmp) {
        Ok(Some(request)) => request,
        Err(err) if err.kind() == io::ErrorKind::InvalidData => {
            log::debug!(target: "server", "Invalid HTTP request from {}: {err}", connection.peer);
            let payload = serde_json::to_vec(&ApiResult {
                code: 1,
                msg: "Bad HTTP request".to_string(),
                data: Value::Null,
            })
            .unwrap_or_default();
            let write_err = write_raw_json_response(stream, 400, false, &payload, false)
                .err()
                .map(|error| format!("write response failed: {error:#}"));
            request_log.finish(None, 400, &payload, write_err.as_deref());
            return false;
        }
        Ok(None) => return false,
        Err(error) => {
            log::debug!(target: "server", "Read failed from {}: {error}", connection.peer);
            return false;
        }
    };
    let (status, payload) = route(&req, &mut request_log.context);
    let write_err = write_raw_json_response(
        stream,
        status,
        req.keep_alive,
        &payload,
        req.method == "GET" && req.path == "/",
    )
    .err()
    .map(|error| format!("write response failed: {error:#}"));
    let sent = write_err.is_none();
    request_log.finish(Some(&req), status, &payload, write_err.as_deref());
    sent && req.keep_alive
}

fn read_http_request(
    stream: &mut impl Read,
    buf: &mut Vec<u8>,
    tmp: &mut [u8; 4096],
) -> io::Result<Option<HttpRequest>> {
    let mut header_count = 64;
    let (header_end, mut request) = loop {
        let mut header_slots = vec![httparse::EMPTY_HEADER; header_count];
        let mut parsed = httparse::Request::new(&mut header_slots);
        let header_bytes = &buf[..buf.len().min(MAX_HTTP_HEADER_BYTES)];
        match parsed.parse(header_bytes) {
            Ok(httparse::Status::Complete(end)) => break (end, request_head(&parsed)),
            Ok(httparse::Status::Partial) => {
                if buf.len() >= MAX_HTTP_HEADER_BYTES {
                    return Err(invalid_request("HTTP header too large"));
                }
                if !read_more(stream, buf, tmp)? {
                    return Ok(None);
                }
            }
            Err(httparse::Error::TooManyHeaders) => {
                header_count *= 2;
            }
            Err(err) => return Err(invalid_request(err)),
        }
    };
    buf.drain(..header_end);

    if let Some(encoding) = request.headers.get("transfer-encoding") {
        if !encoding.eq_ignore_ascii_case("chunked")
            || request.headers.contains_key("content-length")
        {
            return Err(invalid_request("Invalid or unsupported Transfer-Encoding"));
        }
        let Some(body) = read_chunked_body(stream, buf, tmp)? else {
            return Ok(None);
        };
        request.body = body;
    } else if let Some(value) = request.headers.get("content-length") {
        let size = parse_content_length(value)?;
        if !read_until_size(stream, buf, tmp, size)? {
            return Ok(None);
        }
        request.body = buf.drain(..size).collect();
    }
    Ok(Some(request))
}

fn request_head(parsed: &httparse::Request<'_, '_>) -> HttpRequest {
    let mut headers: HashMap<String, String> = HashMap::with_capacity(parsed.headers.len());
    for header in parsed.headers.iter() {
        let name = header.name.to_ascii_lowercase();
        let value = String::from_utf8_lossy(header.value);
        let value = value.trim();
        if matches!(
            name.as_str(),
            "content-length" | "transfer-encoding" | "connection"
        ) && let Some(previous) = headers.get_mut(&name)
        {
            previous.push(',');
            previous.push_str(value);
        } else {
            headers.insert(name, value.to_owned());
        }
    }
    let connections = headers.get("connection").map(String::as_str).unwrap_or("");
    let connection_has = |token| {
        connections
            .split(',')
            .any(|value| value.trim().eq_ignore_ascii_case(token))
    };
    let keep_alive =
        !connection_has("close") && (parsed.version == Some(1) || connection_has("keep-alive"));
    let (path, query) = split_target(parsed.path.unwrap_or("/"));
    HttpRequest {
        method: parsed.method.unwrap_or("GET").to_owned(),
        path,
        query,
        headers,
        body: Vec::new(),
        keep_alive,
    }
}

fn parse_content_length(value: &str) -> io::Result<usize> {
    let mut sizes = value.split(',').map(|length| {
        let length = length.trim();
        length
            .parse::<usize>()
            .ok()
            .filter(|_| length.bytes().all(|byte| byte.is_ascii_digit()))
    });
    let size = sizes
        .next()
        .flatten()
        .ok_or_else(|| invalid_request("Invalid Content-Length"))?;
    if sizes.any(|other| other != Some(size)) {
        return Err(invalid_request("Inconsistent Content-Length"));
    }
    if size > MAX_HTTP_BODY_BYTES {
        return Err(invalid_request("Request body too large"));
    }
    Ok(size)
}

fn read_chunked_body(
    stream: &mut impl Read,
    buf: &mut Vec<u8>,
    tmp: &mut [u8; 4096],
) -> io::Result<Option<Vec<u8>>> {
    let mut body = Vec::new();
    loop {
        let (line_end, size) = loop {
            let line_bytes = &buf[..buf.len().min(MAX_HTTP_HEADER_BYTES)];
            match httparse::parse_chunk_size(line_bytes)
                .map_err(|_| invalid_request("Invalid HTTP chunk size"))?
            {
                httparse::Status::Complete(chunk) => break chunk,
                httparse::Status::Partial => {
                    if buf.len() >= MAX_HTTP_HEADER_BYTES {
                        return Err(invalid_request("HTTP chunk header too large"));
                    }
                    if !read_more(stream, buf, tmp)? {
                        return Ok(None);
                    }
                }
            }
        };
        if size == 0 {
            buf.drain(..line_end);
            return Ok(consume_chunk_trailers(stream, buf, tmp)?.then_some(body));
        }
        if size > (MAX_HTTP_BODY_BYTES - body.len()) as u64 {
            return Err(invalid_request("Request body too large"));
        }
        let end = line_end + size as usize;
        if !read_until_size(stream, buf, tmp, end + 2)? {
            return Ok(None);
        }
        if &buf[end..end + 2] != b"\r\n" {
            return Err(invalid_request("Invalid HTTP chunk terminator"));
        }
        body.extend_from_slice(&buf[line_end..end]);
        buf.drain(..end + 2);
    }
}

fn consume_chunk_trailers(
    stream: &mut impl Read,
    buf: &mut Vec<u8>,
    tmp: &mut [u8; 4096],
) -> io::Result<bool> {
    let mut header_count = 8;
    loop {
        let mut slots = vec![httparse::EMPTY_HEADER; header_count];
        let bytes = &buf[..buf.len().min(MAX_HTTP_HEADER_BYTES)];
        match httparse::parse_headers(bytes, &mut slots) {
            Ok(httparse::Status::Complete((end, _))) => {
                buf.drain(..end);
                return Ok(true);
            }
            Ok(httparse::Status::Partial) => {
                if buf.len() >= MAX_HTTP_HEADER_BYTES {
                    return Err(invalid_request("HTTP trailers too large"));
                }
                if !read_more(stream, buf, tmp)? {
                    return Ok(false);
                }
            }
            Err(httparse::Error::TooManyHeaders) => header_count *= 2,
            Err(err) => return Err(invalid_request(err)),
        }
    }
}

fn read_until_size(
    stream: &mut impl Read,
    buf: &mut Vec<u8>,
    tmp: &mut [u8; 4096],
    size: usize,
) -> io::Result<bool> {
    while buf.len() < size {
        if !read_more(stream, buf, tmp)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn read_more(stream: &mut impl Read, buf: &mut Vec<u8>, tmp: &mut [u8; 4096]) -> io::Result<bool> {
    loop {
        match stream.read(tmp) {
            Ok(0) => return Ok(false),
            Ok(size) => {
                buf.extend_from_slice(&tmp[..size]);
                return Ok(true);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn invalid_request(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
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

fn write_raw_json_response(
    stream: &mut TcpStream,
    status: u16,
    keep_alive: bool,
    json_bytes: &[u8],
    no_store: bool,
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Internal Server Error",
    };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let auth_header = if status == 401 {
        "WWW-Authenticate: Bearer\r\n"
    } else {
        ""
    };
    let cache_header = if no_store {
        "Cache-Control: no-store\r\n"
    } else {
        ""
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: {}\r\n{cache_header}{auth_header}\r\n",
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

fn map_backend_err(instance: Option<&str>, err: BackendError) -> (u16, Vec<u8>) {
    let instance = instance.unwrap_or("-");
    if matches!(err, BackendError::Internal(_)) {
        log::error!(target: "backend", "instance={instance:?}: {err}");
    } else if matches!(err, BackendError::Timeout(_)) {
        log::warn!(target: "backend", "instance={instance:?}: {err}");
    }
    err_json(err.qsign_code(), err.to_string(), Value::Null)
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

fn route_backend(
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

fn health(access: &mut access::Context) -> (u16, Vec<u8>) {
    access.mark_health_probe();
    ok_json(
        "ok",
        json!({"status": HEALTHY, "rss_kb": read_self_rss_kb()}),
    )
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

fn build_energy_salt(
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
                .or_insert_with(|| Value::String(String::new()));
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
            let (default_app_id, nt_login_type) = match meta.platform {
                Platform::Linux => (1_600_001_615u32, 1u32),
                Platform::Windows => (1_600_001_604u32, 5u32),
                Platform::Mac => (1_600_001_602u32, 5u32),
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
                23u32,
                sdk_ver,
                proto.code.parse::<u32>().unwrap_or(0),
                32_764u64,
                169_742_560u64,
                0u64,
                nt_login_type,
            )
        }
        Platform::IPhone | Platform::IPad => (
            if proto.app_id != 0 { proto.app_id } else { 16 },
            proto.sub_id,
            meta.display_version(),
            proto.version.clone(),
            22u32,
            proto.sdk_ver.clone(),
            0u32,
            0u64,
            0u64,
            0u64,
            0u32,
        ),
    };

    let apk_signature_md5_bytes: Vec<u8> =
        hex::decode(&proto.apk_signature_md5).unwrap_or_default();

    ok_json(
        "success",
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
        }),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn make_req(method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> HttpRequest {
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
    fn reads_health_probe_with_many_headers() {
        let mut wire = b"GET / HTTP/1.1\r\nHost: localhost\r\n".to_vec();
        let value = "test".repeat(20);
        for i in 0..80 {
            write!(wire, "X-Forwarded-Test-{i}: {value}\r\n").unwrap();
        }
        wire.extend_from_slice(b"\r\n");

        let request = read_http_request(&mut wire.as_slice(), &mut Vec::new(), &mut [0; 4096])
            .unwrap()
            .unwrap();
        assert_eq!((&*request.method, &*request.path), ("GET", "/"));
        assert_eq!(request.headers.len(), 81);
    }

    #[test]
    fn preserves_keep_alive_probe_after_chunked_request() {
        for trailers in ["\r\n", "X-Example-Checksum: sample\r\n\r\n"] {
            let first_chunk = "a".repeat(4096);
            let wire = format!(
                "POST /example HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n1000\r\n{first_chunk}\r\n2\r\nbc\r\n0\r\n{trailers}GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
            );
            let mut stream = wire.as_bytes();
            let mut buf = Vec::new();
            let mut tmp = [0; 4096];
            let post = read_http_request(&mut stream, &mut buf, &mut tmp)
                .unwrap()
                .unwrap();
            assert_eq!(post.body, format!("{first_chunk}bc").into_bytes());
            assert!(post.keep_alive);
            let probe = read_http_request(&mut stream, &mut buf, &mut tmp)
                .unwrap()
                .unwrap();
            assert_eq!(probe.path, "/");
            assert!(probe.body.is_empty());
        }
    }

    #[test]
    fn does_not_dispatch_incomplete_request_body() {
        let mut stream =
            &b"POST /example HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8\r\n\r\nshort"[..];
        let request = read_http_request(&mut stream, &mut Vec::new(), &mut [0; 4096]).unwrap();
        assert!(request.is_none());
    }

    #[test]
    fn qsign_validates_explicit_qua_json_and_sequence() {
        use crate::backend::{Platform, tests::DummyBackend};

        let mut registry = BackendRegistry::new();
        registry
            .register(DummyBackend::new(
                "linux",
                Platform::Linux,
                "3.2.33",
                "52892",
                "linux-qua",
            ))
            .unwrap();
        let send = |target: &str, body: &[u8]| {
            let req = make_req("POST", target, &[], body);
            let (_, response) = route_request(
                &req,
                &registry,
                "",
                &AccountPolicy::default(),
                &mut access::Context::default(),
            );
            serde_json::from_slice::<Value>(&response).unwrap()
        };
        assert_eq!(
            send(
                "/sign?cmd=Test&uin=7&seq=4294967295&buffer=&qua=linux-qua",
                b""
            )["code"],
            0
        );
        assert_eq!(
            send("/sign?cmd=Test&uin=7&seq=4294967296&buffer=", b"")["msg"],
            "invalid seq"
        );
        for target in ["/sign", "/instances/linux/sign"] {
            let query = format!("{target}?cmd=Test&uin=7&seq=1&buffer=&qua=different-qua");
            assert_eq!(
                send(&query, b"")["msg"],
                "The supplied QUA does not match this QQ instance."
            );
        }
        assert_eq!(
            send("/sign?cmd=Test&uin=7&seq=1&buffer=", b" \n{bad JSON")["msg"],
            "Invalid JSON request body"
        );
        assert_eq!(
            send(
                "/sign",
                b" \n{\"cmd\":\"Test\",\"uin\":7,\"seq\":1,\"buffer\":\"\"}"
            )["code"],
            0
        );
    }

    #[test]
    fn expired_http_read_deadline_does_not_read_from_socket() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.write_all(b"test").unwrap();
        let mut reader = RequestReader {
            stream: &stream,
            deadline: Instant::now(),
        };
        assert_eq!(
            reader.read(&mut [0; 4]).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn request_auth_checks_headers_params_and_precedence() {
        let secret = "my-secret-token";

        let plain = make_req("GET", "/instances", &[], b"");
        assert!(is_request_authorized(
            &plain,
            &plain.merged_params().unwrap(),
            ""
        ));
        assert!(!is_request_authorized(
            &plain,
            &plain.merged_params().unwrap(),
            secret
        ));

        let bearer = make_req(
            "GET",
            "/instances",
            &[("Authorization", "Bearer my-secret-token")],
            b"",
        );
        assert!(is_request_authorized(
            &bearer,
            &bearer.merged_params().unwrap(),
            secret
        ));

        let bearer_ci = make_req(
            "GET",
            "/instances",
            &[("Authorization", "bearer   my-secret-token")],
            b"",
        );
        assert!(is_request_authorized(
            &bearer_ci,
            &bearer_ci.merged_params().unwrap(),
            secret
        ));

        let api_key = make_req(
            "GET",
            "/instances",
            &[("X-API-Key", "my-secret-token")],
            b"",
        );
        assert!(is_request_authorized(
            &api_key,
            &api_key.merged_params().unwrap(),
            secret
        ));

        let query_req = make_req("GET", "/sign?key=my-secret-token", &[], b"");
        assert!(is_request_authorized(
            &query_req,
            &query_req.merged_params().unwrap(),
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
            &form_req.merged_params().unwrap(),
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
            &json_req.merged_params().unwrap(),
            secret
        ));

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
            &bad_bearer.merged_params().unwrap(),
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
            &bad_scheme.merged_params().unwrap(),
            secret
        ));

        let bad_api_key = make_req(
            "GET",
            "/instances?key=my-secret-token",
            &[("X-API-Key", "wrong")],
            b"",
        );
        assert!(!is_request_authorized(
            &bad_api_key,
            &bad_api_key.merged_params().unwrap(),
            secret
        ));
    }

    #[test]
    fn route_request_enforces_auth_on_protected_routes() {
        let secret = "top-secret";
        let reg = BackendRegistry::new();

        for (method, target) in [
            ("GET", "/instances"),
            ("GET", "/instances/foo/"),
            ("POST", "/"),
            ("POST", "/sign"),
            ("POST", "/register"),
            ("POST", "/destroy"),
        ] {
            let req = make_req(method, target, &[], b"");
            let (status, body) = route_request(
                &req,
                &reg,
                secret,
                &AccountPolicy::default(),
                &mut access::Context::default(),
            );
            assert_eq!(status, 401, "{method} {target} should require auth");
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["code"], 401);
        }

        for req in [
            make_req(
                "GET",
                "/instances",
                &[("Authorization", "Bearer top-secret")],
                b"",
            ),
            make_req("GET", "/instances", &[("X-API-Key", "top-secret")], b""),
            make_req("GET", "/instances?key=top-secret", &[], b""),
        ] {
            let (status, body) = route_request(
                &req,
                &reg,
                secret,
                &AccountPolicy::default(),
                &mut access::Context::default(),
            );
            assert_eq!(status, 200);
            let parsed: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(parsed["code"], 0);
        }
    }

    #[test]
    fn root_shows_health_publicly_and_versions_to_authorized_requests() {
        use crate::backend::{Platform, tests::DummyBackend};

        let mut registry = BackendRegistry::new();
        for (name, version, code) in [
            ("linux", "3.2.33", "52892"),
            ("linux-copy", "3.2.33", "52892"),
            ("linux-next", "3.2.34", "53000"),
        ] {
            registry
                .register(DummyBackend::new(
                    name,
                    Platform::Linux,
                    version,
                    code,
                    name,
                ))
                .unwrap();
        }
        let send = |target: &str, headers: &[(&str, &str)], server_key: &str| {
            let (status, body) = route_request(
                &make_req("GET", target, headers, b""),
                &registry,
                server_key,
                &AccountPolicy::default(),
                &mut access::Context::default(),
            );
            (status, serde_json::from_slice::<Value>(&body).unwrap())
        };
        let key = "top-secret";
        for (target, headers) in [
            ("/", &[][..]),
            ("/?instance=missing", &[][..]),
            ("/?key=top-secret", &[("Authorization", "Bearer wrong")][..]),
        ] {
            let (status, data) = send(target, headers, key);
            assert_eq!(status, 200);
            assert_eq!(data["code"], 0);
            assert_eq!(data["data"]["status"], "healthy");
            assert!(data["data"]["rss_kb"].is_u64());
            assert_eq!(data["data"].as_object().unwrap().len(), 2);
        }

        let authorized = [("Authorization", "Bearer top-secret")];
        for (target, headers, server_key) in [
            ("/", authorized.as_slice(), key),
            ("/?key=top-secret", &[][..], key),
            ("/", &[][..], ""),
        ] {
            let (status, data) = send(target, headers, server_key);
            assert_eq!(status, 200);
            assert_eq!(data["data"]["status"], "healthy");
            assert_eq!(data["data"]["version"], env!("CARGO_PKG_VERSION"));
            assert_eq!(data["data"]["protocol"]["version"], "3.2.33");
            assert_eq!(
                data["data"]["versions"],
                json!({"com.tencent.test": ["3.2.33-52892", "3.2.34-53000"]})
            );
        }
        for target in ["/instances/linux-next/", "/?instance=linux-next"] {
            let (status, data) = send(target, &authorized, key);
            assert_eq!(status, 200);
            assert_eq!(data["data"]["protocol"]["version"], "3.2.34");
            assert_eq!(
                data["data"]["versions"],
                json!({"com.tencent.test": ["3.2.34-53000"]})
            );
        }
        assert_eq!(send("/?instance=missing", &authorized, key).0, 404);
        for path in ["/health", "/ping", "/ver"] {
            assert_eq!(send(path, &authorized, key).0, 404);
            let named_path = format!("/instances/linux{path}");
            assert_eq!(send(&named_path, &authorized, key).0, 404);
        }
    }

    #[test]
    fn account_policy_applies_to_direct_named_and_selected_qsign_routes() {
        let mut registry = BackendRegistry::new();
        registry
            .register(crate::backend::tests::DummyBackend::new(
                "linux-test",
                crate::backend::Platform::Linux,
                "3.2.33",
                "52892",
                "V1_LNX_NQ_3.2.33_52892_GW_B",
            ))
            .unwrap();
        let policy = ServiceConfig {
            white_list: vec![10, 20],
            black_list: vec![20],
            ..ServiceConfig::default()
        }
        .account_policy();

        for endpoint in [
            "/register",
            "/destroy",
            "/sign",
            "/energy",
            "/custom_energy",
            "/get_byte",
            "/submit",
            "/request_token",
            "/friend_sign",
            "/group_sign",
            "/cmd_whitelist",
            "/est",
            "/lite_sign",
            "/attach",
            "/get_tlv553",
            "/profile",
        ] {
            for (uin, message) in [(20, "Blacklist uin."), (30, "Uin is not in the whitelist.")] {
                for path in [
                    format!("{endpoint}?uin={uin}"),
                    format!("/instances/linux-test{endpoint}?uin={uin}"),
                    format!("{endpoint}?uin={uin}&instance=linux-test"),
                ] {
                    let req = make_req("GET", &path, &[], b"");
                    let (status, body) = route_request(
                        &req,
                        &registry,
                        "",
                        &policy,
                        &mut access::Context::default(),
                    );
                    let reply: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(status, 200, "{path}");
                    assert_eq!(reply["code"], 1, "{path}");
                    assert_eq!(reply["msg"], message, "{path}");
                }
            }
        }
        let json_headers = [("Content-Type", "application/json")];
        let allowed = make_req(
            "POST",
            "/sign?uin=20",
            &json_headers,
            br#"{"uin":10,"cmd":"test","seq":1,"buffer":"00"}"#,
        );
        let (status, body) = route_request(
            &allowed,
            &registry,
            "",
            &policy,
            &mut access::Context::default(),
        );
        assert_eq!(status, 200);
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["code"], 0);

        let denied = make_req(
            "POST",
            "/sign?uin=10",
            &json_headers,
            br#"{"uin":20,"cmd":"test","seq":1,"buffer":"00"}"#,
        );
        let (_, body) = route_request(
            &denied,
            &registry,
            "",
            &policy,
            &mut access::Context::default(),
        );
        let reply: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(reply["code"], 1);
        assert_eq!(reply["msg"], "Blacklist uin.");
        assert_eq!(
            route_request(
                &denied,
                &registry,
                "secret",
                &policy,
                &mut access::Context::default()
            )
            .0,
            401
        );

        for path in ["/", "/instances"] {
            let (status, body) = route_request(
                &make_req("GET", path, &[], b""),
                &registry,
                "",
                &policy,
                &mut access::Context::default(),
            );
            assert_eq!(status, 200);
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["code"], 0);
        }
    }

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

    #[test]
    fn profile_endpoint_routes_by_platform_version_and_formats_presets() {
        use crate::backend::{
            BackendCapabilities, BackendError, BackendMeta, BackendStats, Platform, SignInput,
            SignOutput,
        };
        use crate::config::{DeviceConfig, ProtocolConfig};

        struct FakeProfileBackend {
            meta: BackendMeta,
            device: Value,
        }
        impl SignBackend for FakeProfileBackend {
            fn meta(&self) -> &BackendMeta {
                &self.meta
            }
            fn device_profile(&self) -> Value {
                self.device.clone()
            }
            fn stats(&self) -> BackendStats {
                BackendStats::default()
            }
            fn inc_requests(&self) {}
            fn sign(&self, _: &SignInput) -> std::result::Result<SignOutput, BackendError> {
                Err(BackendError::Unsupported("sign"))
            }
        }

        let mut reg = BackendRegistry::new();
        reg.register(Arc::new(FakeProfileBackend {
            meta: BackendMeta {
                name: "android-9.5.0".into(),
                platform: Platform::Android,
                engine: "reqsign-rust-native-arm64",
                source: "QQ-9.5.0.apk".into(),
                protocol: ProtocolConfig {
                    qua: "V1_AND_SQ_9.5.0_17388_HDBM_T".into(),
                    version: "9.5.0".into(),
                    code: "17388".into(),
                    package_name: "com.tencent.mobileqq".into(),
                    fe_version: "6.100.248".into(),
                    apk_signature_md5: "A6B745BF24A2C277527716F6F36EB68D".into(),
                    cmd_whitelist: vec!["wtlogin.login".into()],
                    app_id: 16,
                    sub_id: 537_412_625,
                    pad_sub_id: 537_412_636,
                    sdk_ver: "6.0.0.2591".into(),
                    build_time: 1_797_297_446,
                    revision: "9.5.0.cd3fdcbd".into(),
                },
                capabilities: BackendCapabilities::android(),
            },
            device: serde_json::to_value(DeviceConfig::default()).unwrap(),
        }))
        .unwrap();
        reg.register(Arc::new(FakeProfileBackend {
            meta: BackendMeta {
                name: "mac-55173".into(),
                platform: Platform::Mac,
                engine: "reqsign-rust-pc-mac-arm64",
                source: "wrapper.node".into(),
                protocol: ProtocolConfig {
                    qua: "V1_MAC_NQ_7.0.5_55173_GW_B".into(),
                    version: "7.0.5".into(),
                    code: "55173".into(),
                    package_name: "com.tencent.qq".into(),
                    fe_version: "pc-wrapper".into(),
                    apk_signature_md5: String::new(),
                    cmd_whitelist: Vec::new(),
                    app_id: 1_600_001_602,
                    sub_id: 537_382_742,
                    sdk_ver: "nt.wtlogin.0.0.1".into(),
                    ..ProtocolConfig::default()
                },
                capabilities: BackendCapabilities::pc_only(),
            },
            device: json!({"os": "Mac", "kernel": "Darwin", "vendor_os": "macos"}),
        }))
        .unwrap();

        // 1) Android profile with deterministic UIN device fields + all canonical protocol fields
        let req = make_req(
            "GET",
            "/profile?platform=android&version=9.5.0&uin=10001",
            &[],
            b"",
        );
        let (st, body) = route_request(
            &req,
            &reg,
            "",
            &AccountPolicy::default(),
            &mut access::Context::default(),
        );
        assert_eq!(st, 200);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["code"], 0);
        assert_eq!(parsed["data"]["protocol"]["app_id"], 16);
        assert_eq!(parsed["data"]["protocol"]["sub_id"], 537_412_625);
        assert_eq!(parsed["data"]["protocol"]["pad_sub_id"], 537_412_636);
        assert_eq!(parsed["data"]["protocol"]["sdk_ver"], "6.0.0.2591");
        assert_eq!(parsed["data"]["protocol"]["sso_version"], 22);
        assert_eq!(parsed["data"]["protocol"]["main_sig_map"], 16_724_722);
        assert_eq!(parsed["data"]["protocol"]["sub_sig_map"], 66_560);
        assert_eq!(parsed["data"]["protocol"]["misc_bitmap"], 150_470_524);
        assert_eq!(
            parsed["data"]["protocol"]["apk_signature_md5_bytes"]
                .as_array()
                .unwrap()
                .len(),
            16
        );
        assert_eq!(parsed["data"]["device"]["os"], "Android");
        assert_eq!(parsed["data"]["device"]["guid"].as_str().unwrap().len(), 32);
        assert_eq!(
            parsed["data"]["device"]["android_id"]
                .as_str()
                .unwrap()
                .len(),
            16
        );

        // 2) Android Pad sub_type switches sub_id and os directly in the unified payload
        let req_pad = make_req(
            "GET",
            "/profile?platform=android&version=9.5.0&sub_type=pad",
            &[],
            b"",
        );
        let (st, body) = route_request(
            &req_pad,
            &reg,
            "",
            &AccountPolicy::default(),
            &mut access::Context::default(),
        );
        assert_eq!(st, 200);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["data"]["device"]["os"], "ANDROID");
        assert_eq!(parsed["data"]["protocol"]["sub_id"], 537_412_636);

        // 3) Mac profile queried by build code (version=55173)
        let req_mac = make_req(
            "POST",
            "/profile",
            &[("Content-Type", "application/json")],
            br#"{"platform":"mac","version":"55173"}"#,
        );
        let (st, body) = route_request(
            &req_mac,
            &reg,
            "",
            &AccountPolicy::default(),
            &mut access::Context::default(),
        );
        assert_eq!(st, 200);
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["data"]["device"]["os"], "Mac");
        assert_eq!(parsed["data"]["protocol"]["app_id"], 1_600_001_602);
        assert_eq!(parsed["data"]["protocol"]["sub_id"], 537_382_742);
        assert_eq!(parsed["data"]["protocol"]["app_client_version"], 55173);
        assert_eq!(parsed["data"]["protocol"]["nt_login_type"], 5);
        assert_eq!(parsed["data"]["protocol"]["sso_version"], 23);

        // 4) Non-matching platform returns error cleanly
        let req_miss = make_req("GET", "/profile?platform=windows&version=9.9.35", &[], b"");
        let (_, body) = route_request(
            &req_miss,
            &reg,
            "",
            &AccountPolicy::default(),
            &mut access::Context::default(),
        );
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_ne!(parsed["code"], 0);
    }
}
