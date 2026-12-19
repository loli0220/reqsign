use anyhow::{Context, Result};
use mio::{Events, Interest, Poll, Token, Waker};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use crate::config::ServerConfig;

use super::{ApiResult, access};

const MAX_HTTP_HEADER_BYTES: usize = 256 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
const MAX_IDLE_BUFFER_CAPACITY: usize = 8192;
const HTTP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(30);
const LISTENER_TOKEN: Token = Token(0);
const WORK_COMPLETED_TOKEN: Token = Token(1);

pub(super) struct HttpRequest {
    pub(super) method: String,
    pub(super) path: String,
    pub(super) query: HashMap<String, String>,
    pub(super) headers: HashMap<String, String>,
    pub(super) body: Vec<u8>,
    keep_alive: bool,
}

impl HttpRequest {
    pub(super) fn merged_params(
        &self,
    ) -> std::result::Result<HashMap<String, String>, &'static str> {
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
            params.extend(form_urlencoded::parse(body_str.as_bytes()).into_owned());
        }
        Ok(params)
    }
}

pub(super) fn serve(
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
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    (
        path.to_string(),
        form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect(),
    )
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

#[cfg(test)]
pub(super) fn make_req(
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_parameters_preserve_decoding_and_override_order() {
        let request = make_req(
            "POST",
            "/example?name=first&name=second&flag&=empty-key&space=a+b&encoded=%2B",
            &[("Content-Type", "application/x-www-form-urlencoded")],
            b"name=body&unicode=%E4%B8%AD&value=a=b&invalid=%FF",
        );
        assert_eq!(request.path, "/example");
        assert_eq!(request.query["name"], "second");
        let params = request.merged_params().unwrap();
        assert_eq!(params["name"], "body");
        assert_eq!(params["flag"], "");
        assert_eq!(params[""], "empty-key");
        assert_eq!(params["space"], "a b");
        assert_eq!(params["encoded"], "+");
        assert_eq!(params["unicode"], "中");
        assert_eq!(params["value"], "a=b");
        assert_eq!(params["invalid"], "�");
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
}
