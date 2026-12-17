use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde::Deserialize;

use super::HttpRequest;
use crate::config::LogConfig;
use crate::logging::{self, AccessLogEntry, RequestScope};

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Default)]
pub(super) struct Context {
    enabled: bool,
    instance: Option<String>,
    uin: Option<i64>,
    command: Option<String>,
}

impl Context {
    pub(super) fn account(&mut self, uin: Option<i64>, command: Option<&str>) {
        if self.enabled {
            self.uin = uin;
            self.command = command
                .filter(|c| !c.is_empty())
                .map(|command| limited(command, 128).to_owned());
        }
    }

    pub(super) fn backend(&mut self, name: &str) {
        if self.enabled {
            self.instance = Some(limited(name, 128).to_owned());
        }
    }
}

pub(super) struct RequestLog {
    pub(super) context: Context,
    _scope: RequestScope,
    id: u64,
    peer: SocketAddr,
    queued_at: Instant,
    started_at: Instant,
    log_health: bool,
    slow_ms: u64,
}

#[derive(Deserialize)]
struct ResponseCode {
    code: i64,
}

#[derive(Deserialize)]
struct ResponseError {
    msg: Option<String>,
    message: Option<String>,
}

impl RequestLog {
    pub(super) fn new(config: &LogConfig, peer: SocketAddr, queued_at: Instant) -> Self {
        let enabled = config.access && log::log_enabled!(target: "access", log::Level::Error);
        let id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        let scope = RequestScope::enter(id);
        Self {
            context: Context {
                enabled,
                ..Context::default()
            },
            _scope: scope,
            id,
            peer,
            queued_at,
            started_at: Instant::now(),
            log_health: config.health,
            slow_ms: config.slow_ms,
        }
    }

    pub(super) fn finish(
        self,
        request: Option<&HttpRequest>,
        status: u16,
        payload: &[u8],
        write_error: Option<&str>,
    ) {
        if !self.context.enabled {
            return;
        }
        let sent = write_error.is_none();
        let code = extract_response_code(payload);
        let failed = status >= 400 || code.is_some_and(|code| code != 0) || !sent;
        let queue_ms = self.started_at.duration_since(self.queued_at).as_secs_f64() * 1000.0;
        let elapsed_ms = self.queued_at.elapsed().as_secs_f64() * 1000.0;
        let slow = self.slow_ms > 0 && elapsed_ms >= self.slow_ms as f64;
        if !self.log_health
            && !failed
            && !slow
            && request.is_some_and(|request| is_health_probe(&request.method, &request.path))
        {
            return;
        }
        let level = classify_level(status, failed, slow);
        if !log::log_enabled!(target: "access", level) {
            return;
        }
        let method = request.map_or("-", |request| limited(&request.method, 24));
        let path = request.map_or("-", |request| limited(&request.path, 256));
        let owned_error = if let Some(err) = write_error {
            Some(limited(err, 160).to_owned())
        } else if failed {
            extract_error_message(payload).map(|msg| limited(&msg, 160).to_owned())
        } else {
            None
        };
        let entry = AccessLogEntry {
            id: self.id,
            peer: self.peer,
            method,
            path,
            status,
            code,
            instance: self.context.instance.as_deref(),
            uin: self.context.uin,
            cmd: self.context.command.as_deref(),
            request_bytes: request.map_or(0, |request| request.body.len()),
            response_bytes: payload.len(),
            queue_ms,
            elapsed_ms,
            sent,
            slow,
            error: owned_error.as_deref(),
        };
        logging::emit_access(level, &entry);
    }
}

fn is_health_probe(method: &str, path: &str) -> bool {
    method == "GET" && matches!(path.rsplit('/').next(), Some("ping" | "health"))
}

fn classify_level(status: u16, failed: bool, slow: bool) -> log::Level {
    if status >= 500 && status != 503 {
        log::Level::Error
    } else if failed || slow {
        log::Level::Warn
    } else {
        log::Level::Info
    }
}

/// Fast-path extraction of top-level JSON `"code": <i64>` without deserializing multi-KB payloads.
fn extract_response_code(payload: &[u8]) -> Option<i64> {
    const PREFIX_SCAN_LIMIT: usize = 96;
    const NEEDLE: &[u8] = b"\"code\":";
    let prefix = &payload[..payload.len().min(PREFIX_SCAN_LIMIT)];
    if let Some(pos) = prefix.windows(NEEDLE.len()).position(|w| w == NEEDLE) {
        let mut rest = &payload[pos + NEEDLE.len()..];
        while let Some((&first, tail)) = rest.split_first() {
            if first.is_ascii_whitespace() {
                rest = tail;
            } else {
                break;
            }
        }
        let end = rest
            .iter()
            .enumerate()
            .take_while(|&(idx, &b)| b.is_ascii_digit() || (idx == 0 && b == b'-'))
            .count();
        if end > 0
            && let Ok(text) = std::str::from_utf8(&rest[..end])
            && let Ok(code) = text.parse::<i64>()
        {
            return Some(code);
        }
    }
    serde_json::from_slice::<ResponseCode>(payload)
        .ok()
        .map(|response| response.code)
}

fn extract_error_message(payload: &[u8]) -> Option<String> {
    let parsed: ResponseError = serde_json::from_slice(payload).ok()?;
    parsed
        .msg
        .or(parsed.message)
        .filter(|message| !message.is_empty())
}

fn limited(value: &str, max_chars: usize) -> &str {
    value
        .char_indices()
        .nth(max_chars)
        .map_or(value, |(index, _)| &value[..index])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_response_code_fast_path_and_fallback() {
        assert_eq!(
            extract_response_code(br#"{"code":0,"msg":"success","data":{"sign":"deadbeef"}}"#),
            Some(0)
        );
        assert_eq!(
            extract_response_code(br#"{"code": -1, "msg": "invalid uin", "data": null}"#),
            Some(-1)
        );
        assert_eq!(
            extract_response_code(br#"{"code":401,"message":"Missing or invalid API key"}"#),
            Some(401)
        );
        // Fallback when "code" appears later in the JSON object
        let padded = format!("{{\"padding\":\"{}\",\"code\":503}}", "a".repeat(120));
        assert_eq!(extract_response_code(padded.as_bytes()), Some(503));
        assert_eq!(extract_response_code(b"not-json"), None);
    }

    #[test]
    fn extract_error_message_reads_qsign_and_v2_fields() {
        assert_eq!(
            extract_error_message(br#"{"code":-1,"msg":"lack of cmd","data":null}"#).as_deref(),
            Some("lack of cmd")
        );
        assert_eq!(
            extract_error_message(br#"{"code":403,"message":"Account is blocked","value":null}"#)
                .as_deref(),
            Some("Account is blocked")
        );
        assert_eq!(
            extract_error_message(br#"{"code":0,"message":"","value":{}}"#),
            None
        );
    }

    #[test]
    fn classify_level_and_health_probe_behave_as_expected() {
        assert_eq!(classify_level(200, false, false), log::Level::Info);
        assert_eq!(classify_level(200, false, true), log::Level::Warn);
        assert_eq!(classify_level(200, true, false), log::Level::Warn);
        assert_eq!(classify_level(503, true, false), log::Level::Warn);
        assert_eq!(classify_level(500, true, false), log::Level::Error);
        assert_eq!(classify_level(504, true, false), log::Level::Error);

        assert!(is_health_probe("GET", "/health"));
        assert!(is_health_probe("GET", "/ping"));
        assert!(is_health_probe("GET", "/instances/android/health"));
        assert!(!is_health_probe("POST", "/ping"));
        assert!(!is_health_probe("GET", "/sign"));
    }

    #[test]
    fn limited_truncates_on_char_boundaries() {
        assert_eq!(limited("abcdef", 4), "abcd");
        assert_eq!(limited("你好世界", 2), "你好");
        assert_eq!(limited("short", 10), "short");
    }
}
