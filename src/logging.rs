use anyhow::{Context, Result};
use env_logger::Builder;
use log::{Level, LevelFilter, Log, Metadata, Record};
use serde::Serialize;
use std::backtrace::{Backtrace, BacktraceStatus};
use std::cell::Cell;
use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::{LogColor, LogConfig, LogFormat};

const INODE_CHECK_INTERVAL: Duration = Duration::from_secs(2);
const REOPEN_RETRY_INTERVAL: Duration = Duration::from_secs(5);

const RUNTIME_DEBUG_TARGETS: &[&str] = &[
    "emu",
    "emu::elf",
    "emu::dl",
    "emu::property",
    "emu::syscall",
    "emu::thread",
    "guest",
    "guest::stdout",
    "jni",
    "qsec",
    "qsec::jni",
    "qsec::guest",
    "qsec::febound",
    "native::elf",
    "pc::linux",
    "pc::windows",
    "pc::macos",
    "ios",
];

static LOGGER: OnceLock<ReqsignLogger> = OnceLock::new();

thread_local! {
    static CURRENT_REQUEST_ID: Cell<Option<u64>> = const { Cell::new(None) };
    static IN_PANIC_HOOK: Cell<bool> = const { Cell::new(false) };
}

pub(crate) struct RequestScope {
    previous: Option<u64>,
}

impl RequestScope {
    pub(crate) fn enter(id: u64) -> Self {
        let previous = CURRENT_REQUEST_ID.with(|cell| cell.replace(Some(id)));
        Self { previous }
    }
}

impl Drop for RequestScope {
    fn drop(&mut self) {
        CURRENT_REQUEST_ID.with(|cell| cell.set(self.previous));
    }
}

pub(crate) fn current_request_id() -> Option<u64> {
    CURRENT_REQUEST_ID.with(Cell::get)
}

pub(crate) struct AccessLogEntry<'a> {
    pub(crate) id: u64,
    pub(crate) peer: SocketAddr,
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    pub(crate) status: u16,
    pub(crate) code: Option<i64>,
    pub(crate) instance: Option<&'a str>,
    pub(crate) uin: Option<i64>,
    pub(crate) cmd: Option<&'a str>,
    pub(crate) request_bytes: usize,
    pub(crate) response_bytes: usize,
    pub(crate) queue_ms: f64,
    pub(crate) elapsed_ms: f64,
    pub(crate) sent: bool,
    pub(crate) slow: bool,
    pub(crate) error: Option<&'a str>,
}

pub(crate) fn init(config: &LogConfig, debug: bool) -> Result<()> {
    let filter = build_filter(config, debug, std::env::var("RUST_LOG").ok().as_deref());
    let max_level = filter.filter();
    let file = match &config.file {
        Some(path) => Some(Mutex::new(RotatingFile::open(
            path.clone(),
            config.max_size_mb.saturating_mul(1024 * 1024),
            config.max_files,
        )?)),
        None => None,
    };
    let use_color = resolve_color(config.color, config.format, io::stderr().is_terminal());
    let logger = ReqsignLogger {
        filter,
        format: config.format,
        stderr: config.stderr,
        use_color,
        pid: std::process::id(),
        file,
    };
    let installed = LOGGER
        .set(logger)
        .ok()
        .and_then(|()| LOGGER.get())
        .context("Logger already initialized")?;
    log::set_logger(installed).context("Initialize logger")?;
    log::set_max_level(max_level);
    install_panic_hook();
    Ok(())
}

pub(crate) fn runtime_debug_enabled() -> bool {
    if log::max_level() < LevelFilter::Debug {
        return false;
    }
    RUNTIME_DEBUG_TARGETS
        .iter()
        .any(|target| log::log_enabled!(target: target, Level::Debug))
}

pub(crate) fn emit_access(level: Level, entry: &AccessLogEntry<'_>) {
    if let Some(logger) = LOGGER.get() {
        logger.log_access(level, entry);
        return;
    }
    if log::log_enabled!(target: "access", level) {
        let mut msg = String::with_capacity(256);
        format_access_fields(&mut msg, entry);
        log::log!(target: "access", level, "{msg}");
    }
}

fn build_filter(config: &LogConfig, debug: bool, env_rust_log: Option<&str>) -> env_logger::Logger {
    let level = if debug {
        config.level.max(LevelFilter::Debug)
    } else {
        config.level
    };
    let mut builder = Builder::new();
    builder.filter_level(level);
    if let Some(directives) = config
        .filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        builder.parse_filters(directives);
    }
    if let Some(rust_log) = env_rust_log {
        builder.parse_filters(rust_log);
    }
    builder.build()
}

fn resolve_color(mode: LogColor, format: LogFormat, is_terminal: bool) -> bool {
    if format != LogFormat::Text {
        return false;
    }
    match mode {
        LogColor::Always => true,
        LogColor::Never => false,
        LogColor::Auto => is_terminal && std::env::var_os("NO_COLOR").is_none(),
    }
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let reentrant = IN_PANIC_HOOK.with(|flag| flag.replace(true));
        if reentrant {
            let _ = writeln!(io::stderr(), "Recursive panic: {info}");
            return;
        }
        let thread = std::thread::current();
        let thread_name = thread.name().unwrap_or("unnamed");
        let payload = panic_payload(info);
        let location = info
            .location()
            .map(|loc| format!("{}:{}:{}", loc.file(), loc.line(), loc.column()))
            .unwrap_or_else(|| "unknown".into());
        let backtrace = Backtrace::capture();
        if backtrace.status() == BacktraceStatus::Captured {
            log::error!(
                target: "panic",
                "thread={thread_name:?} location={location} message={payload:?} backtrace={backtrace}"
            );
        } else {
            log::error!(
                target: "panic",
                "thread={thread_name:?} location={location} message={payload:?}"
            );
        }
        log::logger().flush();
        IN_PANIC_HOOK.with(|flag| flag.set(false));
    }));
}

fn panic_payload<'a>(info: &'a std::panic::PanicHookInfo<'a>) -> &'a str {
    if let Some(s) = info.payload().downcast_ref::<&str>() {
        s
    } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.as_str()
    } else {
        "non-string panic payload"
    }
}

struct ReqsignLogger {
    filter: env_logger::Logger,
    format: LogFormat,
    stderr: bool,
    use_color: bool,
    pid: u32,
    file: Option<Mutex<RotatingFile>>,
}

impl ReqsignLogger {
    fn write_outputs(&self, plain_line: &[u8], colored_line: Option<&[u8]>) {
        if self.stderr {
            let mut stderr = io::stderr().lock();
            let _ = stderr.write_all(colored_line.unwrap_or(plain_line));
        }
        if let Some(file) = &self.file
            && let Ok(mut guard) = file.lock()
        {
            guard.write_line(plain_line, self.stderr);
        }
    }

    fn log_access(&self, level: Level, entry: &AccessLogEntry<'_>) {
        let meta = Metadata::builder().level(level).target("access").build();
        if !self.filter.enabled(&meta) {
            return;
        }
        let ts = format_utc_millis(SystemTime::now());
        let thread = std::thread::current();
        let thread_name = thread.name().unwrap_or("unnamed");
        match self.format {
            LogFormat::Text => {
                let mut fields = String::with_capacity(256);
                format_access_fields(&mut fields, entry);
                let plain = format_text_line(&ts, level, "access", self.pid, None, &fields, false);
                let colored = self
                    .use_color
                    .then(|| format_text_line(&ts, level, "access", self.pid, None, &fields, true));
                self.write_outputs(plain.as_bytes(), colored.as_deref().map(str::as_bytes));
            }
            LogFormat::Json => {
                let line = format_access_json_line(&ts, level, self.pid, thread_name, entry);
                self.write_outputs(line.as_bytes(), None);
            }
        }
    }
}

impl Log for ReqsignLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        self.filter.enabled(metadata)
    }

    fn log(&self, record: &Record<'_>) {
        if !self.filter.matches(record) {
            return;
        }
        let ts = format_utc_millis(SystemTime::now());
        let target = record.target();
        let level = record.level();
        let req_id = if target == "access" {
            None
        } else {
            current_request_id()
        };
        match self.format {
            LogFormat::Text => {
                let mut msg = String::with_capacity(128);
                let _ = write!(SanitizingWriter(&mut msg), "{}", record.args());
                let plain = format_text_line(&ts, level, target, self.pid, req_id, &msg, false);
                let colored = self
                    .use_color
                    .then(|| format_text_line(&ts, level, target, self.pid, req_id, &msg, true));
                self.write_outputs(plain.as_bytes(), colored.as_deref().map(str::as_bytes));
            }
            LogFormat::Json => {
                let thread = std::thread::current();
                let thread_name = thread.name().unwrap_or("unnamed");
                let mut msg = String::with_capacity(128);
                let _ = write!(msg, "{}", record.args());
                let line =
                    format_json_line(&ts, level, target, self.pid, thread_name, req_id, &msg);
                self.write_outputs(line.as_bytes(), None);
            }
        }
    }

    fn flush(&self) {
        if self.stderr {
            let _ = io::stderr().flush();
        }
        if let Some(file) = &self.file
            && let Ok(mut guard) = file.lock()
        {
            guard.flush();
        }
    }
}

struct SanitizingWriter<'a>(&'a mut String);

impl fmt::Write for SanitizingWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for ch in s.chars() {
            match ch {
                '\n' => self.0.push_str("\\n"),
                '\r' => self.0.push_str("\\r"),
                '\t' => self.0.push(' '),
                '\x1b' => self.0.push_str("\\x1b"),
                c if c.is_control() => {
                    let _ = write!(self.0, "\\u{{{:x}}}", c as u32);
                }
                c => self.0.push(c),
            }
        }
        Ok(())
    }
}

fn format_text_line(
    ts: &str,
    level: Level,
    target: &str,
    pid: u32,
    req_id: Option<u64>,
    msg: &str,
    colored: bool,
) -> String {
    let mut out = String::with_capacity(ts.len() + target.len() + msg.len() + 48);
    if colored {
        let level_color = match level {
            Level::Error => "\x1b[1;31m",
            Level::Warn => "\x1b[33m",
            Level::Info => "\x1b[32m",
            Level::Debug => "\x1b[34m",
            Level::Trace => "\x1b[36m",
        };
        let _ = write!(
            out,
            "\x1b[2m{ts}\x1b[0m {level_color}{level:5}\x1b[0m \x1b[36m[{target}]\x1b[0m \x1b[2m[pid={pid}]\x1b[0m"
        );
        if let Some(id) = req_id {
            let _ = write!(out, " \x1b[2m[req={id}]\x1b[0m");
        }
        let _ = writeln!(out, " {msg}");
    } else {
        let _ = write!(out, "{ts} {level:5} [{target}] [pid={pid}]");
        if let Some(id) = req_id {
            let _ = write!(out, " [req={id}]");
        }
        let _ = writeln!(out, " {msg}");
    }
    out
}

#[derive(Serialize)]
struct JsonLogRecord<'a> {
    ts: &'a str,
    level: &'a str,
    target: &'a str,
    pid: u32,
    thread: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    req_id: Option<u64>,
    msg: &'a str,
}

fn format_json_line(
    ts: &str,
    level: Level,
    target: &str,
    pid: u32,
    thread: &str,
    req_id: Option<u64>,
    msg: &str,
) -> String {
    let mut out = serde_json::to_string(&JsonLogRecord {
        ts,
        level: level.as_str(),
        target,
        pid,
        thread,
        req_id,
        msg,
    })
    .unwrap_or_else(|_| {
        format!("{{\"ts\":\"{ts}\",\"level\":\"{level}\",\"target\":\"{target}\",\"pid\":{pid}}}")
    });
    out.push('\n');
    out
}

#[derive(Serialize)]
struct JsonAccessRecord<'a> {
    ts: &'a str,
    level: &'a str,
    target: &'static str,
    pid: u32,
    thread: &'a str,
    req_id: u64,
    peer: String,
    method: &'a str,
    path: &'a str,
    status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    instance: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uin: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cmd: Option<&'a str>,
    request_bytes: usize,
    response_bytes: usize,
    queue_ms: f64,
    elapsed_ms: f64,
    sent: bool,
    slow: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
}

fn round2(ms: f64) -> f64 {
    (ms * 100.0).round() / 100.0
}

fn format_access_json_line(
    ts: &str,
    level: Level,
    pid: u32,
    thread: &str,
    entry: &AccessLogEntry<'_>,
) -> String {
    let mut out = serde_json::to_string(&JsonAccessRecord {
        ts,
        level: level.as_str(),
        target: "access",
        pid,
        thread,
        req_id: entry.id,
        peer: entry.peer.to_string(),
        method: entry.method,
        path: entry.path,
        status: entry.status,
        code: entry.code,
        instance: entry.instance,
        uin: entry.uin,
        cmd: entry.cmd,
        request_bytes: entry.request_bytes,
        response_bytes: entry.response_bytes,
        queue_ms: round2(entry.queue_ms),
        elapsed_ms: round2(entry.elapsed_ms),
        sent: entry.sent,
        slow: entry.slow,
        error: entry.error,
    })
    .unwrap_or_default();
    out.push('\n');
    out
}

pub(crate) fn format_access_fields(out: &mut String, entry: &AccessLogEntry<'_>) {
    let _ = write!(
        out,
        "id={} peer={} method={:?} path={:?} status={} code=",
        entry.id, entry.peer, entry.method, entry.path, entry.status,
    );
    match entry.code {
        Some(code) => {
            let _ = write!(out, "{code}");
        }
        None => out.push('-'),
    }
    let _ = write!(out, " instance={:?} uin=", entry.instance.unwrap_or("-"));
    match entry.uin {
        Some(uin) => {
            let _ = write!(out, "{uin}");
        }
        None => out.push('-'),
    }
    let _ = write!(
        out,
        " cmd={:?} request_bytes={} response_bytes={} queue_ms={:.2} elapsed_ms={:.2} sent={}",
        entry.cmd.unwrap_or("-"),
        entry.request_bytes,
        entry.response_bytes,
        entry.queue_ms,
        entry.elapsed_ms,
        entry.sent,
    );
    if entry.slow {
        out.push_str(" slow=true");
    }
    if let Some(error) = entry.error {
        let _ = write!(out, " error={error:?}");
    }
}

/// Format a `SystemTime` as UTC ISO-8601 with millisecond precision (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
fn format_utc_millis(time: SystemTime) -> String {
    let (secs, millis) = match time.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_millis()),
        Err(_) => (0, 0),
    };
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Howard Hinnant's civil-from-days conversion (proleptic Gregorian calendar, days since 1970-01-01).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

fn rotated_path(base: &Path, index: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{index}"));
    PathBuf::from(os)
}

#[cfg(unix)]
fn file_identity(meta: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

struct RotatingFile {
    path: PathBuf,
    file: Option<File>,
    #[cfg(unix)]
    file_id: Option<(u64, u64)>,
    current_size: u64,
    max_bytes: u64,
    max_files: usize,
    last_inode_check: Instant,
    last_reopen_attempt: Instant,
    reported_failure: bool,
}

impl RotatingFile {
    fn open(path: PathBuf, max_bytes: u64, max_files: usize) -> Result<Self> {
        let (file, size, _id) = open_append(&path)?;
        let now = Instant::now();
        Ok(Self {
            path,
            file: Some(file),
            #[cfg(unix)]
            file_id: Some(_id),
            current_size: size,
            max_bytes,
            max_files,
            last_inode_check: now,
            last_reopen_attempt: now,
            reported_failure: false,
        })
    }

    fn write_line(&mut self, bytes: &[u8], stderr_enabled: bool) {
        if self.file.is_none() {
            if self.last_reopen_attempt.elapsed() < REOPEN_RETRY_INTERVAL {
                return;
            }
            self.last_reopen_attempt = Instant::now();
            if let Err(err) = self.reopen() {
                self.report_failure(&err, stderr_enabled);
                return;
            }
        }

        #[cfg(unix)]
        if self.last_inode_check.elapsed() >= INODE_CHECK_INTERVAL {
            self.sync_external_file_state();
        }

        if self.max_bytes > 0
            && self.current_size > 0
            && self.current_size.saturating_add(bytes.len() as u64) > self.max_bytes
            && let Err(err) = self.rotate()
        {
            self.report_failure(&err, stderr_enabled);
        }

        let Some(file) = self.file.as_mut() else {
            return;
        };
        match file.write_all(bytes) {
            Ok(()) => {
                self.current_size = self.current_size.saturating_add(bytes.len() as u64);
                self.reported_failure = false;
            }
            Err(err) => {
                self.file = None;
                #[cfg(unix)]
                {
                    self.file_id = None;
                }
                self.last_reopen_attempt = Instant::now();
                self.report_failure(&err, stderr_enabled);
            }
        }
    }

    fn flush(&mut self) {
        if let Some(file) = self.file.as_mut() {
            let _ = file.flush();
        }
    }

    fn reopen(&mut self) -> io::Result<()> {
        let (file, size, _id) = open_append_io(&self.path)?;
        self.file = Some(file);
        #[cfg(unix)]
        {
            self.file_id = Some(_id);
        }
        self.current_size = size;
        self.last_inode_check = Instant::now();
        Ok(())
    }

    #[cfg(unix)]
    fn sync_external_file_state(&mut self) {
        self.last_inode_check = Instant::now();
        match fs::metadata(&self.path) {
            Ok(meta) => {
                if self.file_id != Some(file_identity(&meta)) {
                    let _ = self.reopen();
                } else {
                    self.current_size = meta.len();
                }
            }
            Err(_) => {
                // Path was moved or removed (e.g. external logrotate); recreate it.
                let _ = self.reopen();
            }
        }
    }

    fn rotate(&mut self) -> io::Result<()> {
        let mut old_file = self.file.take();
        #[cfg(unix)]
        let lock = old_file.as_ref().map(FileLock::exclusive);

        // Re-check after acquiring lock: another process (e.g. native worker) may have rotated.
        match fs::metadata(&self.path) {
            Ok(meta) => {
                #[cfg(unix)]
                if self.file_id != Some(file_identity(&meta)) {
                    let result = self.reopen();
                    drop(lock);
                    drop(old_file);
                    return result;
                }
                if meta.len() < self.max_bytes {
                    self.current_size = meta.len();
                    #[cfg(unix)]
                    drop(lock);
                    self.file = old_file;
                    return Ok(());
                }
            }
            Err(_) => {
                let result = self.reopen();
                #[cfg(unix)]
                drop(lock);
                drop(old_file);
                return result;
            }
        }

        if let Some(file) = old_file.as_mut() {
            let _ = file.flush();
        }
        #[cfg(not(unix))]
        drop(old_file.take());

        if self.max_files == 0 {
            let _ = fs::remove_file(&self.path);
        } else {
            for idx in (1..self.max_files).rev() {
                let src = rotated_path(&self.path, idx);
                let dst = rotated_path(&self.path, idx + 1);
                if src.exists() {
                    #[cfg(not(unix))]
                    let _ = fs::remove_file(&dst);
                    let _ = fs::rename(&src, &dst);
                }
            }
            let first = rotated_path(&self.path, 1);
            #[cfg(not(unix))]
            let _ = fs::remove_file(&first);
            let _ = fs::rename(&self.path, &first);
        }

        let result = self.reopen();
        #[cfg(unix)]
        drop(lock);
        drop(old_file);
        result
    }

    fn report_failure(&mut self, error: &dyn fmt::Display, stderr_enabled: bool) {
        if !self.reported_failure {
            if stderr_enabled {
                let _ = writeln!(
                    io::stderr(),
                    "[logging] Could not write to log file {}: {error}",
                    self.path.display()
                );
            }
            self.reported_failure = true;
        }
    }
}

#[cfg(unix)]
fn open_append(path: &Path) -> Result<(File, u64, (u64, u64))> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("Create log directory {}", parent.display()))?;
    }
    open_append_io(path).with_context(|| format!("Open log file {}", path.display()))
}

#[cfg(not(unix))]
fn open_append(path: &Path) -> Result<(File, u64, ())> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("Create log directory {}", parent.display()))?;
    }
    open_append_io(path).with_context(|| format!("Open log file {}", path.display()))
}

#[cfg(unix)]
fn open_append_io(path: &Path) -> io::Result<(File, u64, (u64, u64))> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let meta = file.metadata()?;
    Ok((file, meta.len(), file_identity(&meta)))
}

#[cfg(not(unix))]
fn open_append_io(path: &Path) -> io::Result<(File, u64, ())> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let meta = file.metadata()?;
    Ok((file, meta.len(), ()))
}

#[cfg(unix)]
struct FileLock(std::os::fd::RawFd);

#[cfg(unix)]
impl FileLock {
    fn exclusive(file: &File) -> Self {
        use std::os::fd::AsRawFd;
        let fd = file.as_raw_fd();
        unsafe {
            libc::flock(fd, libc::LOCK_EX);
        }
        Self(fd)
    }
}

#[cfg(unix)]
impl Drop for FileLock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0, libc::LOCK_UN);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use tempfile::TempDir;

    #[test]
    fn utc_timestamp_handles_epoch_leap_days_and_millis() {
        assert_eq!(format_utc_millis(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        // 2000-02-29T12:34:56.789Z = 951827696.789
        let y2k_leap = UNIX_EPOCH + Duration::new(951_827_696, 789_000_000);
        assert_eq!(format_utc_millis(y2k_leap), "2000-02-29T12:34:56.789Z");
        // 2024-02-29T23:59:59.005Z = 1709251199.005
        let leap_2024 = UNIX_EPOCH + Duration::new(1_709_251_199, 5_000_000);
        assert_eq!(format_utc_millis(leap_2024), "2024-02-29T23:59:59.005Z");
    }

    #[test]
    fn sanitizing_writer_prevents_log_injection() {
        let mut out = String::new();
        write!(
            SanitizingWriter(&mut out),
            "hello\nfake INFO\r\x1b[31mred\tword\x00end"
        )
        .unwrap();
        assert_eq!(out, "hello\\nfake INFO\\r\\x1b[31mred word\\u{0}end");
    }

    #[test]
    fn text_and_json_formatters_include_req_id_and_structured_access_fields() {
        let plain = format_text_line(
            "2026-12-17T00:00:00.000Z",
            Level::Warn,
            "backend",
            42,
            Some(99),
            "timed out",
            false,
        );
        assert_eq!(
            plain,
            "2026-12-17T00:00:00.000Z WARN  [backend] [pid=42] [req=99] timed out\n"
        );

        let json_str = format_json_line(
            "2026-12-17T00:00:00.000Z",
            Level::Error,
            "backend",
            42,
            "http-worker-0",
            Some(99),
            "boom\nline2",
        );
        let parsed: serde_json::Value = serde_json::from_str(json_str.trim()).unwrap();
        assert_eq!(parsed["level"], "ERROR");
        assert_eq!(parsed["target"], "backend");
        assert_eq!(parsed["pid"], 42);
        assert_eq!(parsed["thread"], "http-worker-0");
        assert_eq!(parsed["req_id"], 99);
        assert_eq!(parsed["msg"], "boom\nline2");

        let entry = AccessLogEntry {
            id: 7,
            peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321),
            method: "POST",
            path: "/sign",
            status: 200,
            code: Some(0),
            instance: Some("android-9.5.0"),
            uin: Some(123456),
            cmd: Some("MessageSvc.PbSendMsg"),
            request_bytes: 120,
            response_bytes: 456,
            queue_ms: 0.126,
            elapsed_ms: 2500.456,
            sent: true,
            slow: true,
            error: Some("timeout"),
        };
        let access_json = format_access_json_line(
            "2026-12-17T00:00:00.000Z",
            Level::Warn,
            42,
            "http-worker-1",
            &entry,
        );
        let parsed: serde_json::Value = serde_json::from_str(access_json.trim()).unwrap();
        assert_eq!(parsed["target"], "access");
        assert_eq!(parsed["req_id"], 7);
        assert_eq!(parsed["instance"], "android-9.5.0");
        assert_eq!(parsed["uin"], 123456);
        assert_eq!(parsed["queue_ms"], 0.13);
        assert_eq!(parsed["elapsed_ms"], 2500.46);
        assert_eq!(parsed["slow"], true);
        assert_eq!(parsed["error"], "timeout");
    }

    #[test]
    fn filter_precedence_respects_config_filter_debug_and_rust_log() {
        let cfg = LogConfig {
            level: LevelFilter::Info,
            filter: Some("access=warn,session=debug".into()),
            ..LogConfig::default()
        };
        let filter = build_filter(&cfg, false, None);
        assert!(
            filter.enabled(
                &Metadata::builder()
                    .level(Level::Info)
                    .target("server")
                    .build()
            )
        );
        assert!(
            !filter.enabled(
                &Metadata::builder()
                    .level(Level::Info)
                    .target("access")
                    .build()
            )
        );
        assert!(
            filter.enabled(
                &Metadata::builder()
                    .level(Level::Warn)
                    .target("access")
                    .build()
            )
        );
        assert!(
            filter.enabled(
                &Metadata::builder()
                    .level(Level::Debug)
                    .target("session")
                    .build()
            )
        );

        // RUST_LOG overrides config.filter
        let overridden = build_filter(&cfg, true, Some("error,access=info"));
        assert!(
            !overridden.enabled(
                &Metadata::builder()
                    .level(Level::Warn)
                    .target("server")
                    .build()
            )
        );
        assert!(
            overridden.enabled(
                &Metadata::builder()
                    .level(Level::Info)
                    .target("access")
                    .build()
            )
        );
    }

    #[test]
    fn request_scope_restores_previous_id_on_drop() {
        assert_eq!(current_request_id(), None);
        {
            let _outer = RequestScope::enter(10);
            assert_eq!(current_request_id(), Some(10));
            {
                let _inner = RequestScope::enter(20);
                assert_eq!(current_request_id(), Some(20));
            }
            assert_eq!(current_request_id(), Some(10));
        }
        assert_eq!(current_request_id(), None);
    }

    #[test]
    fn rotating_file_rotates_and_prunes_backups() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("logs/reqsign.log");
        let mut sink = RotatingFile::open(path.clone(), 40, 2).unwrap();

        for i in 0..6 {
            let line = format!("line-{i:02}-0123456789abcdef0123456789\n");
            sink.write_line(line.as_bytes(), false);
        }
        sink.flush();

        assert!(path.exists());
        assert!(rotated_path(&path, 1).exists());
        assert!(rotated_path(&path, 2).exists());
        assert!(!rotated_path(&path, 3).exists());

        let active = fs::read_to_string(&path).unwrap();
        assert!(active.contains("line-05"));
    }

    #[cfg(unix)]
    #[test]
    fn rotating_file_reopens_after_external_rename() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("reqsign.log");
        let mut sink = RotatingFile::open(path.clone(), 0, 0).unwrap();
        sink.write_line(b"before-logrotate\n", false);

        let moved = dir.path().join("reqsign.log.moved");
        fs::rename(&path, &moved).unwrap();
        sink.sync_external_file_state();
        sink.write_line(b"after-logrotate\n", false);
        sink.flush();

        assert_eq!(fs::read_to_string(&moved).unwrap(), "before-logrotate\n");
        assert_eq!(fs::read_to_string(&path).unwrap(), "after-logrotate\n");
    }
}
