pub mod android;
pub mod ios;
pub mod pc;

use anyhow::{Result, bail};
use serde::Serialize;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

use crate::config::{AccountDenial, DeviceOverride, ProtocolConfig};
use crate::qsec::jni_impl::SsoPacket;

/// Supported QQ protocol platforms across mobile and desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub enum Platform {
    Android,
    IPhone,
    IPad,
    Linux,
    Windows,
    Mac,
}

impl Platform {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Android => "Android",
            Self::IPhone => "iPhone",
            Self::IPad => "iPad",
            Self::Linux => "Linux",
            Self::Windows => "Windows",
            Self::Mac => "Mac",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::Android => "android",
            Self::IPhone => "iphone",
            Self::IPad => "ipad",
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Mac => "mac",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "android" | "and" | "apad" | "watch" => Some(Self::Android),
            "iphone" | "ios" | "iph" => Some(Self::IPhone),
            "ipad" | "ipados" | "ipd" => Some(Self::IPad),
            "linux" | "lnx" => Some(Self::Linux),
            "windows" | "win" | "win32" | "win64" => Some(Self::Windows),
            "mac" | "macos" | "osx" | "darwin" => Some(Self::Mac),
            _ => None,
        }
    }

    /// Parse a full QQ QUA string into `(Platform, version_tag)`.
    ///
    /// Examples:
    /// - `V1_AND_SQ_9.3.90_17090_YYB_D` -> `(Android, "9.3.90_17090")`
    /// - `V1_IPH_SQ_9.3.95_1_APP_A`     -> `(IPhone, "9.3.95_1")`
    /// - `V1_IPD_SQ_9.3.95_1_APP_A`     -> `(IPad, "9.3.95_1")`
    /// - `V1_LNX_NQ_3.2.33_52892_GW_B`  -> `(Linux, "3.2.33_52892")`
    /// - `V1_WIN_NQ_9.9.35_52892_GW_B`  -> `(Windows, "9.9.35_52892")`
    /// - `V1_MAC_NQ_7.0.1_52892_GW_B`   -> `(Mac, "7.0.1_52892")`
    pub fn parse_qua(qua: &str) -> Option<(Self, &str)> {
        let rest = qua.strip_prefix("V1_")?;
        if let Some((plat, ver)) = rest.split_once("_NQ_") {
            let platform = match plat {
                "LNX" => Self::Linux,
                "WIN" => Self::Windows,
                "MAC" => Self::Mac,
                _ => return None,
            };
            let version = ver.strip_suffix("_GW_B")?;
            let (release, build) = version.rsplit_once('_')?;
            if release.is_empty() || build.is_empty() || !build.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            return Some((platform, version));
        }
        if let Some((plat, ver)) = rest.split_once("_SQ_") {
            let platform = match plat {
                "AND" => Self::Android,
                "IPH" => Self::IPhone,
                "IPD" => Self::IPad,
                _ => return None,
            };
            let trimmed = ver
                .strip_suffix("_APP_A")
                .or_else(|| ver.strip_suffix("_APP_B"))
                .or_else(|| ver.strip_suffix("_YYB_D"))
                .or_else(|| ver.strip_suffix("_RDM_B"))
                .unwrap_or(ver);
            if trimmed.is_empty() {
                return None;
            }
            return Some((platform, trimmed));
        }
        None
    }
}

/// Capabilities exposed by a signing backend.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct BackendCapabilities {
    pub sign: bool,
    pub register: bool,
    pub submit: bool,
    pub request_token: bool,
    pub cmd_whitelist: bool,
    pub energy: bool,
    pub tlv553: bool,
    pub est: bool,
    pub lite_sign: bool,
    pub attach: bool,
    pub get_byte: bool,
    pub friend_group_sign: bool,
}

impl BackendCapabilities {
    pub const fn android() -> Self {
        Self {
            sign: true,
            register: true,
            submit: true,
            request_token: true,
            cmd_whitelist: true,
            energy: true,
            tlv553: true,
            est: true,
            lite_sign: true,
            attach: true,
            get_byte: true,
            friend_group_sign: true,
        }
    }

    pub const fn ios() -> Self {
        Self {
            sign: true,
            register: true,
            submit: true,
            request_token: true,
            cmd_whitelist: true,
            energy: false,
            tlv553: false,
            est: false,
            lite_sign: true,
            attach: false,
            get_byte: false,
            friend_group_sign: false,
        }
    }

    pub const fn pc_desktop() -> Self {
        Self {
            sign: true,
            register: false,
            submit: true,
            request_token: false,
            cmd_whitelist: true,
            energy: false,
            tlv553: false,
            est: false,
            lite_sign: false,
            attach: false,
            get_byte: false,
            friend_group_sign: false,
        }
    }

    #[cfg(test)]
    pub const fn pc_only() -> Self {
        Self {
            sign: true,
            register: false,
            submit: false,
            request_token: false,
            cmd_whitelist: false,
            energy: false,
            tlv553: false,
            est: false,
            lite_sign: false,
            attach: false,
            get_byte: false,
            friend_group_sign: false,
        }
    }
}

/// Standardized static metadata for any registered signing backend.
#[derive(Debug, Clone)]
pub struct BackendMeta {
    pub name: String,
    pub platform: Platform,
    pub engine: &'static str,
    pub source: String,
    pub protocol: ProtocolConfig,
    pub capabilities: BackendCapabilities,
}

impl BackendMeta {
    /// Display version used in `/api/sign/backends` and `/api/sign/sec-sign` responses.
    pub fn display_version(&self) -> String {
        if self.protocol.code.is_empty() || self.protocol.version.contains(&self.protocol.code) {
            self.protocol.version.clone()
        } else {
            format!("{}-{}", self.protocol.version, self.protocol.code)
        }
    }
}

/// Live runtime metrics for a backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct BackendStats {
    pub uptime_secs: u64,
    pub registered_uins: usize,
    pub active_vms: usize,
    pub total_requests: u64,
}

/// Standardized signing request accepted by every backend.
#[derive(Debug, Clone)]
pub struct SignInput {
    pub uin: i64,
    pub cmd: String,
    pub seq: i32,
    pub body: Vec<u8>,
    pub qua: Option<String>,
    pub guid: String,
    pub qimei36: String,
    pub android_id: String,
}

/// Standardized signing output returned by every backend.
#[derive(Debug, Clone, Default)]
pub struct SignOutput {
    pub sign: Vec<u8>,
    pub extra: Vec<u8>,
    pub token: Vec<u8>,
    pub o3did: String,
    pub callbacks: Vec<SsoPacket>,
}

/// Standardized account registration request (for mobile backends).
#[derive(Debug, Clone)]
pub struct RegisterInput {
    pub uin: i64,
    pub android_id: String,
    pub guid: String,
    pub qimei36: String,
    pub qua: Option<String>,
    pub version: Option<String>,
    pub code: Option<String>,
    pub o3did: Option<String>,
    /// Optional client-supplied device profile override (applied per-account in Android/iOS runtimes).
    pub device: Option<DeviceOverride>,
}

/// Typed backend error mapped cleanly to both QSign and Lagrange V2 HTTP responses.
#[derive(Debug)]
pub enum BackendError {
    BadRequest(String),
    Blacklisted,
    NotWhitelisted,
    NotRegistered,
    MissingDeviceInfo,
    Unsupported(&'static str),
    Busy,
    AccountLimit,
    Timeout(String),
    Internal(String),
}

impl BackendError {
    /// HTTP status code for Lagrange V2 (`/api/sign/*`) endpoints.
    pub fn v2_status(&self) -> u16 {
        match self {
            Self::BadRequest(_) | Self::MissingDeviceInfo => 400,
            Self::Blacklisted | Self::NotWhitelisted => 403,
            Self::NotRegistered => 404,
            Self::Unsupported(_) => 400,
            Self::Busy | Self::AccountLimit => 503,
            Self::Timeout(_) => 504,
            Self::Internal(_) => 500,
        }
    }

    /// HTTP status code, machine error code, and retryability for Scallion API v1 (`/api/v1/*`).
    pub fn scallion_error(&self) -> (u16, &'static str, bool) {
        match self {
            Self::BadRequest(_) => (400, "BAD_REQUEST", false),
            Self::MissingDeviceInfo => (400, "MISSING_DEVICE_INFO", false),
            Self::Blacklisted => (403, "ACCOUNT_BLOCKED", false),
            Self::NotWhitelisted => (403, "ACCOUNT_NOT_WHITELISTED", false),
            Self::NotRegistered => (404, "SESSION_NOT_FOUND", false),
            Self::Unsupported(_) => (501, "UNSUPPORTED_OPERATION", false),
            Self::Busy => (503, "BACKEND_BUSY", true),
            Self::AccountLimit => (503, "ACCOUNT_LIMIT_REACHED", false),
            Self::Timeout(_) => (504, "TIMEOUT", true),
            Self::Internal(_) => (500, "INTERNAL_ERROR", true),
        }
    }

    /// QSign JSON `code` field (legacy QSign endpoints return HTTP 200 with nonzero `code`).
    pub fn qsign_code(&self) -> i32 {
        match self {
            Self::BadRequest(_) => -1,
            Self::Blacklisted
            | Self::NotWhitelisted
            | Self::NotRegistered
            | Self::MissingDeviceInfo => 1,
            Self::Unsupported(_) => -1,
            Self::Busy | Self::AccountLimit | Self::Timeout(_) => 1,
            Self::Internal(_) => -1,
        }
    }
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadRequest(m) => write!(f, "{m}"),
            Self::Blacklisted => write!(f, "{}", AccountDenial::Blacklisted),
            Self::NotWhitelisted => write!(f, "{}", AccountDenial::NotWhitelisted),
            Self::NotRegistered => write!(f, "Uin is not registered."),
            Self::MissingDeviceInfo => {
                write!(f, "First use must be submitted with android_id and guid.")
            }
            Self::Unsupported(op) => write!(f, "{op} is not supported by this backend."),
            Self::Busy => write!(f, "Signing backend is busy. Retry later."),
            Self::AccountLimit => write!(f, "Signing backend has reached its account limit."),
            Self::Timeout(m) => write!(f, "{m}"),
            Self::Internal(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for BackendError {}

impl From<AccountDenial> for BackendError {
    fn from(denial: AccountDenial) -> Self {
        match denial {
            AccountDenial::Blacklisted => Self::Blacklisted,
            AccountDenial::NotWhitelisted => Self::NotWhitelisted,
        }
    }
}

/// Limit how many requests may wait on a slow serial signing runtime.
pub(crate) struct SerialSigner<T> {
    inner: Mutex<T>,
    waiting: AtomicUsize,
}

struct WaiterGuard<'a>(&'a AtomicUsize);

impl Drop for WaiterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

impl<T> SerialSigner<T> {
    pub(crate) fn new(signer: T) -> Self {
        Self {
            inner: Mutex::new(signer),
            waiting: AtomicUsize::new(0),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, T> {
        self.inner.lock().unwrap_or_else(|err| err.into_inner())
    }

    pub(crate) fn lock_with_backpressure(
        &self,
        max_waiting: usize,
    ) -> std::result::Result<MutexGuard<'_, T>, BackendError> {
        if max_waiting > 0 && self.waiting.load(Ordering::Acquire) >= max_waiting {
            return Err(BackendError::Busy);
        }
        match self.inner.try_lock() {
            Ok(signer) => Ok(signer),
            Err(TryLockError::Poisoned(err)) => Ok(err.into_inner()),
            Err(TryLockError::WouldBlock) => {
                let mut current = self.waiting.load(Ordering::Acquire);
                loop {
                    if current >= max_waiting {
                        return Err(BackendError::Busy);
                    }
                    match self.waiting.compare_exchange_weak(
                        current,
                        current + 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => break,
                        Err(actual) => current = actual,
                    }
                }
                let _guard = WaiterGuard(&self.waiting);
                Ok(self.lock())
            }
        }
    }
}

type AccountSlot<T> = Arc<SerialSigner<Option<T>>>;

/// Keep one serial runtime per account and hold the map lock only for lookups.
pub(crate) struct AccountRuntimes<T> {
    accounts: Mutex<HashMap<i64, AccountSlot<T>>>,
    limit: usize,
    max_waiting: Option<usize>,
}

impl<T> AccountRuntimes<T> {
    pub(crate) fn new(limit: usize, max_waiting: Option<usize>) -> Self {
        Self {
            accounts: Mutex::new(HashMap::new()),
            limit,
            max_waiting,
        }
    }

    pub(crate) fn count(&self) -> usize {
        self.accounts.lock().unwrap().len()
    }

    pub(crate) fn contains(&self, uin: i64) -> bool {
        self.accounts.lock().unwrap().contains_key(&uin)
    }

    pub(crate) fn only_account(&self) -> Option<i64> {
        let accounts = self.accounts.lock().unwrap();
        if accounts.len() == 1 {
            accounts.keys().next().copied()
        } else {
            None
        }
    }

    pub(crate) fn with<R>(
        &self,
        uin: i64,
        create: bool,
        operation: impl FnOnce(&mut Option<T>) -> Result<R, BackendError>,
    ) -> Result<R, BackendError> {
        let mut evicted_zero: Option<AccountSlot<T>> = None;
        let slot = {
            let mut accounts = self.accounts.lock().unwrap();
            if let Some(slot) = accounts.get(&uin) {
                Arc::clone(slot)
            } else if !create {
                return Err(BackendError::NotRegistered);
            } else {
                if accounts.len() >= self.limit
                    && uin != 0
                    && accounts
                        .get(&0)
                        .is_some_and(|zero| Arc::strong_count(zero) == 1)
                {
                    evicted_zero = accounts.remove(&0);
                }
                if accounts.len() >= self.limit {
                    return Err(BackendError::AccountLimit);
                }
                let slot = Arc::new(SerialSigner::new(None));
                accounts.insert(uin, Arc::clone(&slot));
                slot
            }
        };
        drop(evicted_zero);
        let mut runtime = match self.max_waiting {
            Some(max_waiting) => slot.lock_with_backpressure(max_waiting)?,
            None => slot.lock(),
        };
        if !self
            .accounts
            .lock()
            .unwrap()
            .get(&uin)
            .is_some_and(|current| Arc::ptr_eq(current, &slot))
        {
            return Err(BackendError::NotRegistered);
        }

        let result = operation(&mut runtime);
        if runtime.is_none() && (create || result.is_ok()) {
            self.accounts.lock().unwrap().remove(&uin);
        }
        result
    }
}

/// Unified interface implemented by the Android, iOS, and PC signing backends.
pub trait SignBackend: Send + Sync {
    fn meta(&self) -> &BackendMeta;

    /// Device fingerprint / OS environment profile matching this backend's signing runtime.
    fn device_profile(&self) -> serde_json::Value {
        match self.meta().platform {
            Platform::Linux => serde_json::json!({
                "os": "Linux",
                "kernel": "Linux",
                "vendor_os": "linux",
                "arch": "x86_64",
            }),
            Platform::Windows => serde_json::json!({
                "os": "Windows",
                "kernel": "Windows_NT",
                "vendor_os": "win32",
                "arch": "x86_64",
            }),
            Platform::Mac => serde_json::json!({
                "os": "Mac",
                "kernel": "Darwin",
                "vendor_os": "macos",
                "arch": "arm64",
            }),
            other => serde_json::json!({
                "os": other.as_str(),
                "vendor_os": other.slug(),
            }),
        }
    }

    fn stats(&self) -> BackendStats;
    fn inc_requests(&self);

    fn is_registered(&self, _uin: i64) -> bool {
        false
    }

    fn owns_callback(&self, _callback_id: i64) -> bool {
        false
    }

    /// Optional raw QSign route override (used by Android native-worker process isolation).
    fn route_native_qsign(
        &self,
        _method: &str,
        _path: &str,
        _params: &HashMap<String, String>,
    ) -> Option<(u16, Vec<u8>)> {
        None
    }

    fn sign(&self, req: &SignInput) -> std::result::Result<SignOutput, BackendError>;

    fn register(&self, _req: &RegisterInput) -> std::result::Result<bool, BackendError> {
        Err(BackendError::Unsupported("register"))
    }

    fn destroy(&self, _uin: i64) -> std::result::Result<bool, BackendError> {
        Err(BackendError::Unsupported("destroy"))
    }

    fn submit(
        &self,
        _uin: Option<i64>,
        _cmd: &str,
        _body: &[u8],
        _callback_id: i64,
        _android_id: &str,
        _guid: &str,
    ) -> std::result::Result<Vec<SsoPacket>, BackendError> {
        Err(BackendError::Unsupported("submit"))
    }

    fn request_token(
        &self,
        _uin: i64,
        _android_id: &str,
        _guid: &str,
        _qimei36: &str,
    ) -> std::result::Result<Vec<SsoPacket>, BackendError> {
        Err(BackendError::Unsupported("request_token"))
    }

    fn cmd_whitelist(&self, _uin: Option<i64>) -> std::result::Result<Vec<String>, BackendError> {
        Err(BackendError::Unsupported("cmd_whitelist"))
    }

    /// Returns the command whitelist along with its provenance (`"native"` when queried from
    /// an active native SDK/VM runtime, or `"config"` when falling back to static configuration).
    fn cmd_whitelist_with_source(
        &self,
        uin: Option<i64>,
    ) -> std::result::Result<(Vec<String>, &'static str), BackendError> {
        Ok((self.cmd_whitelist(uin)?, "config"))
    }

    fn energy(
        &self,
        _uin: i64,
        _data: &str,
        _salt: &[u8],
        _android_id: &str,
        _guid: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        Err(BackendError::Unsupported("energy"))
    }

    fn custom_energy(
        &self,
        _uin: i64,
        _data: &str,
        _salt: &[u8],
        _android_id: &str,
        _guid: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        Err(BackendError::Unsupported("custom_energy"))
    }

    fn get_byte(
        &self,
        _uin: i64,
        _data: &str,
        _salt: &[u8],
        _android_id: &str,
        _guid: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        Err(BackendError::Unsupported("get_byte"))
    }

    fn friend_sign(
        &self,
        _uin: i64,
        _friend_uin: i64,
        _source: i32,
        _sub_source: i32,
        _android_id: &str,
        _guid: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        Err(BackendError::Unsupported("friend_sign"))
    }

    fn group_sign(
        &self,
        _uin: i64,
        _group_uin: i64,
        _source: i32,
        _sub_source: i32,
        _android_id: &str,
        _guid: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        Err(BackendError::Unsupported("group_sign"))
    }

    fn est(
        &self,
        _uin: i64,
        _android_id: &str,
        _guid: &str,
        _qimei36: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        Err(BackendError::Unsupported("est"))
    }

    fn lite_sign(
        &self,
        _uin: i64,
        _cmd: &str,
        _body: &[u8],
        _android_id: &str,
        _guid: &str,
        _qimei36: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        Err(BackendError::Unsupported("lite_sign"))
    }

    fn tlv553(
        &self,
        _uin: i64,
        _data: &str,
        _android_id: &str,
        _guid: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        Err(BackendError::Unsupported("get_tlv553"))
    }

    fn attach(
        &self,
        _uin: i64,
        _cmd: &str,
        _sub_cmd: &str,
        _android_id: &str,
        _guid: &str,
    ) -> std::result::Result<Vec<u8>, BackendError> {
        Err(BackendError::Unsupported("attach"))
    }
}

/// Central registry holding all simultaneously active multi-version & multi-platform backends.
#[derive(Default)]
pub struct BackendRegistry {
    backends: Vec<Arc<dyn SignBackend>>,
    by_name: HashMap<String, usize>,
    by_qua: HashMap<String, usize>,
    aliases: HashMap<String, Vec<usize>>,
}

impl BackendRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, backend: Arc<dyn SignBackend>) -> Result<()> {
        let meta = backend.meta();
        if self.by_name.contains_key(&meta.name) {
            bail!("Duplicate backend instance name {:?}", meta.name);
        }
        let idx = self.backends.len();
        self.by_name.insert(meta.name.clone(), idx);
        if !meta.protocol.qua.is_empty() {
            // Keep first registered backend for a given QUA if duplicates exist across explicit
            // named instances (e.g. Watch builds sharing a QUA); callers can still target by name.
            self.by_qua.entry(meta.protocol.qua.clone()).or_insert(idx);
        }
        self.backends.push(backend);
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.backends.is_empty()
    }

    pub fn len(&self) -> usize {
        self.backends.len()
    }

    pub fn all(&self) -> &[Arc<dyn SignBackend>] {
        &self.backends
    }

    pub fn default_backend(&self) -> Option<&Arc<dyn SignBackend>> {
        self.backends.first()
    }

    pub fn get_by_name(&self, name: &str) -> Option<&Arc<dyn SignBackend>> {
        self.by_name.get(name).map(|&idx| &self.backends[idx])
    }

    /// Register a group alias (e.g. an iOS `[[instances]]` name `"ios-9.3.95"` backed by both
    /// `"ios-9.3.95-iphone"` and `"ios-9.3.95-ipad"`). Requests targeting `/instances/<alias>/*`
    /// automatically pick the matching member by `qua` / `platform` / `device`, defaulting to the
    /// first member.
    pub fn register_alias(&mut self, alias: String, target_names: &[String]) {
        if alias.is_empty() || self.by_name.contains_key(&alias) {
            return;
        }
        let indices: Vec<usize> = target_names
            .iter()
            .filter_map(|name| self.by_name.get(name).copied())
            .collect();
        if !indices.is_empty() {
            self.aliases.insert(alias, indices);
        }
    }

    /// Resolve an explicit instance selector (`/instances/<name>/*` or `instance=<name>`),
    /// supporting both exact backend names and multi-device group aliases.
    pub fn resolve_instance(
        &self,
        name: &str,
        path: &str,
        params: &HashMap<String, String>,
    ) -> Option<&Arc<dyn SignBackend>> {
        if let Some(&idx) = self.by_name.get(name) {
            return Some(&self.backends[idx]);
        }
        let group = self.aliases.get(name)?;
        let members: Vec<&Arc<dyn SignBackend>> =
            group.iter().map(|&idx| &self.backends[idx]).collect();
        if members.len() == 1 {
            return members.into_iter().next();
        }
        if path == "/submit"
            && let Some(callback_id) = callback_id(params)
            && let Some(&backend) = members.iter().find(|b| b.owns_callback(callback_id))
        {
            return Some(backend);
        }

        let field = |key| {
            params
                .get(key)
                .map(String::as_str)
                .filter(|value| !value.is_empty())
        };
        if let Some(qua) = field("qua") {
            if let Some(&b) = members.iter().find(|b| b.meta().protocol.qua == qua) {
                return Some(b);
            }
            if let Some((platform, _)) = Platform::parse_qua(qua)
                && let Some(&b) = members.iter().find(|b| b.meta().platform == platform)
            {
                return Some(b);
            }
        }
        if let Some(raw) = field("platform")
            .or_else(|| field("os"))
            .or_else(|| field("device"))
            && let Some(platform) = Platform::parse(raw)
            && let Some(&b) = members.iter().find(|b| b.meta().platform == platform)
        {
            return Some(b);
        }
        if let Some(uin) = field("uin").and_then(|value| value.parse().ok()) {
            let mut owners = members.iter().copied().filter(|b| b.is_registered(uin));
            if let Some(owner) = owners.next()
                && owners.next().is_none()
            {
                return Some(owner);
            }
        }
        members.into_iter().next()
    }

    pub fn get_by_qua(&self, qua: &str) -> Option<&Arc<dyn SignBackend>> {
        self.by_qua.get(qua).map(|&idx| &self.backends[idx])
    }

    /// Generate a unique instance name based on `base` (appends `-2`, `-3`, ... on collision).
    pub fn unique_name(&self, base: &str) -> String {
        if !self.by_name.contains_key(base) {
            return base.to_string();
        }
        for n in 2..1000 {
            let candidate = format!("{base}-{n}");
            if !self.by_name.contains_key(&candidate) {
                return candidate;
            }
        }
        format!("{base}-{}", self.backends.len() + 1)
    }

    /// Select a backend for an unprefixed QSign request using protocol metadata (`platform`, `qua`,
    /// `ver`, `version`, `code`) or registered UIN affinity.
    pub fn select_for_request(
        &self,
        path: &str,
        params: &HashMap<String, String>,
    ) -> std::result::Result<&Arc<dyn SignBackend>, &'static str> {
        const AMBIGUOUS: &str = "Multiple QQ instances match. Specify an instance.";
        let Some(first) = self.backends.first() else {
            return Err("No QQ instances configured.");
        };
        if self.backends.len() == 1 && path != "/profile" {
            return Ok(first);
        }

        let field = |key| {
            params
                .get(key)
                .map(String::as_str)
                .filter(|value| !value.is_empty())
        };

        let platform_hint = match field("platform")
            .or_else(|| field("os"))
            .or_else(|| (path == "/profile").then(|| field("device")).flatten())
        {
            Some(raw) => Some(Platform::parse(raw).ok_or("Unknown platform selector.")?),
            None => None,
        };
        let qua_hint = field("qua");
        // On `/energy`, Yogurt passes `ver` as the wtlogin SDK version (e.g. "6.0.0.2589")
        // alongside `version` as the QQ version (e.g. "9.3.90"), whereas legacy QSign passes
        // `version` as the SDK version without `ver` and `code` as an SMS receipt key.
        let (ver_hint, version_hint, code_hint) = match path {
            "/energy" | "/custom_energy" | "/get_byte" => {
                let version_hint = if field("ver").is_some() {
                    field("version")
                } else {
                    None
                };
                (None, version_hint, None)
            }
            "/register" | "/sign" | "/get_tlv553" | "/profile" => {
                (field("ver"), field("version"), field("code"))
            }
            _ => (field("ver"), None, None),
        };

        let has_hints = platform_hint.is_some()
            || qua_hint.is_some()
            || ver_hint.is_some()
            || version_hint.is_some()
            || code_hint.is_some();
        let callback = (path == "/submit").then(|| callback_id(params)).flatten();

        if has_hints {
            let mut matches = self.backends.iter().filter(|backend| {
                let meta = backend.meta();
                let proto = &meta.protocol;
                let matches_ver =
                    |v: &str| proto.version == v || proto.code == v || meta.display_version() == v;
                platform_hint.is_none_or(|p| meta.platform == p)
                    && qua_hint.is_none_or(|q| proto.qua == q)
                    && ver_hint.is_none_or(matches_ver)
                    && version_hint.is_none_or(matches_ver)
                    && code_hint.is_none_or(|c| proto.code == c)
            });
            if let Some(id) = callback
                && let Some(owner) = matches.clone().find(|backend| backend.owns_callback(id))
            {
                return Ok(owner);
            }
            let found = matches
                .next()
                .ok_or("No QQ instance matches the supplied protocol metadata.")?;
            return if matches.next().is_some() {
                Err(AMBIGUOUS)
            } else {
                Ok(found)
            };
        }

        if let Some(id) = callback
            && let Some(backend) = self.backends.iter().find(|b| b.owns_callback(id))
        {
            return Ok(backend);
        }

        if let Some(uin) = field("uin").and_then(|value| value.parse().ok()) {
            let mut owners = self
                .backends
                .iter()
                .filter(|backend| {
                    matches!(path, "/sign" | "/destroy")
                        || !matches!(
                            backend.meta().platform,
                            Platform::Linux | Platform::Windows | Platform::Mac
                        )
                })
                .filter(|backend| backend.is_registered(uin));
            if let Some(owner) = owners.next() {
                return if owners.next().is_some() {
                    Err(AMBIGUOUS)
                } else {
                    Ok(owner)
                };
            }
        }

        Ok(first)
    }
}

fn callback_id(params: &HashMap<String, String>) -> Option<i64> {
    params
        .get("callback_id")
        .or_else(|| params.get("callbackId"))?
        .parse()
        .ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::time::{Duration, Instant};

    #[test]
    fn slow_signer_limits_its_waiting_requests() {
        let signer = SerialSigner::new(0usize);
        std::thread::scope(|scope| {
            let active = signer.lock_with_backpressure(2).unwrap();
            assert!(matches!(
                signer.lock_with_backpressure(0),
                Err(BackendError::Busy)
            ));
            let waiter1 = scope.spawn(|| *signer.lock_with_backpressure(2).unwrap() += 1);
            let waiter2 = scope.spawn(|| *signer.lock_with_backpressure(2).unwrap() += 1);
            let deadline = Instant::now() + Duration::from_secs(2);
            while signer.waiting.load(Ordering::Acquire) < 2 {
                assert!(
                    Instant::now() < deadline,
                    "signing requests did not enter the queue"
                );
                std::thread::yield_now();
            }
            assert!(matches!(
                signer.lock_with_backpressure(2),
                Err(BackendError::Busy)
            ));
            drop(active);
            waiter1.join().unwrap();
            waiter2.join().unwrap();
        });
        assert_eq!(signer.waiting.load(Ordering::Acquire), 0);
        assert_eq!(*signer.lock_with_backpressure(0).unwrap(), 2);
    }

    #[test]
    fn account_runtimes_keep_independent_state_and_release_capacity() {
        let accounts = AccountRuntimes::new(2, Some(4));
        accounts
            .with(10, true, |slot| {
                *slot = Some(7);
                Ok(())
            })
            .unwrap();
        std::thread::scope(|scope| {
            let (entered, ready) = std::sync::mpsc::channel();
            let (resume, waiting) = std::sync::mpsc::channel();
            let accounts = &accounts;
            let first = scope.spawn(move || {
                accounts
                    .with(10, false, |slot| {
                        entered.send(()).unwrap();
                        waiting.recv_timeout(Duration::from_secs(3)).unwrap();
                        assert_eq!(*slot, Some(7));
                        Ok(())
                    })
                    .unwrap();
            });
            ready.recv_timeout(Duration::from_secs(3)).unwrap();
            accounts
                .with(20, true, |slot| {
                    *slot = Some(8);
                    Ok(())
                })
                .unwrap();
            assert!(matches!(
                accounts.with(30, true, |_| Ok(())),
                Err(BackendError::AccountLimit)
            ));
            resume.send(()).unwrap();
            first.join().unwrap();
        });
        accounts
            .with(10, false, |slot| {
                assert_eq!(slot.take(), Some(7));
                Ok(())
            })
            .unwrap();
        assert!(!accounts.contains(10));
        assert_eq!(accounts.count(), 1);
        accounts
            .with(20, false, |slot| {
                assert_eq!(*slot, Some(8));
                Ok(())
            })
            .unwrap();
        let failed = accounts.with(30, true, |_| {
            Err::<(), _>(BackendError::Internal("load failed".into()))
        });
        assert!(failed.is_err());
        assert_eq!(accounts.count(), 1);
        accounts
            .with(30, true, |slot| {
                *slot = Some(9);
                Ok(())
            })
            .unwrap();
        assert_eq!(accounts.count(), 2);
    }

    #[test]
    fn account_runtimes_evicts_idle_zero_uin_slot_at_limit() {
        let accounts = AccountRuntimes::new(1, Some(4));
        accounts
            .with(0, true, |slot| {
                *slot = Some(42);
                Ok(())
            })
            .unwrap();
        assert!(accounts.contains(0));
        assert_eq!(accounts.count(), 1);

        // Real account login at limit=1 evicts the idle anonymous uin=0 QR-login slot.
        accounts
            .with(3340817229, true, |slot| {
                *slot = Some(99);
                Ok(())
            })
            .unwrap();
        assert!(!accounts.contains(0));
        assert!(accounts.contains(3340817229));
        assert_eq!(accounts.count(), 1);

        // A second real account still respects the limit.
        assert!(matches!(
            accounts.with(10001, true, |_| Ok(())),
            Err(BackendError::AccountLimit)
        ));
    }

    pub(crate) struct DummyBackend {
        meta: BackendMeta,
        uins: HashSet<i64>,
        callbacks: HashSet<i64>,
    }

    impl DummyBackend {
        pub(crate) fn new(
            name: &str,
            platform: Platform,
            version: &str,
            code: &str,
            qua: &str,
        ) -> Arc<Self> {
            Arc::new(Self {
                meta: BackendMeta {
                    name: name.into(),
                    platform,
                    engine: "dummy",
                    source: "test".into(),
                    protocol: ProtocolConfig {
                        qua: qua.into(),
                        version: version.into(),
                        code: code.into(),
                        package_name: "com.tencent.test".into(),
                        fe_version: "test".into(),
                        apk_signature_md5: String::new(),
                        cmd_whitelist: Vec::new(),
                        ..ProtocolConfig::default()
                    },
                    capabilities: BackendCapabilities::pc_only(),
                },
                uins: HashSet::new(),
                callbacks: HashSet::new(),
            })
        }
    }

    impl SignBackend for DummyBackend {
        fn meta(&self) -> &BackendMeta {
            &self.meta
        }
        fn stats(&self) -> BackendStats {
            BackendStats::default()
        }
        fn inc_requests(&self) {}
        fn is_registered(&self, uin: i64) -> bool {
            self.uins.contains(&uin)
        }
        fn owns_callback(&self, id: i64) -> bool {
            self.callbacks.contains(&id)
        }
        fn sign(&self, _req: &SignInput) -> std::result::Result<SignOutput, BackendError> {
            Ok(SignOutput::default())
        }
    }

    #[test]
    fn callback_owner_resolves_same_version_and_device_alias() {
        let mut registry = BackendRegistry::new();
        let iphone = DummyBackend::new("iphone", Platform::IPhone, "9.3.95", "616", "iphone");
        let mut ipad = DummyBackend::new("ipad", Platform::IPad, "9.3.95", "616", "ipad");
        Arc::get_mut(&mut ipad).unwrap().callbacks.insert(42);
        registry.register(iphone).unwrap();
        registry.register(ipad).unwrap();
        registry.register_alias("ios".into(), &["iphone".into(), "ipad".into()]);
        let params = HashMap::from([
            ("callback_id".into(), "42".into()),
            ("ver".into(), "9.3.95".into()),
        ]);
        assert_eq!(
            registry
                .select_for_request("/submit", &params)
                .unwrap()
                .meta()
                .name,
            "ipad"
        );
        assert_eq!(
            registry
                .resolve_instance("ios", "/submit", &params)
                .unwrap()
                .meta()
                .name,
            "ipad"
        );
        let mut params = params;
        params.insert("device".into(), "iphone".into());
        assert_eq!(
            registry
                .resolve_instance("ios", "/submit", &params)
                .unwrap()
                .meta()
                .name,
            "ipad"
        );
        assert_eq!(
            registry
                .resolve_instance("ios", "/sign", &params)
                .unwrap()
                .meta()
                .name,
            "iphone"
        );
    }

    #[test]
    fn registry_routes_multi_platform_and_multi_version_simultaneously() {
        let mut reg = BackendRegistry::new();
        reg.register(DummyBackend::new(
            "android-9.3.90",
            Platform::Android,
            "9.3.90",
            "17090",
            "V1_AND_SQ_9.3.90_17090_YYB_D",
        ))
        .unwrap();
        reg.register(DummyBackend::new(
            "android-9.3.85",
            Platform::Android,
            "9.3.85",
            "16920",
            "V1_AND_SQ_9.3.85_16920_YYB_D",
        ))
        .unwrap();
        reg.register(DummyBackend::new(
            "iphone-9.3.95",
            Platform::IPhone,
            "9.3.95",
            "616",
            "V1_IPH_SQ_9.3.95_1_APP_A",
        ))
        .unwrap();
        reg.register(DummyBackend::new(
            "ipad-9.3.95",
            Platform::IPad,
            "9.3.95",
            "616",
            "V1_IPD_SQ_9.3.95_1_APP_A",
        ))
        .unwrap();
        reg.register(DummyBackend::new(
            "mac-52892",
            Platform::Mac,
            "7.0.1",
            "52892",
            "V1_MAC_NQ_7.0.1_52892_GW_B",
        ))
        .unwrap();
        reg.register(DummyBackend::new(
            "mac-55173",
            Platform::Mac,
            "7.0.5",
            "55173",
            "V1_MAC_NQ_7.0.5_55173_GW_B",
        ))
        .unwrap();

        // Exact QUA lookup works across all 6 backends
        assert_eq!(
            reg.get_by_qua("V1_IPD_SQ_9.3.95_1_APP_A")
                .unwrap()
                .meta()
                .name,
            "ipad-9.3.95"
        );
        assert_eq!(
            reg.get_by_qua("V1_MAC_NQ_7.0.5_55173_GW_B")
                .unwrap()
                .meta()
                .name,
            "mac-55173"
        );

        // Platform + version routing
        let p_ipad = HashMap::from([("platform".into(), "ipad".into())]);
        assert_eq!(
            reg.select_for_request("/sign", &p_ipad)
                .unwrap()
                .meta()
                .name,
            "ipad-9.3.95"
        );

        let p_mac_ambiguous = HashMap::from([("platform".into(), "mac".into())]);
        assert!(reg.select_for_request("/sign", &p_mac_ambiguous).is_err());

        let p_mac_ver = HashMap::from([
            ("platform".into(), "mac".into()),
            ("ver".into(), "7.0.5".into()),
        ]);
        assert_eq!(
            reg.select_for_request("/sign", &p_mac_ver)
                .unwrap()
                .meta()
                .name,
            "mac-55173"
        );

        let p_android_ver = HashMap::from([
            ("platform".into(), "android".into()),
            ("ver".into(), "9.3.85".into()),
        ]);
        assert_eq!(
            reg.select_for_request("/sign", &p_android_ver)
                .unwrap()
                .meta()
                .name,
            "android-9.3.85"
        );

        // Yogurt Android `/energy` passes `ver` as SDK version ("6.0.0.2589") alongside
        // `version` ("9.3.85") and `qua`; routing must match the QQ version, not SDK `ver`.
        let p_yogurt_energy = HashMap::from([
            ("ver".into(), "6.0.0.2589".into()),
            ("version".into(), "9.3.85".into()),
            ("qua".into(), "V1_AND_SQ_9.3.85_16920_YYB_D".into()),
        ]);
        assert_eq!(
            reg.select_for_request("/energy", &p_yogurt_energy)
                .unwrap()
                .meta()
                .name,
            "android-9.3.85"
        );

        // Yogurt Android `/get_tlv553` routes by `version` / `qua`.
        let p_yogurt_553 = HashMap::from([
            ("version".into(), "9.3.90".into()),
            ("qua".into(), "V1_AND_SQ_9.3.90_17090_YYB_D".into()),
        ]);
        assert_eq!(
            reg.select_for_request("/get_tlv553", &p_yogurt_553)
                .unwrap()
                .meta()
                .name,
            "android-9.3.90"
        );

        // Unified iOS group alias routes to iPhone by default and iPad on qua/platform/device hint
        reg.register_alias(
            "ios-9.3.95".into(),
            &["iphone-9.3.95".into(), "ipad-9.3.95".into()],
        );
        assert_eq!(
            reg.resolve_instance("ios-9.3.95", "/sign", &HashMap::new())
                .unwrap()
                .meta()
                .name,
            "iphone-9.3.95"
        );
        assert_eq!(
            reg.resolve_instance(
                "ios-9.3.95",
                "/sign",
                &HashMap::from([("qua".into(), "V1_IPD_SQ_9.3.95_1_APP_A".into())])
            )
            .unwrap()
            .meta()
            .name,
            "ipad-9.3.95"
        );
        assert_eq!(
            reg.resolve_instance(
                "ios-9.3.95",
                "/sign",
                &HashMap::from([("device".into(), "ipad".into())])
            )
            .unwrap()
            .meta()
            .name,
            "ipad-9.3.95"
        );
        assert_eq!(
            reg.resolve_instance("ipad-9.3.95", "/sign", &HashMap::new())
                .unwrap()
                .meta()
                .name,
            "ipad-9.3.95"
        );
    }

    #[test]
    fn platform_parses_all_six_qua_formats() {
        assert_eq!(
            Platform::parse_qua("V1_AND_SQ_9.3.90_17090_YYB_D"),
            Some((Platform::Android, "9.3.90_17090"))
        );
        assert_eq!(
            Platform::parse_qua("V1_IPH_SQ_9.3.95_1_APP_A"),
            Some((Platform::IPhone, "9.3.95_1"))
        );
        assert_eq!(
            Platform::parse_qua("V1_IPD_SQ_9.3.95_1_APP_A"),
            Some((Platform::IPad, "9.3.95_1"))
        );
        assert_eq!(
            Platform::parse_qua("V1_LNX_NQ_3.2.33_52892_GW_B"),
            Some((Platform::Linux, "3.2.33_52892"))
        );
        assert_eq!(
            Platform::parse_qua("V1_WIN_NQ_9.9.35_52892_GW_B"),
            Some((Platform::Windows, "9.9.35_52892"))
        );
        assert_eq!(
            Platform::parse_qua("V1_MAC_NQ_7.0.1_52892_GW_B"),
            Some((Platform::Mac, "7.0.1_52892"))
        );
    }
}
