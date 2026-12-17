use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_http_workers")]
    pub workers: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            workers: default_http_workers(),
        }
    }
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    8080
}

fn default_http_workers() -> usize {
    std::thread::available_parallelism()
        .map(|n| (n.get() * 2).max(8))
        .unwrap_or(16)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProtocolConfig {
    pub qua: String,
    pub version: String,
    pub code: String,
    #[serde(default = "default_package_name", alias = "packageName")]
    pub package_name: String,
    /// FEKit report version passed to ChannelManager.initReport (e.g. "6.100.248")
    #[serde(default = "default_fe_version")]
    pub fe_version: String,
    /// APK signing certificate MD5 (uppercase hex)
    #[serde(default = "default_apk_sig_md5")]
    pub apk_signature_md5: String,
    /// Optional O3 command whitelist override for newer QQ versions
    #[serde(default)]
    pub cmd_whitelist: Vec<String>,
    /// QQ protocol AppId (e.g. 16 for Android QQ, 1600001615/1600001604/1600001602 for PC QQNT)
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub app_id: u32,
    /// Primary SubAppId extracted from APK `assets/appid.ini` or PC `package.json`
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub sub_id: u32,
    /// Android Pad SubAppId extracted from APK `assets/appid.ini` when present
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub pad_sub_id: u32,
    /// WtLogin SDK version extracted from APK DEX (e.g. "6.0.0.2591") or PC ("nt.wtlogin.0.0.1")
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sdk_ver: String,
    /// Package build timestamp (Unix seconds) extracted from APK metadata when available
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub build_time: i64,
    /// Build revision string extracted from APK `assets/revision.txt` when present
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub revision: String,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn default_package_name() -> String {
    "com.tencent.mobileqq".to_string()
}

pub(crate) fn default_fe_version() -> String {
    "6.100.248".to_string()
}

fn default_apk_sig_md5() -> String {
    "90721E0B3A587F77503B6ABEDD960C2E".to_string()
}

/// Android device profile for QQ 9.x Dtc, QSecEst, and ChannelManager.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceConfig {
    #[serde(default = "default_brand")]
    pub brand: String,
    #[serde(default = "default_model")]
    pub model: String,
    #[serde(default = "default_device")]
    pub device: String,
    #[serde(default = "default_board")]
    pub board: String,
    #[serde(default = "default_manufacturer")]
    pub manufacturer: String,
    #[serde(default = "default_hardware")]
    pub hardware: String,
    #[serde(default = "default_android_os")]
    pub android_os: String,
    #[serde(default = "default_sdk_int")]
    pub sdk_int: i32,
    #[serde(default = "default_target_sdk")]
    pub target_sdk: i32,
    #[serde(default = "default_build_id")]
    pub build_id: String,
    #[serde(default = "default_incremental")]
    pub incremental: String,
    #[serde(default = "default_security_patch")]
    pub security_patch: String,
    #[serde(default = "default_fingerprint")]
    pub fingerprint: String,
    #[serde(default = "default_screen_size")]
    pub screen_size: String,
    #[serde(default = "default_density")]
    pub density: String,
    #[serde(default = "default_font_dpi")]
    pub font_dpi: String,
    #[serde(default)]
    pub oaid: String,
}

impl Default for DeviceConfig {
    fn default() -> Self {
        Self {
            brand: default_brand(),
            model: default_model(),
            device: default_device(),
            board: default_board(),
            manufacturer: default_manufacturer(),
            hardware: default_hardware(),
            android_os: default_android_os(),
            sdk_int: default_sdk_int(),
            target_sdk: default_target_sdk(),
            build_id: default_build_id(),
            incremental: default_incremental(),
            security_patch: default_security_patch(),
            fingerprint: default_fingerprint(),
            screen_size: default_screen_size(),
            density: default_density(),
            font_dpi: default_font_dpi(),
            oaid: String::new(),
        }
    }
}

fn default_brand() -> String {
    "Redmi".into()
}
fn default_model() -> String {
    "23013RK75C".into()
}
fn default_device() -> String {
    "mondrian".into()
}
fn default_board() -> String {
    "taro".into()
}
fn default_manufacturer() -> String {
    "Xiaomi".into()
}
fn default_hardware() -> String {
    "qcom".into()
}
fn default_android_os() -> String {
    "12".into()
}
fn default_sdk_int() -> i32 {
    31
}
fn default_target_sdk() -> i32 {
    30
}
fn default_build_id() -> String {
    "TKQ1.220905.001".into()
}
fn default_incremental() -> String {
    "V14.0.18.0.TMNCNXM".into()
}
fn default_security_patch() -> String {
    "2023-07-01".into()
}
fn default_fingerprint() -> String {
    "Redmi/mondrian/mondrian:12/TKQ1.220905.001/V14.0.18.0.TMNCNXM:user/release-keys".into()
}
fn default_screen_size() -> String {
    "[1440,3200]".into()
}
fn default_density() -> String {
    "3.5".into()
}
fn default_font_dpi() -> String {
    "3.5".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmulatorConfig {
    /// Enable the QQ 9.x JNI class whitelist.
    #[serde(default = "default_true")]
    pub white_mode: bool,
    /// Optional additional .so libraries to preload before libfekit.so
    #[serde(default)]
    pub extra_libs: Vec<String>,
}

impl Default for EmulatorConfig {
    fn default() -> Self {
        Self {
            white_mode: true,
            extra_libs: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_count() -> usize {
    4
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

impl LogFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Json => "json",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogColor {
    #[default]
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LogConfig {
    pub level: log::LevelFilter,
    /// Optional per-component filter directives (same syntax as `RUST_LOG`).
    pub filter: Option<String>,
    /// Output format (`text` or `json`).
    pub format: LogFormat,
    /// ANSI color mode for stderr in text format (`auto`, `always`, or `never`).
    pub color: LogColor,
    /// Emit logs to stderr. May be disabled when `file` is configured.
    pub stderr: bool,
    pub access: bool,
    pub health: bool,
    /// Warn on requests taking at least this many milliseconds (0 disables).
    pub slow_ms: u64,
    pub file: Option<PathBuf>,
    /// Rotate the log file once it reaches this size in MiB (0 disables built-in rotation).
    pub max_size_mb: u64,
    /// Maximum number of rotated backup files (`<file>.1` .. `<file>.N`) to retain.
    pub max_files: usize,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: log::LevelFilter::Info,
            filter: None,
            format: LogFormat::Text,
            color: LogColor::Auto,
            stderr: true,
            access: true,
            health: false,
            slow_ms: 2000,
            file: None,
            max_size_mb: 50,
            max_files: 5,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub key_env: Option<String>,
    #[serde(default = "default_true", alias = "autoRegister")]
    pub auto_register: bool,
    #[serde(default, alias = "blackList")]
    pub black_list: Vec<i64>,
    #[serde(default, alias = "whiteList")]
    pub white_list: Vec<i64>,
    /// Maximum concurrent account sessions per desktop or iOS instance.
    #[serde(default = "default_count")]
    pub count: usize,
    /// Accepted for compatibility with older config files.
    #[serde(default, alias = "shareToken")]
    pub share_token: bool,
    #[serde(default)]
    pub debug: bool,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            log: LogConfig::default(),
            key: String::new(),
            key_env: None,
            auto_register: true,
            black_list: Vec::new(),
            white_list: Vec::new(),
            count: default_count(),
            share_token: false,
            debug: false,
        }
    }
}

impl ServiceConfig {
    pub fn resolve_key(&mut self, cli_key: Option<String>) -> Result<()> {
        if let Some(key) = cli_key {
            validate_secret_token(&key, "--key")?;
            self.key = key;
            self.key_env = None;
            return Ok(());
        }
        if let Some(env_name) = self.key_env.take() {
            if !self.key.is_empty() {
                bail!("Specify at most one of `key` and `key_env` in config");
            }
            self.key = read_secret_env(&env_name)?;
            return Ok(());
        }
        if !self.key.is_empty() {
            validate_secret_token(&self.key, "key")?;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.port == 0 {
            bail!("Port is out of range (must be 1..=65535)");
        }
        if self.count == 0 {
            bail!("count must be >= 1");
        }
        if let Some(file) = &self.log.file
            && file.as_os_str().is_empty()
        {
            bail!("log.file must not be empty");
        }
        if !self.log.stderr && self.log.file.is_none() && self.log.level != log::LevelFilter::Off {
            bail!("log.stderr cannot be false when log.file is unset");
        }
        Ok(())
    }

    pub(crate) fn account_policy(&self) -> AccountPolicy {
        AccountPolicy {
            blacklist: self.black_list.iter().copied().collect(),
            whitelist: self.white_list.iter().copied().collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountDenial {
    Blacklisted,
    NotWhitelisted,
}

impl std::fmt::Display for AccountDenial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Blacklisted => f.write_str("Blacklist uin."),
            Self::NotWhitelisted => f.write_str("Uin is not in the whitelist."),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct AccountPolicy {
    blacklist: HashSet<i64>,
    whitelist: HashSet<i64>,
}

impl AccountPolicy {
    pub(crate) fn check(&self, uin: i64) -> Result<(), AccountDenial> {
        if self.blacklist.contains(&uin) {
            return Err(AccountDenial::Blacklisted);
        }
        if !self.whitelist.is_empty() && !self.whitelist.contains(&uin) {
            return Err(AccountDenial::NotWhitelisted);
        }
        Ok(())
    }
}

pub(crate) fn validate_secret_token(token: &str, source: &str) -> Result<()> {
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        bail!(
            "Invalid secret key in {source} (must be non-empty printable ASCII without whitespace)"
        );
    }
    Ok(())
}

fn read_secret_env(name: &str) -> Result<String> {
    if name.is_empty() || name.contains(['=', '\0']) {
        bail!("Invalid secret key environment variable name");
    }
    let token = std::env::var(name)
        .with_context(|| format!("Read secret key from environment variable {name}"))?;
    validate_secret_token(&token, name)?;
    Ok(token)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QqConfig {
    pub protocol: ProtocolConfig,
    #[serde(default)]
    pub device: DeviceConfig,
    #[serde(default, alias = "unidbg")]
    pub emulator: EmulatorConfig,
}

impl QqConfig {
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let config: Self = read_toml(path)?;
        config.validate()?;
        Ok(config)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if !self.protocol.version.starts_with("9.") {
            bail!(
                "Unsupported QQ version '{}'. Set protocol.version to a QQ 9.x version.",
                self.protocol.version
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QSignConfig {
    pub service: ServiceConfig,
    pub qq: QqConfig,
}

pub(crate) fn read_toml<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read config {}", path.display()))?;
    toml::from_str(&text).map_err(|error| {
        let line = error.span().map_or(1, |span| {
            text.bytes()
                .take(span.start)
                .filter(|&byte| byte == b'\n')
                .count()
                + 1
        });
        anyhow::anyhow!(
            "Parse TOML config {} at line {line}: {}",
            path.display(),
            error.message()
        )
    })
}

#[derive(Default, Deserialize)]
pub(crate) struct ServiceFile {
    #[serde(flatten)]
    pub service: ServiceConfig,
    #[serde(default)]
    pub instances: Vec<InstanceConfig>,
    #[serde(alias = "mac_sign")]
    pub pc_sign: Option<PcSignConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PcSignConfig {
    #[serde(default)]
    pub key_env: Option<String>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub backends: Vec<PcSignBackendConfig>,
}

impl PcSignConfig {
    pub(crate) fn resolve_key(&self, fallback_key: Option<&str>) -> Result<Option<String>> {
        if self.key_env.is_some() && self.key.is_some() {
            bail!("Specify at most one of pc_sign.key_env and pc_sign.key");
        }
        if let Some(env_name) = &self.key_env {
            return Ok(Some(read_secret_env(env_name)?));
        }
        if let Some(literal) = self.key.as_deref().filter(|k| !k.is_empty()) {
            validate_secret_token(literal, "pc_sign.key")?;
            return Ok(Some(literal.to_string()));
        }
        Ok(fallback_key
            .filter(|k| !k.is_empty())
            .map(ToOwned::to_owned))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PcSignBackendConfig {
    /// Full QUA (e.g. "V1_MAC_NQ_7.0.1_52892_GW_B" or "V1_IPH_SQ_9.3.95_1_APP_A").
    /// Optional when `wrapper` has sibling metadata or when `ipa` is used.
    pub qua: Option<String>,
    /// Local QQNT `wrapper.node` path (Linux ELF x86_64, Windows PE x86_64, or macOS Mach-O ARM64).
    pub wrapper: Option<PathBuf>,
    /// Local iOS QQ `.ipa` archive, extracted directory, or `QQ` arm64 Mach-O binary.
    pub ipa: Option<PathBuf>,
    /// Optional iOS device family (`"iphone"` or `"ipad"`) when using `ipa`.
    pub device: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstanceConfig {
    pub name: String,
    pub apk: Option<PathBuf>,
    pub base_path: Option<PathBuf>,
    /// Local iOS QQ `.ipa` archive, extracted directory, or `QQ` arm64 Mach-O binary.
    pub ipa: Option<PathBuf>,
    /// Local PC QQNT `wrapper.node` path (Linux ELF x86_64, Windows PE x86_64, or macOS Mach-O ARM64).
    pub wrapper: Option<PathBuf>,
    /// Local desktop QQ installer (`.deb`, `.exe`, or `.dmg`).
    pub installer: Option<PathBuf>,
    /// iOS device family when using `ipa` (`"both"` default, `"iphone"`, or `"ipad"`).
    pub device: Option<String>,
    /// Optional full QUA for `ipa`, `wrapper`, or `installer`. With `installer` it must match the package.
    pub qua: Option<String>,
    pub qq_config: Option<PathBuf>,
    pub dtconfig: Option<PathBuf>,
}

impl ServiceFile {
    pub(crate) fn load(path: Option<&Path>) -> Result<Self> {
        let global = Path::new("config.toml");
        let path = match path {
            Some(path) => path,
            None if global.try_exists()? => global,
            None => return Ok(Self::default()),
        };
        let file: Self = read_toml(path)?;
        let base = path.parent().unwrap_or(Path::new(""));
        file.validate_and_resolve(base, &path.display().to_string())
    }

    fn validate_and_resolve(mut self, base: &Path, source_label: &str) -> Result<Self> {
        if let Some(file) = &mut self.service.log.file {
            if file.as_os_str().is_empty() {
                bail!("log.file must not be empty in {source_label}");
            }
            *file = base.join(&*file);
        }
        let mut names = HashSet::new();
        for instance in &mut self.instances {
            let name = &instance.name;
            if name.is_empty()
                || matches!(name.as_str(), "." | "..")
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            {
                bail!("Invalid instance name {name:?} in {source_label}");
            }
            if !names.insert(name) {
                bail!("Duplicate instance name {name:?} in {source_label}");
            }
            let source_count = usize::from(instance.apk.is_some())
                + usize::from(instance.base_path.is_some())
                + usize::from(instance.ipa.is_some())
                + usize::from(instance.wrapper.is_some())
                + usize::from(instance.installer.is_some());
            if source_count != 1 {
                bail!(
                    "Instance {name:?} requires exactly one of apk, base_path, ipa, wrapper, or installer"
                );
            }
            if instance.dtconfig.is_some() && instance.apk.is_none() {
                bail!("Instance {name:?} requires apk to override dtconfig");
            }
            if instance.qq_config.is_some()
                && instance.apk.is_none()
                && instance.base_path.is_none()
            {
                bail!("Instance {name:?} field `qq_config` only applies to Android apk/base_path");
            }
            if instance.device.is_some() && instance.ipa.is_none() {
                bail!("Instance {name:?} field `device` requires `ipa`");
            }
            if instance.qua.is_some()
                && instance.ipa.is_none()
                && instance.wrapper.is_none()
                && instance.installer.is_none()
            {
                bail!("Instance {name:?} field `qua` applies to ipa, wrapper, or installer");
            }
            for asset in [
                &mut instance.apk,
                &mut instance.base_path,
                &mut instance.ipa,
                &mut instance.wrapper,
                &mut instance.installer,
                &mut instance.qq_config,
                &mut instance.dtconfig,
            ]
            .into_iter()
            .flatten()
            {
                *asset = base.join(&*asset);
            }
        }
        if let Some(pc_sign) = &mut self.pc_sign {
            for backend in &mut pc_sign.backends {
                if let Some(wrapper) = &mut backend.wrapper {
                    *wrapper = base.join(&*wrapper);
                }
                if let Some(ipa) = &mut backend.ipa {
                    *ipa = base.join(&*ipa);
                }
            }
        }
        Ok(self)
    }
}

#[derive(Debug, Clone)]
pub struct EnvData {
    pub uin: i64,
    pub android_id: String,
    pub guid: String,
    pub qimei36: String,
    pub qua: String,
    pub version: String,
    pub code: String,
    pub package_name: String,
    pub o3did: String,
    pub seed: String,
    pub device: DeviceConfig,
    pub fe_version: String,
    pub apk_signature_md5: String,
}

impl EnvData {
    #[allow(clippy::too_many_arguments)]
    pub fn from_config(
        cfg: &QSignConfig,
        uin: i64,
        android_id: String,
        guid: String,
        qimei36: String,
        qua: Option<String>,
        version: Option<String>,
        code: Option<String>,
    ) -> Self {
        Self {
            uin,
            android_id: android_id.to_lowercase(),
            guid: guid.to_lowercase(),
            qimei36: qimei36.to_lowercase(),
            qua: qua
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| cfg.qq.protocol.qua.clone()),
            version: version
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| cfg.qq.protocol.version.clone()),
            code: code
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| cfg.qq.protocol.code.clone()),
            package_name: cfg.qq.protocol.package_name.clone(),
            o3did: String::new(),
            seed: String::new(),
            device: cfg.qq.device.clone(),
            fe_version: cfg.qq.protocol.fe_version.clone(),
            apk_signature_md5: cfg.qq.protocol.apk_signature_md5.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_lists_preserve_legacy_blacklist_and_apply_blacklist_first() {
        let legacy: ServiceConfig = toml::from_str("blackList = [20]").unwrap();
        assert!(legacy.account_policy().check(10).is_ok());
        assert_eq!(
            legacy.account_policy().check(20),
            Err(AccountDenial::Blacklisted)
        );

        let configured: ServiceConfig =
            toml::from_str("white_list = [10, 20, 20]\nblack_list = [20, 30]").unwrap();
        let policy = configured.account_policy();
        assert_eq!(policy.check(10), Ok(()));
        assert_eq!(policy.check(20), Err(AccountDenial::Blacklisted));
        assert_eq!(policy.check(30), Err(AccountDenial::Blacklisted));
        assert_eq!(policy.check(40), Err(AccountDenial::NotWhitelisted));

        let aliased: ServiceConfig = toml::from_str("whiteList = [10]").unwrap();
        assert_eq!(aliased.account_policy().check(10), Ok(()));
        assert_eq!(
            aliased.account_policy().check(20),
            Err(AccountDenial::NotWhitelisted)
        );
        assert_eq!(ServiceConfig::default().account_policy().check(20), Ok(()));
    }

    #[test]
    fn resolve_key_handles_literal_cli_and_validation() {
        let mut empty = ServiceConfig::default();
        empty.resolve_key(None).unwrap();
        assert!(empty.key.is_empty());

        let mut literal = ServiceConfig {
            key: "s3cr3t-key!".into(),
            ..ServiceConfig::default()
        };
        literal.resolve_key(None).unwrap();
        assert_eq!(literal.key, "s3cr3t-key!");

        let mut cli_override = ServiceConfig {
            key: "old-key".into(),
            key_env: Some("NONEXISTENT_REQSIGN_TEST_ENV".into()),
            ..ServiceConfig::default()
        };
        cli_override.resolve_key(Some("cli-key".into())).unwrap();
        assert_eq!(cli_override.key, "cli-key");
        assert!(cli_override.key_env.is_none());

        let mut conflict = ServiceConfig {
            key: "literal".into(),
            key_env: Some("SOME_ENV".into()),
            ..ServiceConfig::default()
        };
        assert!(conflict.resolve_key(None).is_err());

        for bad in ["", "has space", "has\nnewline", "has\ttab"] {
            let mut cfg = ServiceConfig::default();
            assert!(
                cfg.resolve_key(Some(bad.into())).is_err(),
                "expected {bad:?} to fail"
            );
        }
    }

    #[test]
    fn resolve_key_reads_env_var() {
        const VAR: &str = "REQSIGN_TEST_RESOLVE_KEY_ENV";
        unsafe { std::env::set_var(VAR, "env-secret-123") };
        let mut cfg = ServiceConfig {
            key_env: Some(VAR.into()),
            ..ServiceConfig::default()
        };
        let res = cfg.resolve_key(None);
        unsafe { std::env::remove_var(VAR) };
        res.unwrap();
        assert_eq!(cfg.key, "env-secret-123");
    }

    #[test]
    fn service_file_parses_unified_multi_platform_instances_and_rejects_invalid() {
        let valid_toml = r#"
[service]
key = "top-secret"

[[instances]]
name = "android-9.3.90"
base_path = "txlib/9.3.90"

[[instances]]
name = "android-apk"
apk = "QQ_9.3.95.apk"
dtconfig = "dtconfig.json"

[[instances]]
name = "iphone-9.3.95"
ipa = "com.tencent.mqq_9.3.95.ipa"
device = "iphone"

[[instances]]
name = "ipad-9.3.95"
ipa = "com.tencent.mqq_9.3.95.ipa"
device = "ipad"

[[instances]]
name = "linux-52892"
wrapper = "pc/linux/wrapper.node"
qua = "V1_LNX_NQ_3.2.33_52892_GW_B"

[[instances]]
name = "mac-55173"
wrapper = "pc/mac/wrapper.node"

[[instances]]
name = "windows-52892"
installer = "packages/QQ-x64.exe"

[[pc_sign.backends]]
wrapper = "pc/windows/wrapper.node"
qua = "V1_WIN_NQ_9.9.35_52892_GW_B"
"#;
        let parsed: ServiceFile = toml::from_str(valid_toml).unwrap();
        let file = parsed
            .validate_and_resolve(Path::new("/srv/reqsign"), "test.toml")
            .unwrap();
        assert_eq!(file.instances.len(), 7);
        assert_eq!(
            file.instances[0].base_path.as_deref(),
            Some(Path::new("/srv/reqsign/txlib/9.3.90"))
        );
        assert_eq!(file.instances[2].device.as_deref(), Some("iphone"));
        assert_eq!(file.instances[3].device.as_deref(), Some("ipad"));
        assert_eq!(
            file.instances[4].wrapper.as_deref(),
            Some(Path::new("/srv/reqsign/pc/linux/wrapper.node"))
        );
        assert_eq!(
            file.instances[6].installer.as_deref(),
            Some(Path::new("/srv/reqsign/packages/QQ-x64.exe"))
        );
        assert_eq!(
            file.pc_sign.unwrap().backends[0].wrapper.as_deref(),
            Some(Path::new("/srv/reqsign/pc/windows/wrapper.node"))
        );

        let invalid_cases = [
            // Two sources simultaneously
            r#"
[[instances]]
name = "bad-two-sources"
base_path = "txlib/9.3.90"
wrapper = "wrapper.node"
"#,
            r#"
[[instances]]
name = "bad-two-pc-sources"
installer = "QQ.exe"
wrapper = "wrapper.node"
"#,
            // No source
            r#"
[[instances]]
name = "bad-empty"
"#,
            // device without ipa
            r#"
[[instances]]
name = "bad-device"
wrapper = "wrapper.node"
device = "ipad"
"#,
            // Duplicate names
            r#"
[[instances]]
name = "dup"
base_path = "txlib/9.3.90"
[[instances]]
name = "dup"
wrapper = "wrapper.node"
"#,
        ];

        for (idx, raw) in invalid_cases.iter().enumerate() {
            let parsed: ServiceFile = toml::from_str(raw).unwrap();
            assert!(
                parsed
                    .validate_and_resolve(Path::new("."), "invalid.toml")
                    .is_err(),
                "invalid case #{idx} should have been rejected"
            );
        }
    }

    #[test]
    fn service_file_rejects_external_signing_config() {
        for table in ["[[instances]]\nname = 'test'", "[[pc_sign.backends]]"] {
            for (field, value) in [
                ("url", "'https://sign.example.com/sign'"),
                ("token_env", "'REMOTE_SIGN_TOKEN'"),
                ("api", "'lagrange_v2'"),
            ] {
                let config = format!("{table}\nwrapper = 'wrapper.node'\n{field} = {value}");
                let error = toml::from_str::<ServiceFile>(&config).err().unwrap();
                assert!(
                    error
                        .to_string()
                        .contains(&format!("unknown field `{field}`"))
                );
            }
        }
    }

    #[test]
    fn log_config_parses_resolves_and_validates() {
        let raw = r#"
[log]
level = "debug"
filter = "access=warn,session=info"
format = "json"
color = "never"
stderr = false
access = true
health = true
slow_ms = 750
file = "logs/reqsign.log"
max_size_mb = 25
max_files = 3
"#;
        let parsed: ServiceFile = toml::from_str(raw).unwrap();
        let resolved = parsed
            .validate_and_resolve(Path::new("/srv/reqsign"), "config.toml")
            .unwrap();
        resolved.service.validate().unwrap();
        let log = &resolved.service.log;
        assert_eq!(log.level, log::LevelFilter::Debug);
        assert_eq!(log.filter.as_deref(), Some("access=warn,session=info"));
        assert_eq!(log.format, LogFormat::Json);
        assert_eq!(log.color, LogColor::Never);
        assert!(!log.stderr);
        assert!(log.health);
        assert_eq!(log.slow_ms, 750);
        assert_eq!(
            log.file.as_deref(),
            Some(Path::new("/srv/reqsign/logs/reqsign.log"))
        );
        assert_eq!(log.max_size_mb, 25);
        assert_eq!(log.max_files, 3);

        // Reject stderr=false with no file when level != off
        let mut no_sink = ServiceConfig::default();
        no_sink.log.stderr = false;
        assert!(no_sink.validate().is_err());

        // Allow stderr=false with no file when level == off
        no_sink.log.level = log::LevelFilter::Off;
        assert!(no_sink.validate().is_ok());

        // Reject empty file path
        let empty_file: ServiceFile = toml::from_str("[log]\nfile = \"\"\n").unwrap();
        assert!(
            empty_file
                .validate_and_resolve(Path::new("/srv/reqsign"), "config.toml")
                .is_err()
        );
    }
}
